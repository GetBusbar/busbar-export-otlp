// SPDX-License-Identifier: Apache-2.0
//! Official Weaver checks on this invocation's real Collector-captured plugin spans.
//!
//! No custom advice policy, finding filter, or severity override. The gating verdict is unmodified Weaver
//! (built-in policies) against the official semconv v1.45.0 registry plus our PUBLISHED busbar-semconv
//! registry (origin `ours`), resolved by its pinned version and sha256s through Weaver's own manifest
//! dependencies. The official base registry alone is a diagnostic run (origin `ours`, never gating). This
//! evaluates traces/resources only: the plugin does not export metrics or logs.
//!
//! `testing/weaver-conformance/run.sh` runs [`weaver_conformance`] (ignored by ordinary test runs)
//! with `CONFORMANCE_OUT` set; the remaining tests are this rig's own targeted tests.
//!
//! THE INSTRUMENT ARCHIVES ARE UNTRUSTED INPUT until proven otherwise. Each is SHA-256 pinned and
//! verified before it is opened; its decompressed stream is then listed in full and refused unless
//! every member is a regular file or directory whose path is relative with only normal components,
//! and the members total at most 512 MiB. Only then is a fresh directory created and the same
//! members unpacked into it, with no ownership, setuid/setgid/sticky bits, group/world write or
//! extended attributes carried over, and each member confined to that directory.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const VERSION: &str = "0.28.0";
/// semantic-conventions v1.45.0.
const REGISTRY_COMMIT: &str = "fb30ca17193b551473b1f43c315482918ab6987c";
const REGISTRY_SHA: &str = "aefd780086389034d492f3cbe52e180dd74e6057700ce1663c59d21c8a497818";
/// One pinned Weaver release asset: the platform it serves (`std::env::consts`), its triple and SHA-256.
struct Tool {
    os: &'static str,
    arch: &'static str,
    triple: &'static str,
    sha256: &'static str,
}

const TOOLS: &[Tool] = &[
    Tool {
        os: "linux",
        arch: "x86_64",
        triple: "x86_64-unknown-linux-musl",
        sha256: "69069769ec3509c358ddbfbc29ff9965590fe4f8dd8b03e1c1e1be1ae56122e8",
    },
    Tool {
        os: "linux",
        arch: "aarch64",
        triple: "aarch64-unknown-linux-musl",
        sha256: "55a47e3d6226a372570b65853e56413266c149aaa7716172bdffb0dc8422d544",
    },
    Tool {
        os: "macos",
        arch: "aarch64",
        triple: "aarch64-apple-darwin",
        sha256: "b334b37372325f77374b461fd6a11d38bc050122832eb83a9732fcd6831a5ab1",
    },
    Tool {
        os: "macos",
        arch: "x86_64",
        triple: "x86_64-apple-darwin",
        sha256: "40dd65d72b43bc97041b849203e450b322cd786629af8f926cfd2d05798d9ca4",
    },
];
/// The controller's read-only staging of the pinned Weaver executable and semconv model.
const STAGED: &str = "/opt/busbar-conformance/weaver";
const MAX_CAPTURE: u64 = 16 * 1024 * 1024;
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;
/// The declared member sizes an archive may total.
const MAX_UNPACKED: u64 = 512 * 1024 * 1024;
/// The decompressed tar stream (members plus headers and padding): a decompression-bomb bound.
const MAX_TAR_STREAM: u64 = 1024 * 1024 * 1024;
const WEAVER_TIMEOUT: Duration = Duration::from_secs(180);
/// The diagnostic run (ours, never gating): its counts never reach report.json passed/total.
const DIAGNOSTIC_NAME: &str =
    "weaver live-check, official semconv v1.45.0 base registry alone, diagnostic only";

type Res<T> = Result<T, String>;
type CountMaps<'a> = (&'a Map<String, Value>, &'a Map<String, Value>);

fn ctx<E: std::fmt::Display>(what: impl std::fmt::Display) -> impl FnOnce(E) -> String {
    move |error| format!("{what}: {error}")
}

fn digest(path: &Path) -> Res<String> {
    let mut file = File::open(path).map_err(ctx(format!("open {}", path.display())))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(ctx(format!("read {}", path.display())))?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Every object's keys in sorted order, whatever map the serde_json build uses.
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

fn write(path: &Path, value: Value) -> Res<()> {
    let text = serde_json::to_string_pretty(&sorted(value)).map_err(ctx("serialise"))?;
    fs::write(path, text + "\n").map_err(ctx(format!("write {}", path.display())))
}

fn read_json(path: &Path) -> Res<Value> {
    let text = fs::read_to_string(path).map_err(ctx(format!("read {}", path.display())))?;
    serde_json::from_str(&text).map_err(ctx(format!("parse {}", path.display())))
}

/// Python-style truthiness, as the evaluation criteria were stated.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn is_number(value: &Value, want: i64) -> bool {
    value.is_number() && value.as_f64() == Some(want as f64)
}

// ---- provisioning ------------------------------------------------------------------------------

/// The SHA-256 pin and the size bound of a downloaded archive.
fn verify_download(target: &Path, expected: &str) -> Res<()> {
    let size = fs::metadata(target)
        .map_err(ctx(format!("stat {}", target.display())))?
        .len();
    if size > MAX_DOWNLOAD {
        return Err("instrument download exceeds 128 MiB".into());
    }
    if digest(target)? != expected {
        return Err("instrument archive checksum mismatch".into());
    }
    Ok(())
}

/// Download `url` (HTTPS only, redirects included) into a new file, then verify its pin.
fn fetch(url: &str, expected: &str, target: &Path) -> Res<()> {
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(ctx(format!("create {}", target.display())))?;
    let output = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "60",
            "--speed-limit",
            "1",
            "--speed-time",
            "60",
            "--max-time",
            "900",
            "--max-filesize",
        ])
        .arg(MAX_DOWNLOAD.to_string())
        .arg("--")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(Stdio::piped())
        .output()
        .map_err(ctx("run curl"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr: String = stderr.trim().chars().take(500).collect();
        return Err(format!("instrument download failed: {stderr}"));
    }
    verify_download(target, expected)
}

#[derive(Clone, Copy)]
enum Compression {
    Gzip,
    Xz,
}

/// Copy at most [`MAX_TAR_STREAM`] bytes; more is refused.
fn bounded_copy(source: &mut impl Read, target: &Path) -> Res<()> {
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(ctx(format!("create {}", target.display())))?;
    let copied = io::copy(&mut source.take(MAX_TAR_STREAM + 1), &mut out)
        .map_err(ctx("decompress instrument archive"))?;
    if copied > MAX_TAR_STREAM {
        return Err(
            "unsafe or oversized instrument archive: decompressed stream exceeds 1 GiB".into(),
        );
    }
    out.flush().map_err(ctx("flush decompressed archive"))
}

/// The archive's tar stream, decompressed into `target`.
fn decompress(archive: &Path, compression: Compression, target: &Path) -> Res<()> {
    match compression {
        Compression::Gzip => {
            let file = File::open(archive).map_err(ctx(format!("open {}", archive.display())))?;
            bounded_copy(&mut flate2::read::MultiGzDecoder::new(file), target)
        }
        Compression::Xz => {
            let mut child = Command::new("xz")
                .args(["--decompress", "--stdout", "--"])
                .arg(archive)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(ctx("xz(1) is required to unpack the pinned Weaver archive"))?;
            let copied = bounded_copy(child.stdout.as_mut().expect("piped stdout"), target);
            if copied.is_err() {
                let _ = child.kill();
            }
            let status = child.wait().map_err(ctx("wait for xz"))?;
            copied?;
            if !status.success() {
                return Err(format!(
                    "xz could not decompress the instrument archive ({status})"
                ));
            }
            Ok(())
        }
    }
}

/// Relative, with only normal (or `.`) components and at least one normal one.
fn confined(path: &Path) -> bool {
    let mut normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => normal = true,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => return false,
        }
    }
    normal
}

/// Whether this member is archive metadata (a pax global header), never unpacked.
fn metadata_only(entry: &tar::Entry<'_, File>) -> bool {
    entry.header().entry_type().is_pax_global_extensions()
}

/// Refuse a member that is not a plain file or directory confined to the destination.
fn check_member(entry: &tar::Entry<'_, File>) -> Res<()> {
    let kind = entry.header().entry_type();
    let path = entry
        .path()
        .map_err(ctx("unsafe instrument archive member name"))?;
    let link = entry
        .link_name()
        .map_err(ctx("unsafe instrument archive link name"))?;
    if !(kind.is_file() || kind.is_dir()) || link.is_some() || !confined(&path) {
        return Err(format!(
            "unsafe or oversized instrument archive: member {:?} ({kind:?})",
            path.display()
                .to_string()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    Ok(())
}

/// List every member of the tar stream before anything is extracted.
fn validate(tar_path: &Path, limit: u64) -> Res<()> {
    let file = File::open(tar_path).map_err(ctx(format!("open {}", tar_path.display())))?;
    let mut archive = tar::Archive::new(file);
    let mut size: u64 = 0;
    let mut members = 0usize;
    for entry in archive
        .entries()
        .map_err(ctx("unreadable instrument archive"))?
    {
        let entry = entry.map_err(ctx("unreadable instrument archive"))?;
        if metadata_only(&entry) {
            continue;
        }
        check_member(&entry)?;
        size = size.saturating_add(entry.size());
        if size > limit {
            return Err(
                "unsafe or oversized instrument archive: members exceed the size bound".into(),
            );
        }
        members += 1;
    }
    if members == 0 {
        return Err("instrument archive holds no members".into());
    }
    Ok(())
}

/// Unpack a validated tar stream into the fresh `destination`.
fn extract(tar_path: &Path, destination: &Path) -> Res<()> {
    fs::create_dir(destination).map_err(ctx(format!("create {}", destination.display())))?;
    let file = File::open(tar_path).map_err(ctx(format!("open {}", tar_path.display())))?;
    let mut archive = tar::Archive::new(file);
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);
    archive.set_overwrite(false);
    archive.set_mask(0o022);
    for entry in archive
        .entries()
        .map_err(ctx("unreadable instrument archive"))?
    {
        let mut entry = entry.map_err(ctx("unreadable instrument archive"))?;
        if metadata_only(&entry) {
            continue;
        }
        check_member(&entry)?;
        let unpacked = entry
            .unpack_in(destination)
            .map_err(ctx("unpack instrument archive"))?;
        if !unpacked {
            return Err("unsafe instrument archive: a member escapes its destination".into());
        }
    }
    Ok(())
}

/// Decompress, validate every member, and only then unpack into a new `destination`.
fn unpack(archive: &Path, compression: Compression, destination: &Path, limit: u64) -> Res<()> {
    let stream = archive.with_extension("tar-stream");
    // A failed or oversized decompression leaves a partial stream; it is removed with the rest.
    let result = decompress(archive, compression, &stream)
        .and_then(|()| validate(&stream, limit))
        .and_then(|()| extract(&stream, destination));
    let _ = fs::remove_file(&stream);
    result
}

type Fetch<'a> = &'a dyn Fn(&str, &str, &Path) -> Res<()>;

/// The pinned Weaver executable and the official semconv model directory.
fn provision(work: &Path, staged: Option<&Path>, fetch: Fetch<'_>) -> Res<(PathBuf, PathBuf)> {
    if let Some(root) = staged {
        let (tool, registry) = (root.join("weaver"), root.join("registry"));
        let tool_ok = fs::symlink_metadata(&tool).is_ok_and(|m| {
            use std::os::unix::fs::PermissionsExt as _;
            m.file_type().is_file() && m.permissions().mode() & 0o111 != 0
        });
        let registry_ok = fs::symlink_metadata(&registry).is_ok_and(|m| m.file_type().is_dir());
        if !(tool_ok && registry_ok) {
            return Err("controller did not stage the pinned offline Weaver inputs".into());
        }
        return Ok((tool, registry));
    }
    let platform = (std::env::consts::OS, std::env::consts::ARCH);
    let &Tool {
        triple,
        sha256: sha,
        ..
    } = TOOLS
        .iter()
        .find(|tool| (tool.os, tool.arch) == platform)
        .ok_or_else(|| format!("no pinned Weaver {VERSION} build for {platform:?}"))?;
    let archive = work.join("weaver.tar.xz");
    fetch(
        &format!("https://github.com/open-telemetry/weaver/releases/download/v{VERSION}/weaver-{triple}.tar.xz"),
        sha,
        &archive,
    )?;
    unpack(&archive, Compression::Xz, &work.join("tool"), MAX_UNPACKED)?;
    let registry = work.join("semconv.tar.gz");
    fetch(
        &format!("https://codeload.github.com/open-telemetry/semantic-conventions/tar.gz/{REGISTRY_COMMIT}"),
        REGISTRY_SHA,
        &registry,
    )?;
    unpack(
        &registry,
        Compression::Gzip,
        &work.join("registry"),
        MAX_UNPACKED,
    )?;
    Ok((
        work.join("tool")
            .join(format!("weaver-{triple}"))
            .join("weaver"),
        work.join("registry")
            .join(format!("semantic-conventions-{REGISTRY_COMMIT}"))
            .join("model"),
    ))
}

/// busbar-semconv, our published registry (origin ours): its version and every published file's sha256.
const BUSBAR_SEMCONV_PIN: &str = include_str!("busbar-semconv.pin");
/// The generic package the pinned version is published to (busbar-export-otlp, project 14).
const BUSBAR_SEMCONV_PACKAGE: &str =
    "https://github.com/api/v4/projects/14/packages/generic/busbar-semconv";
/// A parsed [`BUSBAR_SEMCONV_PIN`].
struct Pin {
    version: String,
    /// `(file name, sha256)` in publication order.
    files: Vec<(String, String)>,
}

/// The pin file: `version<TAB>x.y.z`, then one `name<TAB>sha256` row per published file; `#` comments.
fn parse_pin(text: &str) -> Res<Pin> {
    let mut version = None;
    let mut files: Vec<(String, String)> = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (key, value) = line
            .split_once('\t')
            .ok_or_else(|| format!("busbar-semconv pin: malformed row {line:?}"))?;
        if key == "version" {
            let parts: Vec<&str> = value.split('.').collect();
            if version.is_some()
                || parts.len() != 3
                || !parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(format!("busbar-semconv pin: bad version {value:?}"));
            }
            version = Some(value.to_owned());
            continue;
        }
        let plain = !key.is_empty()
            && !key.starts_with('.')
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
        let sha = value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !plain || !sha || files.iter().any(|(n, _)| n == key) {
            return Err(format!("busbar-semconv pin: bad file row {line:?}"));
        }
        files.push((key.to_owned(), value.to_owned()));
    }
    let version = version.ok_or("busbar-semconv pin: no version")?;
    if !files.iter().any(|(n, _)| n == "manifest.yaml") {
        return Err("busbar-semconv pin: no manifest.yaml".into());
    }
    Ok(Pin { version, files })
}

/// Our published registry, resolved by its pinned version and sha256s (never from the working tree), in
/// `work/gating/busbar-semconv-<version>`. Its manifest names the official registry by an absolute,
/// commit-pinned upstream URL (Weaver's own manifest dependency mechanism; Weaver fetches it itself).
/// Under protected CI the controller's staging
/// (`<staged>/busbar-semconv/<version>/`) is read and nothing is downloaded; otherwise each file is
/// fetched from the generic package. Every file is held to its pin either way. Returns the registry
/// directory and its provenance record.
fn busbar_registry(work: &Path, staged: Option<&Path>, fetch: Fetch<'_>) -> Res<(PathBuf, Value)> {
    let pin = parse_pin(BUSBAR_SEMCONV_PIN)?;
    let gating = work.join("gating");
    fs::create_dir(&gating).map_err(ctx(format!("create {}", gating.display())))?;
    let directory = gating.join(format!("busbar-semconv-{}", pin.version));
    fs::create_dir(&directory).map_err(ctx(format!("create {}", directory.display())))?;
    let mut digests = Map::new();
    for (name, sha) in &pin.files {
        let target = directory.join(name);
        match staged {
            Some(root) => {
                let source = root.join("busbar-semconv").join(&pin.version).join(name);
                let regular = fs::symlink_metadata(&source).is_ok_and(|m| m.file_type().is_file());
                if !regular {
                    return Err(format!(
                        "controller did not stage the pinned busbar-semconv {} file {name}",
                        pin.version
                    ));
                }
                fs::copy(&source, &target).map_err(ctx(format!("copy {}", source.display())))?;
                verify_download(&target, sha)?;
            }
            None => fetch(
                &format!("{BUSBAR_SEMCONV_PACKAGE}/{}/{name}", pin.version),
                sha,
                &target,
            )?,
        }
        digests.insert(name.clone(), json!(sha));
    }
    let provenance = json!({
        "name": "busbar-semconv",
        "version": pin.version.as_str(),
        "origin": "ours",
        "package": format!("{BUSBAR_SEMCONV_PACKAGE}/{}", pin.version),
        "source": if staged.is_some() { "controller staging" } else { "generic package download" },
        "sha256": digests,
    });
    Ok((directory, provenance))
}

// ---- samples -----------------------------------------------------------------------------------

/// One OTLP AnyValue as a Weaver sample value and its declared primitive type, if any.
fn any_value(value: &Value) -> Res<(Value, Option<String>)> {
    let map = match value {
        Value::Null => return Ok((Value::Null, None)),
        Value::Object(map) if map.is_empty() => return Ok((Value::Null, None)),
        Value::Object(map) if map.len() == 1 => map,
        _ => return Err("ambiguous/empty OTLP attribute value".into()),
    };
    let (key, data) = map.iter().next().expect("one entry");
    match (key.as_str(), data) {
        ("stringValue", Value::String(_)) => Ok((data.clone(), Some("string".into()))),
        ("boolValue", Value::Bool(_)) => Ok((data.clone(), Some("boolean".into()))),
        ("intValue", Value::String(text)) => text
            .parse::<i64>()
            .map(|n| (json!(n), Some("int".into())))
            .map_err(|_| "OTLP intValue is not an int64".into()),
        ("intValue", Value::Number(n)) if n.is_i64() || n.is_u64() => n
            .as_i64()
            .map(|n| (json!(n), Some("int".into())))
            .ok_or_else(|| "OTLP intValue is not an int64".into()),
        ("doubleValue", Value::Number(_)) => Ok((data.clone(), Some("double".into()))),
        ("arrayValue", Value::Object(array)) => {
            let empty = Vec::new();
            let items = match array.get("values") {
                None => &empty,
                Some(Value::Array(items)) => items,
                Some(_) => return Err("OTLP arrayValue.values is not a list".into()),
            };
            let elements = items.iter().map(any_value).collect::<Res<Vec<_>>>()?;
            let mut kinds: Vec<&Option<String>> = elements.iter().map(|(_, k)| k).collect();
            kinds.sort();
            kinds.dedup();
            let values = Value::Array(elements.iter().map(|(v, _)| v.clone()).collect());
            match kinds.as_slice() {
                [Some(kind)] if !kind.ends_with("[]") => Ok((values, Some(format!("{kind}[]")))),
                // Weaver permits a value without a declared primitive type. Preserve
                // heterogeneous/null arrays verbatim instead of dropping or coercing them.
                _ => Ok((values, None)),
            }
        }
        _ => Err("OTLP attribute cannot be represented losslessly as a Weaver sample".into()),
    }
}

/// `object[key]`, defaulting when absent; present-but-wrong types are refused.
fn field<'a>(object: &'a Value, key: &str, default: &'a Value) -> Res<&'a Value> {
    match object {
        Value::Object(map) => Ok(map.get(key).unwrap_or(default)),
        _ => Err(format!(
            "malformed OTLP capture: expected an object holding {key:?}"
        )),
    }
}

fn required<'a>(object: &'a Value, key: &str) -> Res<&'a Value> {
    object
        .get(key)
        .ok_or_else(|| format!("malformed OTLP capture: missing {key:?}"))
}

fn list(value: &Value, what: &str) -> Res<Vec<Value>> {
    value
        .as_array()
        .cloned()
        .ok_or_else(|| format!("malformed OTLP capture: {what} is not a list"))
}

fn attributes(values: &Value) -> Res<Vec<Value>> {
    list(values, "attributes")?
        .iter()
        .map(|item| {
            let name = match item.get("key") {
                Some(Value::String(name)) if !name.is_empty() => name,
                _ => return Err("missing OTLP attribute key".to_string()),
            };
            let (value, kind) = any_value(required(item, "value")?)?;
            Ok(json!({"name": name, "value": value, "type": kind}))
        })
        .collect()
}

/// Every span/resource/scope/event/link attribute, preserved without renaming.
fn samples(capture: &Path) -> Res<(Vec<Value>, usize)> {
    let refused = || "missing, indirect, or oversized actual exporter capture".to_string();
    let meta = fs::symlink_metadata(capture).map_err(|_| refused())?;
    if !meta.file_type().is_file() || meta.len() > MAX_CAPTURE {
        return Err(refused());
    }
    let text = fs::read_to_string(capture).map_err(ctx("read actual exporter capture"))?;
    let (empty_object, empty_list, zero) = (json!({}), json!([]), json!(0));
    let mut output = Vec::new();
    let mut spans = 0usize;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let request: Value = serde_json::from_str(line).map_err(ctx("parse OTLP capture line"))?;
        for resource in list(required(&request, "resourceSpans")?, "resourceSpans")? {
            let held = field(&resource, "resource", &empty_object)?;
            output.push(json!({"resource": {"attributes": attributes(field(held, "attributes", &empty_list)?)?}}));
            for scope in list(required(&resource, "scopeSpans")?, "scopeSpans")? {
                // Weaver's JSON form cannot associate a resource/scope with a span;
                // check scope attributes individually instead of discarding them.
                let held = field(&scope, "scope", &empty_object)?;
                for attribute in attributes(field(held, "attributes", &empty_list)?)? {
                    output.push(json!({"attribute": attribute}));
                }
                for span in list(required(&scope, "spans")?, "spans")? {
                    spans += 1;
                    let kind = match field(&span, "kind", &zero)?.as_u64() {
                        Some(0 | 1) => "internal",
                        Some(2) => "server",
                        Some(3) => "client",
                        Some(4) => "producer",
                        Some(5) => "consumer",
                        _ => return Err("OTLP span kind is not 0..=5".into()),
                    };
                    let status = field(&span, "status", &empty_object)?;
                    let code = match field(status, "code", &zero)?.as_u64() {
                        Some(0) => "unset",
                        Some(1) => "ok",
                        Some(2) => "error",
                        _ => return Err("OTLP status code is not 0..=2".into()),
                    };
                    let message = field(status, "message", &Value::Null)?;
                    let message = if message.is_null() {
                        json!("")
                    } else {
                        message.clone()
                    };
                    let events = list(field(&span, "events", &empty_list)?, "events")?
                        .iter()
                        .map(|e| {
                            Ok(json!({"name": required(e, "name")?,
                                      "attributes": attributes(field(e, "attributes", &empty_list)?)?}))
                        })
                        .collect::<Res<Vec<_>>>()?;
                    let links = list(field(&span, "links", &empty_list)?, "links")?
                        .iter()
                        .map(|l| Ok(json!({"attributes": attributes(field(l, "attributes", &empty_list)?)?})))
                        .collect::<Res<Vec<_>>>()?;
                    output.push(json!({"span": {
                        "name": required(&span, "name")?,
                        "kind": kind,
                        "status": {"code": code, "message": message},
                        "attributes": attributes(field(&span, "attributes", &empty_list)?)?,
                        "span_events": events,
                        "span_links": links,
                    }}));
                }
            }
        }
    }
    if spans == 0 {
        return Err("actual exporter capture contains no spans".into());
    }
    Ok((output, spans))
}

// ---- evaluation --------------------------------------------------------------------------------

fn count_map<'a>(statistics: &'a Value, key: &str) -> Res<&'a Map<String, Value>> {
    statistics
        .get(key)
        .and_then(Value::as_object)
        .filter(|counts| counts.values().all(Value::is_u64))
        .ok_or_else(|| {
            format!("Weaver statistics.{key} must be an object of nonnegative integer counts")
        })
}

/// The fields used for the verdict from Weaver v0.28.0's cumulative statistics.
fn report_counts(report: &Value, expected_samples: usize) -> Res<CountMaps<'_>> {
    let reported = report
        .get("samples")
        .and_then(Value::as_array)
        .map(Vec::len);
    let statistics = &report["statistics"];
    let total = statistics.get("total_entities").and_then(Value::as_u64);
    if reported != Some(expected_samples) || !total.is_some_and(|count| count > 0) {
        return Err("Weaver produced incomplete/empty assessment".into());
    }
    Ok((
        count_map(statistics, "advice_level_counts")?,
        count_map(statistics, "advice_type_counts")?,
    ))
}

/// The report.json case counts, as Weaver itself graded them: `(entities, violating)`, where each
/// entity (span, event, resource, attribute) it checked is one case, and a case fails when Weaver's
/// highest advice for it is a violation (`statistics.highest_advice_level_counts.violation`).
fn entity_counts(report: &Value) -> Res<(u64, u64)> {
    let statistics = &report["statistics"];
    let total = statistics
        .get("total_entities")
        .and_then(Value::as_u64)
        .ok_or("Weaver statistics.total_entities must be a nonnegative integer")?;
    let violating = count_map(statistics, "highest_advice_level_counts")?
        .get("violation")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    if violating > total {
        return Err(format!(
            "Weaver statistics.highest_advice_level_counts.violation {violating} exceeds total_entities {total}"
        ));
    }
    Ok((total, violating))
}

/// The official control held: no violation on a known-good sample.
fn control_held(control: &Value) -> bool {
    is_number(&control["exit_code"], 0) && !truthy(&control["violations"])
}

/// The official judge graded the planted type_mismatch red, and nothing else.
fn negative_held(negative: &Value) -> bool {
    is_number(&negative["exit_code"], 1)
        && is_number(&negative["advice_type_counts"]["type_mismatch"], 1)
        && is_number(&negative["violations"], 1)
}

/// One evaluation's `(entities, violating)` counts as recorded in `assessment[key]`; `(0, 0)` when
/// that run never evaluated.
fn run_counts(assessment: &Map<String, Value>, key: &str) -> (u64, u64) {
    assessment.get(key).map_or((0, 0), |s| {
        let total = s["entities"].as_u64().unwrap_or_default();
        (
            total,
            s["violating_entities"].as_u64().unwrap_or(total).min(total),
        )
    })
}

/// `$CONFORMANCE_OUT/report.json` (busbar.conformance.report/1) from the evaluations recorded in
/// `assessment`: the GATING run's entity counts (`assessment.gating`, never any other run's) and
/// both controls' states (`not-run` when a leg never evaluated). The report is third-party
/// conformance (`kind` conformance, `origin` third-party): unmodified Weaver with its built-in
/// policies. A diagnostic run (`assessment.diagnostic`) is ours and never gating: its counts are
/// reported in the separate `diagnostic` field, never in passed/total/failed. `suite.commit` is the
/// pinned semantic-conventions registry commit Weaver judges against.
fn suite_report(assessment: &Map<String, Value>) -> Value {
    let control = match assessment.get("control") {
        None => "not-run",
        Some(c) if control_held(c) => "pass",
        Some(_) => "fail",
    };
    let negative = match assessment.get("negative") {
        None => "not-run",
        Some(n) if negative_held(n) => "graded-red",
        Some(_) => "not-red",
    };
    let (total, failed) = run_counts(assessment, "gating");
    let diagnostic = assessment.get("diagnostic").map(|_| {
        let (entities, violating) = run_counts(assessment, "diagnostic");
        json!({
            "kind": "ours",
            "origin": "ours",
            "gating": false,
            "name": DIAGNOSTIC_NAME,
            "entities": entities,
            "violating_entities": violating,
        })
    });
    json!({
        "schema": "busbar.conformance.report/1",
        "kind": "conformance",
        "origin": "third-party",
        "suite": {"name": "weaver registry live-check", "version": VERSION, "commit": REGISTRY_COMMIT},
        "passed": total - failed,
        "total": total,
        "failed": failed,
        "skipped": 0,
        "controls": {"control": control, "negative_control": negative, "baseline": null},
        "diagnostic": diagnostic,
    })
}

/// One official `weaver registry live-check` over `sample`, with its report's required shape, run from
/// `cwd` (where a registry's relative manifest dependency paths resolve).
fn evaluate(
    tool: &Path,
    registry: &Path,
    cwd: &Path,
    name: &str,
    sample: &[Value],
    evidence: &Path,
) -> Res<Value> {
    let input = evidence.join(format!("{name}-samples.json"));
    write(&input, Value::Array(sample.to_vec()))?;
    let config = evidence.join("weaver.toml");
    // Never inherit a caller's finding filters/config discovery.
    fs::write(&config, "").map_err(ctx("write weaver.toml"))?;
    let directory = evidence.join(name);
    let log =
        File::create(evidence.join(format!("{name}.log"))).map_err(ctx("create Weaver log"))?;
    let mut child = Command::new(tool)
        .current_dir(cwd)
        .args(["registry", "live-check", "--config"])
        .arg(&config)
        .arg("--registry")
        .arg(registry)
        .arg("--input-source")
        .arg(&input)
        .args(["--input-format", "json", "--format", "json", "--output"])
        .arg(&directory)
        .args([
            "--no-stream",
            "--include-unreferenced",
            "--fail-on",
            "violation",
        ])
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(ctx("share Weaver log"))?)
        .stderr(log)
        .spawn()
        .map_err(ctx(format!("run {}", tool.display())))?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(ctx("wait for Weaver"))? {
            break status;
        }
        if started.elapsed() > WEAVER_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{name}: Weaver exceeded {}s",
                WEAVER_TIMEOUT.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let rc = status.code().unwrap_or_else(|| {
        use std::os::unix::process::ExitStatusExt as _;
        -status.signal().unwrap_or(0)
    });
    let report_path = directory.join("live_check.json");
    let report = read_json(&report_path)?;
    let (levels, types) = report_counts(&report, sample.len()).map_err(ctx(name))?;
    let (entities, violating) = entity_counts(&report).map_err(ctx(name))?;
    Ok(json!({
        "exit_code": rc,
        "entities": entities,
        "violating_entities": violating,
        "violations": levels.get("violation").and_then(Value::as_u64).unwrap_or_default(),
        "advice_level_counts": levels,
        "advice_type_counts": types,
        "report_sha256": digest(&report_path)?,
        // Weaver's own cumulative statistics, copied verbatim.
        "entities_run": report["statistics"]["total_entities"],
        "entities_without_advice": report["statistics"]
            .get("no_advice_count")
            .cloned()
            .unwrap_or(Value::Null),
    }))
}

/// Everything after the evidence directories exist; any error is the verdict's reason.
///
/// THE GATING RUN is unmodified Weaver (built-in policies, no advice policies, no filters, empty config)
/// against our published busbar-semconv registry, which depends on the unmodified official semantic
/// conventions v1.45.0 through Weaver's own manifest dependency mechanism. Its counts are report.json's.
/// Both controls run against that same gating registry. The official base registry alone is run once more
/// as a DIAGNOSTIC (ours, never gating): it shows which findings the busbar registry accounts for.
fn assess(
    out: &Path,
    work: &Path,
    evidence: &Path,
    assessment: &mut Map<String, Value>,
) -> Res<(bool, String)> {
    let staged = std::env::var_os("CONFORMANCE_CAPABILITIES").map(|_| Path::new(STAGED));
    let (tool, official) = provision(work, staged, &fetch)?;
    let (gating, provenance) = busbar_registry(work, staged, &fetch)?;
    let cwd = gating.parent().ok_or("the gating registry has no parent")?;
    assessment.insert(
        "registries".into(),
        json!([
            {"name": "semantic-conventions", "version": "1.45.0", "commit": REGISTRY_COMMIT,
             "sha256": REGISTRY_SHA, "origin": "third-party", "modified": false,
             "gating_source": format!("https://github.com/open-telemetry/semantic-conventions/archive/{REGISTRY_COMMIT}.tar.gz[model], fetched by Weaver from the busbar-semconv manifest")},
            provenance,
        ]),
    );
    let control = vec![
        json!({"attribute": {"name": "service.name", "value": "busbar-control", "type": "string"}}),
    ];
    let negative = vec![json!({"attribute": {"name": "service.name", "value": 42, "type": "int"}})];
    let control = evaluate(&tool, &gating, cwd, "control", &control, evidence)?;
    let negative = evaluate(&tool, &gating, cwd, "negative", &negative, evidence)?;
    assessment.insert("control".into(), control.clone());
    assessment.insert("negative".into(), negative.clone());
    if !control_held(&control) {
        return Err("official service.name control failed".into());
    }
    if !negative_held(&negative) {
        return Err("official judge did not identify the planted type_mismatch".into());
    }
    let prior = out
        .parent()
        .ok_or("CONFORMANCE_OUT has no parent")?
        .join("otlp");
    let verdict = read_json(&prior.join("verdict.json"))?;
    if verdict.get("suite") != Some(&json!("otlp"))
        || verdict.get("status") != Some(&json!("pass"))
        || verdict.get("armed") != Some(&json!(true))
    {
        return Err(
            "this invocation's real OTLP exporter/Collector evaluation did not pass".into(),
        );
    }
    let capture = prior.join("work/subject/traces.json");
    let (sample, count) = samples(&capture)?;
    assessment.insert("capture_sha256".into(), json!(digest(&capture)?));
    assessment.insert(
        "source_verdict_sha256".into(),
        json!(digest(&prior.join("verdict.json"))?),
    );
    assessment.insert("spans".into(), json!(count));
    let run = evaluate(&tool, &gating, cwd, "gating", &sample, evidence)?;
    assessment.insert("gating".into(), run.clone());
    assessment.insert("gating_origin".into(), json!("third-party"));
    let diagnostic = evaluate(
        &tool,
        &official,
        cwd,
        "diagnostic-base-only",
        &sample,
        evidence,
    )?;
    assessment.insert("diagnostic".into(), diagnostic.clone());
    assessment.insert("diagnostic_name".into(), json!(DIAGNOSTIC_NAME));
    assessment.insert("diagnostic_origin".into(), json!("ours"));
    Ok(gate(count, &run, &diagnostic))
}

/// The gating verdict and its reason from the gating run's own report; the diagnostic is reported only.
fn gate(count: usize, gating: &Value, diagnostic: &Value) -> (bool, String) {
    let pass = is_number(&gating["exit_code"], 0) && is_number(&gating["violations"], 0);
    let reason = format!(
        "GATING (third-party, unmodified Weaver {VERSION}, built-in policies): official semconv v1.45.0 \
         + published busbar-semconv registry (origin ours): {} entities run, {} violations; {count} \
         actual exported spans. Diagnostic, origin ours, not gating (official base registry alone): {} \
         violations; traces only",
        gating["entities_run"], gating["violations"], diagnostic["violations"]
    );
    (pass, reason)
}

/// The suite: writes `evidence/assessment.json`, `report.json` and `verdict.json` under
/// `CONFORMANCE_OUT`.
fn run() -> Res<bool> {
    let out = PathBuf::from(std::env::var_os("CONFORMANCE_OUT").ok_or("CONFORMANCE_OUT is unset")?);
    fs::create_dir_all(&out).map_err(ctx("create CONFORMANCE_OUT"))?;
    let out = out.canonicalize().map_err(ctx("resolve CONFORMANCE_OUT"))?;
    let evidence = out.join("evidence");
    fs::create_dir(&evidence).map_err(ctx("create evidence directory"))?;
    let work = out.join("work");
    fs::create_dir(&work).map_err(ctx("create work directory"))?;
    let criteria = "Unmodified official Weaver policies; fail-on violation; all advice retained";
    let mut assessment = Map::new();
    assessment.insert("weaver_version".into(), json!(VERSION));
    assessment.insert("semconv_commit".into(), json!(REGISTRY_COMMIT));
    assessment.insert("scope".into(), json!("Actual exporter span/resource/event/link attributes against official OTel plus declared Busbar custom metadata; no metrics/logs, certification, or full instrumentation coverage claim"));
    assessment.insert("criteria".into(), json!(criteria));
    let (pass, reason) = match assess(&out, &work, &evidence, &mut assessment) {
        Ok((pass, reason)) => (pass, reason),
        Err(error) => (
            false,
            format!("Weaver evaluation unavailable or incomplete: {error}"),
        ),
    };
    let status = if pass { "pass" } else { "fail" };
    assessment.insert("status".into(), json!(status));
    assessment.insert("reason".into(), json!(reason));
    write(&out.join("report.json"), suite_report(&assessment))?;
    write(&evidence.join("assessment.json"), Value::Object(assessment))?;
    write(
        &out.join("verdict.json"),
        json!({
            "suite": "otel-semconv-weaver", "status": status, "armed": true,
            "standard": "OpenTelemetry semantic conventions v1.45.0 (exported traces) plus the published busbar-semconv registry (origin ours) through Weaver's manifest dependencies; verdict is that unmodified Weaver run",
            "plan": format!("{criteria}; positive and invalid-type controls; actual captured exporter spans"),
            "spec_version": format!("Weaver {VERSION}; semantic-conventions v1.45.0 ({REGISTRY_COMMIT}); busbar-semconv {} (origin ours)", parse_pin(BUSBAR_SEMCONV_PIN).map(|p| p.version).unwrap_or_default()),
            "reason": reason,
        }),
    )?;
    println!("{reason}");
    Ok(pass)
}

#[test]
#[ignore = "invoked explicitly by testing/weaver-conformance/run.sh"]
fn weaver_conformance() {
    match run() {
        Ok(pass) => assert!(
            pass,
            "the Weaver evaluation did not pass (see verdict.json)"
        ),
        Err(error) => panic!("the Weaver rig could not run: {error}"),
    }
}

// ---- the rig's own targeted tests ----------------------------------------------------------------

/// A fresh scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        let path = std::env::temp_dir().join(format!("weaver-rig-{tag}-{:016x}", hasher.finish()));
        fs::create_dir(&path).expect("a fresh scratch directory");
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn capture(root: &Path, spans: Value) -> PathBuf {
    let path = root.join("traces.json");
    // Collector emits one complete OTLP request per line.
    let request = json!({"resourceSpans": [{"resource": {"attributes": []}, "scopeSpans": [{"spans": spans}]}]});
    fs::write(&path, request.to_string() + "\n").unwrap();
    path
}

#[test]
fn actual_attribute_names_and_types_survive_without_semantic_rewriting() {
    let scratch = Scratch::new("names");
    let (sample, count) = samples(&capture(
        &scratch.0,
        json!([{"name": "request", "kind": 1, "attributes": [
            {"key": "pool", "value": {"stringValue": "main"}},
            {"key": "service.name", "value": {"intValue": "42"}},
            {"key": "array", "value": {"arrayValue": {"values": [{}, {"boolValue": true}, {"stringValue": "x"}]}}},
        ], "events": [{"name": "event", "attributes": [{"key": "e", "value": {"boolValue": false}}]}]}]),
    ))
    .unwrap();
    assert_eq!(count, 1);
    let span = &sample[1]["span"];
    assert_eq!(
        span["attributes"],
        json!([
            {"name": "pool", "value": "main", "type": "string"},
            {"name": "service.name", "value": 42, "type": "int"},
            {"name": "array", "value": [null, true, "x"], "type": null},
        ])
    );
    assert_eq!(
        span["span_events"][0]["attributes"][0]["value"],
        json!(false)
    );
    assert_eq!(span["kind"], json!("internal"));
    assert_eq!(span["status"], json!({"code": "unset", "message": ""}));
}

#[test]
fn no_spans_is_refused_even_when_resources_exist() {
    let scratch = Scratch::new("nospans");
    let error = samples(&capture(&scratch.0, json!([]))).unwrap_err();
    assert!(error.contains("no spans"), "{error}");
}

#[test]
fn indirect_capture_is_refused() {
    let scratch = Scratch::new("indirect");
    let target = capture(&scratch.0, json!([{"name": "request"}]));
    let link = scratch.0.join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let error = samples(&link).unwrap_err();
    assert!(error.contains("indirect"), "{error}");
}

#[test]
fn ambiguous_or_unsupported_wire_values_cannot_silently_disappear() {
    for value in [
        json!({"intValue": "1", "stringValue": "1"}),
        json!({"bytesValue": "YQ=="}),
        json!({"intValue": 1.5}),
    ] {
        assert!(any_value(&value).is_err(), "{value}");
    }
}

#[test]
fn confined_provision_uses_staged_inputs_without_network() {
    use std::os::unix::fs::PermissionsExt as _;
    let scratch = Scratch::new("staged");
    let tool = scratch.0.join("weaver");
    fs::write(&tool, "instrument").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o555)).unwrap();
    fs::create_dir(scratch.0.join("registry")).unwrap();
    let forbidden = |_: &str, _: &str, _: &Path| -> Res<()> { panic!("network forbidden") };
    assert_eq!(
        provision(&scratch.0, Some(&scratch.0), &forbidden).unwrap(),
        (tool, scratch.0.join("registry"))
    );
}

#[test]
fn missing_confined_inputs_fail_without_download_fallback() {
    let scratch = Scratch::new("unstaged");
    let forbidden = |_: &str, _: &str, _: &Path| -> Res<()> { panic!("network forbidden") };
    let error = provision(&scratch.0, Some(&scratch.0), &forbidden).unwrap_err();
    assert!(error.contains("pinned offline"), "{error}");
    // A staged symlink is not a staged executable.
    fs::create_dir(scratch.0.join("registry")).unwrap();
    std::os::unix::fs::symlink("/bin/sh", scratch.0.join("weaver")).unwrap();
    let error = provision(&scratch.0, Some(&scratch.0), &forbidden).unwrap_err();
    assert!(error.contains("pinned offline"), "{error}");
}

#[test]
fn empty_official_report_cannot_pass() {
    let report = json!({"samples": [], "statistics": {"total_entities": 0}});
    let error = report_counts(&report, 1).unwrap_err();
    assert!(error.contains("incomplete/empty"), "{error}");
}

#[test]
fn official_report_counts_require_the_pinned_statistics_shape() {
    let clean = json!({
        "samples": [{"attribute": {"name": "service.name"}}],
        "statistics": {
            "total_entities": 1,
            "advice_level_counts": {},
            "advice_type_counts": {"type_mismatch": 0}
        }
    });
    let (levels, types) = report_counts(&clean, 1).unwrap();
    assert!(levels.is_empty());
    assert_eq!(types["type_mismatch"], json!(0));

    for total in [
        json!(0),
        json!(-1),
        json!(1.0),
        json!(true),
        json!("1"),
        json!({"attribute": 1}),
    ] {
        let mut report = clean.clone();
        report["statistics"]["total_entities"] = total;
        assert!(report_counts(&report, 1).is_err(), "{report}");
    }
    for key in ["advice_level_counts", "advice_type_counts"] {
        for invalid in [
            Value::Null,
            json!([]),
            json!(0),
            json!({"violation": -1}),
            json!({"violation": 0.5}),
            json!({"violation": "1"}),
        ] {
            let mut report = clean.clone();
            report["statistics"][key] = invalid;
            let error = report_counts(&report, 1).unwrap_err();
            assert!(error.contains(key), "{error}");
        }
    }
}

#[test]
fn entity_counts_come_from_weavers_own_highest_advice_levels() {
    let report = |highest: Value| json!({"statistics": {"total_entities": 34, "highest_advice_level_counts": highest}});
    assert_eq!(
        entity_counts(&report(json!({"improvement": 22}))).unwrap(),
        (34, 0)
    );
    assert_eq!(
        entity_counts(&report(json!({"violation": 3, "improvement": 1}))).unwrap(),
        (34, 3)
    );
    for invalid in [
        Value::Null,
        json!({"violation": -1}),
        json!({"violation": 35}),
    ] {
        let error = entity_counts(&report(invalid)).unwrap_err();
        assert!(error.contains("highest_advice_level_counts"), "{error}");
    }
}

#[test]
fn the_suite_report_counts_graded_entities_and_states_both_controls() {
    let held = |subject: Value| {
        let mut a = Map::new();
        a.insert("control".into(), json!({"exit_code": 0, "violations": 0}));
        a.insert(
            "negative".into(),
            json!({"exit_code": 1, "violations": 1, "advice_type_counts": {"type_mismatch": 1}}),
        );
        a.insert("gating".into(), subject);
        a
    };
    let report = suite_report(&held(json!({"entities": 34, "violating_entities": 0})));
    assert_eq!(report["schema"], json!("busbar.conformance.report/1"));
    assert_eq!(report["suite"]["version"], json!(VERSION));
    assert_eq!(
        (
            &report["passed"],
            &report["total"],
            &report["failed"],
            &report["skipped"]
        ),
        (&json!(34), &json!(34), &json!(0), &json!(0))
    );
    assert_eq!(
        report["controls"],
        json!({"control": "pass", "negative_control": "graded-red", "baseline": null})
    );

    let report = suite_report(&held(json!({"entities": 34, "violating_entities": 2})));
    assert_eq!(
        (&report["passed"], &report["failed"]),
        (&json!(32), &json!(2))
    );

    let mut broken = held(json!({"entities": 34, "violating_entities": 0}));
    broken.insert("control".into(), json!({"exit_code": 1, "violations": 1}));
    broken.insert("negative".into(), json!({"exit_code": 0, "violations": 0}));
    let report = suite_report(&broken);
    assert_eq!(
        report["controls"],
        json!({"control": "fail", "negative_control": "not-red", "baseline": null})
    );

    let report = suite_report(&Map::new());
    assert_eq!(
        (&report["passed"], &report["total"]),
        (&json!(0), &json!(0))
    );
    assert_eq!(
        report["controls"],
        json!({"control": "not-run", "negative_control": "not-run", "baseline": null})
    );
}

#[test]
fn a_download_that_does_not_match_its_pin_is_refused() {
    let scratch = Scratch::new("pin");
    let archive = scratch.0.join("weaver.tar.xz");
    fs::write(&archive, b"not the pinned archive").unwrap();
    let error = verify_download(&archive, REGISTRY_SHA).unwrap_err();
    assert_eq!(error, "instrument archive checksum mismatch");
    let pinned = digest(&archive).unwrap();
    verify_download(&archive, &pinned).unwrap();
}

/// One test member: raw name bytes, type, mode, data, link name.
type Member<'a> = (&'a [u8], tar::EntryType, u32, &'a [u8], Option<&'a str>);

/// A gzip tar built member by member, header name bytes written unvalidated.
fn tar_gz(path: &Path, members: &[Member<'_>]) {
    let encoder =
        flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    for (name, kind, mode, data, link) in members {
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_entry_type(*kind);
        header.set_mode(*mode);
        header.set_size(data.len() as u64);
        if let Some(link) = link {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        builder.append(&header, *data).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap();
}

#[test]
fn a_plain_archive_unpacks_without_privileged_mode_bits() {
    use std::os::unix::fs::PermissionsExt as _;
    let scratch = Scratch::new("plain");
    let archive = scratch.0.join("tool.tar.gz");
    tar_gz(
        &archive,
        &[
            (
                b"pax_global_header",
                tar::EntryType::XGlobalHeader,
                0o644,
                b"52 comment=fb30ca17193b551473b1f43c315482918ab6987c\n",
                None,
            ),
            (b"weaver-x/", tar::EntryType::Directory, 0o777, b"", None),
            (
                b"./weaver-x/weaver",
                tar::EntryType::Regular,
                0o6777,
                b"instrument",
                None,
            ),
        ],
    );
    let destination = scratch.0.join("tool");
    unpack(&archive, Compression::Gzip, &destination, MAX_UNPACKED).unwrap();
    let tool = destination.join("weaver-x/weaver");
    assert_eq!(fs::read(&tool).unwrap(), b"instrument");
    let mode = fs::metadata(&tool).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        mode, 0o755,
        "setuid/setgid and group/world write are dropped: {mode:o}"
    );
    assert!(
        !destination.join("pax_global_header").exists(),
        "a pax global header is metadata"
    );
    assert!(
        !scratch.0.join("tool.tar-stream").exists(),
        "the decompressed stream is removed"
    );
}

#[test]
fn an_unsafe_member_refuses_the_whole_archive_before_anything_is_extracted() {
    let ok: Member<'_> = (
        b"weaver-x/weaver",
        tar::EntryType::Regular,
        0o755,
        b"instrument",
        None,
    );
    let cases: [(&str, Member<'_>); 8] = [
        (
            "absolute",
            (b"/etc/evil", tar::EntryType::Regular, 0o644, b"x", None),
        ),
        (
            "parent",
            (
                b"weaver-x/../../evil",
                tar::EntryType::Regular,
                0o644,
                b"x",
                None,
            ),
        ),
        (
            "bare parent",
            (b"..", tar::EntryType::Directory, 0o755, b"", None),
        ),
        (
            "symlink",
            (
                b"weaver-x/link",
                tar::EntryType::Symlink,
                0o777,
                b"",
                Some("/etc/passwd"),
            ),
        ),
        (
            "hardlink",
            (
                b"weaver-x/hard",
                tar::EntryType::Link,
                0o644,
                b"",
                Some("weaver-x/weaver"),
            ),
        ),
        (
            "char device",
            (b"weaver-x/tty", tar::EntryType::Char, 0o666, b"", None),
        ),
        (
            "block device",
            (b"weaver-x/disk", tar::EntryType::Block, 0o666, b"", None),
        ),
        (
            "fifo",
            (b"weaver-x/pipe", tar::EntryType::Fifo, 0o666, b"", None),
        ),
    ];
    for (label, unsafe_member) in cases {
        let scratch = Scratch::new("unsafe");
        let archive = scratch.0.join("tool.tar.gz");
        // The unsafe member comes LAST: validation must list everything before extracting.
        tar_gz(&archive, &[ok, unsafe_member]);
        let destination = scratch.0.join("tool");
        let error = unpack(&archive, Compression::Gzip, &destination, MAX_UNPACKED).unwrap_err();
        assert!(error.contains("unsafe"), "{label}: {error}");
        assert!(
            !destination.exists(),
            "{label}: nothing is extracted from a refused archive"
        );
    }
}

#[test]
fn members_beyond_the_size_bound_refuse_the_archive() {
    let scratch = Scratch::new("size");
    let archive = scratch.0.join("tool.tar.gz");
    tar_gz(
        &archive,
        &[
            (b"a", tar::EntryType::Regular, 0o644, b"0123456789", None),
            (b"b", tar::EntryType::Regular, 0o644, b"0123456789", None),
        ],
    );
    let destination = scratch.0.join("tool");
    let error = unpack(&archive, Compression::Gzip, &destination, 15).unwrap_err();
    assert!(error.contains("oversized"), "{error}");
    assert!(!destination.exists());
    unpack(&archive, Compression::Gzip, &destination, 20).unwrap();
}

/// A stream that fails to decompress leaves no partial `.tar-stream` behind.
#[test]
fn a_failed_decompression_removes_its_partial_stream() {
    let scratch = Scratch::new("corrupt");
    let archive = scratch.0.join("tool.tar.gz");
    // A gzip header followed by a body that is not deflate data.
    fs::write(
        &archive,
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03not deflate data at all",
    )
    .unwrap();
    let destination = scratch.0.join("tool");
    unpack(&archive, Compression::Gzip, &destination, MAX_UNPACKED).unwrap_err();
    assert!(!destination.exists());
    assert!(
        !scratch.0.join("tool.tar-stream").exists(),
        "a failed decompression removes its partial stream"
    );
}

// ---- the published busbar-semconv registry (origin ours) ------------------------------------------

/// The registry source this repository publishes as the generic package `busbar-semconv/<version>`.
fn registry_source(name: &str) -> Vec<u8> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testing/weaver-conformance/registry")
        .join(name);
    fs::read(&source).unwrap_or_else(|e| panic!("read {}: {e}", source.display()))
}

#[test]
fn the_busbar_registry_pin_names_a_version_and_every_published_file() {
    let pin = parse_pin(BUSBAR_SEMCONV_PIN).unwrap();
    assert_eq!(pin.version, "1.6.0");
    let names: Vec<&str> = pin.files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["manifest.yaml", "busbar.yaml"]);
    for bad in [
        "version\t1.6\nmanifest.yaml\tab\n",
        "manifest.yaml\t0000000000000000000000000000000000000000000000000000000000000000\n",
        "version\t1.6.0\n../busbar.yaml\t0000000000000000000000000000000000000000000000000000000000000000\n",
        "version\t1.6.0\n",
        "version\t1.6.0-rc\nbusbar.yaml\t0000000000000000000000000000000000000000000000000000000000000000\n",
    ] {
        assert!(parse_pin(bad).is_err(), "{bad:?}");
    }
}

/// A source edit without a new version (and its publication) is refused: the published bytes are immutable.
#[test]
fn the_registry_source_is_exactly_what_its_pin_publishes() {
    let pin = parse_pin(BUSBAR_SEMCONV_PIN).unwrap();
    for (name, sha) in &pin.files {
        let mut hasher = Sha256::new();
        hasher.update(registry_source(name));
        assert_eq!(&format!("{:x}", hasher.finalize()), sha, "{name}");
    }
}

/// Weaver's own dependency mechanism: the published manifest declares the official registry by its schema
/// URL, at the path the rig provisions beside it.
#[test]
fn the_published_manifest_depends_on_the_pinned_official_registry() {
    let manifest = String::from_utf8(registry_source("manifest.yaml")).unwrap();
    let pin = parse_pin(BUSBAR_SEMCONV_PIN).unwrap();
    assert!(manifest.contains(&format!(
        "schema_url: https://forge.example/schemas/busbar-semconv/{}\n",
        pin.version
    )));
    assert!(manifest.contains("file_format: definition_manifest/2.0\n"));
    assert!(manifest.contains("  - schema_url: https://opentelemetry.io/schemas/1.45.0\n"));
}

#[test]
fn the_published_registry_is_resolved_by_version_and_sha_never_from_the_working_tree() {
    use std::cell::RefCell;
    let pin = parse_pin(BUSBAR_SEMCONV_PIN).unwrap();

    // Downloaded: one fetch per published file, at the package URL for the pinned version, held to its pin.
    let scratch = Scratch::new("published");
    let asked = RefCell::new(Vec::new());
    let fetch = |url: &str, sha: &str, target: &Path| -> Res<()> {
        asked.borrow_mut().push((url.to_owned(), sha.to_owned()));
        let name = url.rsplit('/').next().unwrap();
        fs::write(target, registry_source(name)).unwrap();
        verify_download(target, sha)
    };
    let (dir, provenance) = busbar_registry(&scratch.0, None, &fetch).unwrap();
    let want: Vec<(String, String)> = pin
        .files
        .iter()
        .map(|(n, s)| {
            (
                format!("{BUSBAR_SEMCONV_PACKAGE}/{}/{n}", pin.version),
                s.clone(),
            )
        })
        .collect();
    assert_eq!(*asked.borrow(), want);
    for (name, _) in &pin.files {
        assert_eq!(fs::read(dir.join(name)).unwrap(), registry_source(name));
    }
    assert_eq!(provenance["origin"], json!("ours"));
    assert_eq!(provenance["version"], json!(pin.version.as_str()));

    // A published file that does not match its pin is refused.
    let scratch = Scratch::new("tampered");
    let tampered = |_: &str, sha: &str, target: &Path| -> Res<()> {
        fs::write(target, b"groups: []\n").unwrap();
        verify_download(target, sha)
    };
    let error = busbar_registry(&scratch.0, None, &tampered).unwrap_err();
    assert!(error.contains("checksum"), "{error}");

    // Staged (protected CI): the controller's copy, never a download, still held to the pin.
    let forbidden = |_: &str, _: &str, _: &Path| -> Res<()> { panic!("network forbidden") };
    let root = Scratch::new("staged-registry");
    let staged = root.0.join("busbar-semconv").join(&pin.version);
    fs::create_dir_all(&staged).unwrap();
    for (name, _) in &pin.files {
        fs::write(staged.join(name), registry_source(name)).unwrap();
    }
    let scratch = Scratch::new("from-staged");
    let (dir, _) = busbar_registry(&scratch.0, Some(&root.0), &forbidden).unwrap();
    assert_eq!(
        fs::read(dir.join("busbar.yaml")).unwrap(),
        registry_source("busbar.yaml")
    );
    fs::write(staged.join("busbar.yaml"), b"groups: []\n").unwrap();
    let scratch = Scratch::new("staged-tampered");
    let error = busbar_registry(&scratch.0, Some(&root.0), &forbidden).unwrap_err();
    assert!(error.contains("checksum"), "{error}");
    // Nothing staged: fail closed, no download and no working-tree fallback.
    let empty = Scratch::new("staged-empty");
    let scratch = Scratch::new("staged-missing");
    let error = busbar_registry(&scratch.0, Some(&empty.0), &forbidden).unwrap_err();
    assert!(error.contains("did not stage"), "{error}");
}

/// The gate is the gating run alone (official base + published busbar registry); the diagnostic base-only
/// run never changes it.
#[test]
fn gating_verdict_is_the_base_plus_published_registry_run() {
    let clean = json!({"exit_code": 0, "violations": 0, "entities_run": 34});
    let red = json!({"exit_code": 1, "violations": 3, "entities_run": 34});
    assert!(gate(7, &clean, &red).0, "a diagnostic red never gates");
    let (pass, reason) = gate(7, &red, &clean);
    assert!(!pass);
    assert!(reason.contains("busbar-semconv"), "{reason}");
}

/// PM ruling (3): the published manifest references absolute, versioned URLs a third party can resolve,
/// never a path relative to whoever runs Weaver. The official dependency is the commit-pinned upstream
/// semantic-conventions archive (the bytes REGISTRY_SHA pins), its `model` directory.
#[test]
fn the_published_manifest_references_only_absolute_versioned_urls() {
    let manifest = String::from_utf8(registry_source("manifest.yaml")).unwrap();
    let want = format!(
        "    registry_path: https://github.com/open-telemetry/semantic-conventions/archive/{REGISTRY_COMMIT}.tar.gz[model]\n"
    );
    assert!(manifest.contains(&want), "{manifest}");
    for line in manifest
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
    {
        if let Some(value) = line.trim_start().strip_prefix("registry_path:") {
            assert!(value.trim().starts_with("https://"), "relative: {line}");
        }
        if let Some(value) = line.trim_start().strip_prefix("- schema_url:") {
            assert!(value.trim().starts_with("https://"), "{line}");
        }
    }
    // Nothing is provisioned beside the published registry for Weaver to find by a relative path.
    let scratch = Scratch::new("abs-published");
    let fetch = |url: &str, sha: &str, target: &Path| -> Res<()> {
        fs::write(target, registry_source(url.rsplit('/').next().unwrap())).unwrap();
        verify_download(target, sha)
    };
    let (dir, _) = busbar_registry(&scratch.0, None, &fetch).unwrap();
    let beside: Vec<_> = fs::read_dir(dir.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(beside, [dir.file_name().unwrap().to_owned()]);
}

/// O-1: report.json passed/total/failed are the gating run's own counts. A diagnostic run's counts
/// (ours, never gating) are reported in their own labelled field and never reach passed/total.
#[test]
fn report_counts_come_from_the_gating_run_and_never_from_a_diagnostic_run() {
    let mut a = Map::new();
    a.insert("control".into(), json!({"exit_code": 0, "violations": 0}));
    a.insert(
        "negative".into(),
        json!({"exit_code": 1, "violations": 1, "advice_type_counts": {"type_mismatch": 1}}),
    );
    a.insert(
        "gating".into(),
        json!({"entities": 34, "violating_entities": 22}),
    );
    a.insert(
        "diagnostic".into(),
        json!({"entities": 34, "violating_entities": 0}),
    );
    // A clean run under any other key (the former overlay key included) is never the count source.
    a.insert(
        "subject".into(),
        json!({"entities": 34, "violating_entities": 0}),
    );
    let report = suite_report(&a);
    assert_eq!(
        (&report["passed"], &report["total"], &report["failed"]),
        (&json!(12), &json!(34), &json!(22)),
        "passed/total/failed are the gating run's: {report}"
    );
    assert_eq!(report["kind"], json!("conformance"));
    assert_eq!(report["origin"], json!("third-party"));
    let diagnostic = &report["diagnostic"];
    assert_eq!(diagnostic["kind"], json!("ours"));
    assert_eq!(diagnostic["origin"], json!("ours"));
    assert_eq!(diagnostic["gating"], json!(false));
    assert_eq!(
        (&diagnostic["entities"], &diagnostic["violating_entities"]),
        (&json!(34), &json!(0))
    );
    // No gating run: zero cases, never a diagnostic run's counts.
    a.remove("gating");
    let report = suite_report(&a);
    assert_eq!(
        (&report["passed"], &report["total"], &report["failed"]),
        (&json!(0), &json!(0), &json!(0))
    );
}
