// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED_CRYPTO: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "aead",
    "rcgen",
    "x509-parser",
    "str0m-aws-lc-rs",
    "str0m-rust-crypto",
    "str0m-openssl",
    "str0m-apple-crypto",
    "str0m-wincrypto",
];

fn is_banned(name: &str) -> bool {
    BANNED_CRYPTO.contains(&name)
}

fn is_banned_ident(ident: &str) -> bool {
    BANNED_CRYPTO.iter().any(|crate_name| {
        crate_name.len() == ident.len()
            && crate_name
                .bytes()
                .zip(ident.bytes())
                .all(|(a, b)| (a == b'-' && b == b'_') || a == b)
    })
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(cur) = dir {
        let candidate = cur.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = cur.parent();
    }
    None
}

/// What a manifest table header is: a dependency list (`[dependencies]`,
/// `[target.X.dev-dependencies]`), one dependency's own table (`[dependencies.sha2]`, with its
/// name), or anything else.
enum Header {
    Other,
    List,
    Table(String),
}

fn dep_header(header: &str) -> Header {
    for kind in ["dev-dependencies", "build-dependencies", "dependencies"] {
        // At the start or after a dot, so `dependencies` never matches inside `dev-dependencies`.
        let at = if header.starts_with(kind) {
            Some(0)
        } else {
            header.rfind(&format!(".{kind}")).map(|dot| dot + 1)
        };
        let Some(at) = at else {
            continue;
        };
        let rest = &header[at + kind.len()..];
        if rest.is_empty() {
            return Header::List;
        }
        if let Some(name) = rest.strip_prefix('.') {
            let name = name
                .split('.')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(['"', '\'']);
            if !name.is_empty() {
                return Header::Table(name.to_owned());
            }
        }
    }
    Header::Other
}

/// Every dependency the manifest declares (normal, build and dev, every target), by package name:
/// `name = ..`, dotted `name.workspace = true`, `[dependencies.name]` tables and `package =`
/// renames.
fn parse_direct_deps(manifest: &str) -> Vec<String> {
    enum Section {
        Other,
        List,
        Table {
            name: String,
            package: Option<String>,
        },
    }

    fn finish(section: Section, deps: &mut BTreeSet<String>) {
        if let Section::Table { name, package } = section {
            deps.insert(package.unwrap_or(name));
        }
    }

    let mut section = Section::Other;
    let mut deps = BTreeSet::new();
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_matches(['[', ']']).trim();
            let next = match dep_header(header) {
                Header::Other => Section::Other,
                Header::List => Section::List,
                Header::Table(name) => Section::Table {
                    name,
                    package: None,
                },
            };
            finish(std::mem::replace(&mut section, next), &mut deps);
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches(['"', '\'']);
        match &mut section {
            Section::Other => {}
            Section::List => {
                // A dotted key (`sha2.workspace = true`) names the dependency by its first segment.
                let name = key
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_matches(['"', '\'']);
                if name.is_empty() {
                    continue;
                }
                let pkg = extract_quoted_field(rhs, "package").unwrap_or_else(|| name.to_owned());
                deps.insert(pkg);
            }
            Section::Table { package, .. } => {
                if key == "package" {
                    *package = extract_quoted_field(line, "package");
                }
            }
        }
    }
    finish(section, &mut deps);
    deps.into_iter().collect()
}

fn extract_quoted_field(rhs: &str, field: &str) -> Option<String> {
    let mut rest = rhs;
    while let Some(pos) = rest.find(field) {
        let after = rest[pos + field.len()..].trim_start();
        if let Some(after_eq) = after.strip_prefix('=') {
            let val = after_eq.trim_start();
            if let Some(quote @ ('"' | '\'')) = val.chars().next() {
                let inner = &val[1..];
                if let Some(end) = inner.find(quote) {
                    return Some(inner[..end].to_owned());
                }
            }
        }
        rest = &rest[pos + field.len()..];
    }
    None
}

fn parse_lock_graph(lock: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;

    for raw in lock.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                current = Some(name.to_owned());
                graph.entry(name.to_owned()).or_default();
            }
            continue;
        }
        if line.starts_with("dependencies = [") {
            in_deps = !line.ends_with(']');
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            if let (Some(pkg), Some(start)) = (current.as_ref(), line.find('"')) {
                let tail = &line[start + 1..];
                if let Some(end) = tail.find('"') {
                    if let Some(dep) = tail[..end].split_whitespace().next() {
                        graph.entry(pkg.clone()).or_default().insert(dep.to_owned());
                    }
                }
            }
        }
    }
    graph
}

fn check_lock_bfs(pkg_name: &str, direct_deps: &[String], lock_path: &Path) {
    let Ok(lock_text) = fs::read_to_string(lock_path) else {
        return;
    };
    let graph = parse_lock_graph(&lock_text);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    // Seed from the manifest and from this package's own lock entry, so a spelling the manifest
    // parser misses is still walked.
    let locked = graph.get(pkg_name).into_iter().flatten();
    for dep in direct_deps.iter().chain(locked) {
        if visited.insert(dep.clone()) {
            queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
        }
    }
    while let Some(path) = queue.pop_front() {
        let Some(node) = path.last() else {
            continue;
        };
        if is_banned(node) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                node,
                path.join(" -> ")
            );
        }
        if let Some(neighbors) = graph.get(node) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    let mut next_path = path.clone();
                    next_path.push(next.clone());
                    queue.push_back(next_path);
                }
            }
        }
    }
}

fn scan_source_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if name == "tests" {
                continue;
            }
            scan_source_dir(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if name == "tests.rs" || name.starts_with("test_") {
                continue;
            }
            scan_source_file(&path);
        }
    }
}

fn scan_source_file(path: &Path) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let code = strip_comments(&text);
    let mut pending_cfg_test = false;
    let mut test_brace_depth: usize = 0;

    for (idx, code_line) in code.lines().enumerate() {
        let trimmed = code_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if test_brace_depth > 0 {
            for ch in trimmed.chars() {
                if ch == '{' {
                    test_brace_depth += 1;
                } else if ch == '}' {
                    test_brace_depth = test_brace_depth.saturating_sub(1);
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("#[cfg(test)]") {
            let r = rest.trim();
            if r.contains('{') {
                let opens = r.chars().filter(|&c| c == '{').count();
                let closes = r.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
            } else {
                pending_cfg_test = !r.ends_with(';');
            }
            continue;
        }
        if pending_cfg_test {
            if trimmed.starts_with("#[") {
                continue;
            }
            if trimmed.contains('{') {
                let opens = trimmed.chars().filter(|&c| c == '{').count();
                let closes = trimmed.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
                continue;
            }
            if trimmed.ends_with(';') {
                pending_cfg_test = false;
                continue;
            }
            continue;
        }
        if let Some(hit) = find_banned_reference(trimmed) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
                hit,
                path.display(),
                idx + 1
            );
        }
    }
}

/// Keep source locations stable while hiding text that cannot name a crate.
fn mask_literal(out: &mut Vec<u8>, literal: &[u8]) {
    out.push(b' ');
    out.extend(literal.iter().copied().filter(|&b| b == b'\n'));
    out.push(b' ');
}

/// Remove comments and mask literals, preserving every newline for diagnostics.
fn strip_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && at(i + 1) == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && at(i + 1) == b'*' {
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'/' && at(i + 1) == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && at(i + 1) == b'/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if bytes[i] == b'\n' {
                        out.push(b'\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        // A raw string: `r`, `br` or `cr` starting a token, `#`s and `"`, closed by `"` and as
        // many `#`s.
        let ident_before = i > 0 && is_ident_byte(bytes[i - 1]);
        let raw_prefix = match b {
            b'r' if !ident_before => Some(1),
            b'b' | b'c' if !ident_before && at(i + 1) == b'r' => Some(2),
            _ => None,
        };
        if let Some(prefix) = raw_prefix {
            let mut j = i + prefix;
            while at(j) == b'#' {
                j += 1;
            }
            if at(j) == b'"' {
                let hashes = j - (i + prefix);
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' && (1..=hashes).all(|k| at(j + k) == b'#') {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                let end = j.min(bytes.len());
                mask_literal(&mut out, &bytes[i..end]);
                i = end;
                continue;
            }
        }
        if b == b'"' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            let end = (j + 1).min(bytes.len());
            mask_literal(&mut out, &bytes[i..end]);
            i = end;
            continue;
        }
        // A char literal (`'/'`, `'\''`), not a lifetime (`'a`).
        if b == b'\'' {
            let len = if at(i + 1) == b'\\' {
                // The escaped character at i + 2 is never the closing quote (`'\''`).
                (i + 3..bytes.len().min(i + 12))
                    .find(|&j| bytes[j] == b'\'')
                    .map(|j| j + 1 - i)
            } else {
                let width = text[i + 1..].chars().next().map_or(0, char::len_utf8);
                (width > 0 && at(i + 1 + width) == b'\'').then_some(width + 2)
            };
            if let Some(len) = len {
                mask_literal(&mut out, &bytes[i..i + len]);
                i += len;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_banned_reference(line: &str) -> Option<&str> {
    if let Some(after) = line.strip_prefix("extern crate ") {
        let name = after
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        if is_banned_ident(name) {
            return Some(name);
        }
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + 1 < bytes.len()
                && bytes[j] == b':'
                && bytes[j + 1] == b':'
                && is_banned_ident(ident)
            {
                return Some(ident);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn main() {
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=src");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let pkg_name = env::var("CARGO_PKG_NAME").expect("Cargo sets CARGO_PKG_NAME");

    // Dev-dependencies are always checked: a build script never sees CARGO_PRIMARY_PACKAGE.
    let manifest_path = manifest_dir.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let direct_deps = parse_direct_deps(&manifest);
    for dep in &direct_deps {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' declared directly in {}",
                dep,
                manifest_path.display()
            );
        }
    }

    if let Some(lock_path) = find_lockfile(&manifest_dir) {
        println!("cargo::rerun-if-changed={}", lock_path.display());
        check_lock_bfs(&pkg_name, &direct_deps, &lock_path);
    }

    scan_source_dir(&manifest_dir.join("src"));
}

/// Regression cases for the gate, compiled by `tests/crypto_gate.rs` (a build script has no test
/// target).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_comment_opener_inside_a_literal_does_not_hide_later_code() {
        for literal in [
            r#"out.push_str("/***");"#,
            r##"let s = r#"/* // "#;"##,
            "let c = '/'; let d = '*'; let q = '\\'';",
            r#"let b = b"//";"#,
        ] {
            let text = format!("{literal}\nfn f() {{ ring::digest::digest(); }}\n");
            let code = strip_comments(&text);
            let second = code.lines().nth(1).unwrap_or_default();
            assert_eq!(
                find_banned_reference(second.trim()),
                Some("ring"),
                "{literal}"
            );
        }
        let code = strip_comments("a /* x /* nested */ ring::x */ b // ring::y\n'a: c");
        assert_eq!(code, "a  b \n'a: c");
        assert_eq!(find_banned_reference(code.trim()), None);
    }

    #[test]
    fn literal_text_is_not_a_crate_reference() {
        let text = r##"let msg = "ring::example";
let raw = r#"sha2::example"#;
let bytes = b"digest::example";"##;
        let code = strip_comments(text);
        assert_eq!(code.lines().count(), 3);
        assert_eq!(find_banned_reference(&code), None);
    }

    #[test]
    fn single_quoted_dependency_names_and_renames_use_the_package_name() {
        let manifest =
            "[dependencies]\n'plain' = '1'\nother = { package = 'renamed', version = '1' }";
        assert_eq!(parse_direct_deps(manifest), ["plain", "renamed"]);
    }

    #[test]
    fn every_dependency_spelling_is_parsed() {
        let manifest = r#"
[package]
name = "p"
[dependencies]
sha2.workspace = true
plain = "1"
renamed = { version = "1", package = "ring" }
[dependencies.hmac]
version = "0.12"
[target.'cfg(unix)'.dev-dependencies.alias]
package = "openssl"
[dev-dependencies]
rsa = "0.9"
[build-dependencies]
md5 = "0.7"
[features]
x = ["blake3"]
"#;
        assert_eq!(
            parse_direct_deps(manifest),
            ["hmac", "md5", "openssl", "plain", "ring", "rsa", "sha2"]
        );
    }

    /// Both build scripts are one gate, and it holds on this tree (dev-dependencies included).
    #[test]
    fn the_gate_passes_on_this_tree_and_both_copies_match() {
        assert_eq!(
            include_str!("build.rs"),
            include_str!("../export-otlp-plugin/build.rs")
        );
        main();
    }
}
