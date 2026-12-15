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

fn unreadable(path: &Path, error: &std::io::Error) -> ! {
    panic!(
        "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: read {}: {error}",
        path.display()
    )
}

fn check_lock_bfs(pkg_name: &str, direct_deps: &[String], lock_path: &Path) {
    let lock_text = fs::read_to_string(lock_path).unwrap_or_else(|e| unreadable(lock_path, &e));
    let graph = parse_lock_graph(&lock_text);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    // Seed from both the manifest and the lockfile entry so unparsed spellings are still walked.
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
    let entries = fs::read_dir(dir).unwrap_or_else(|e| unreadable(dir, &e));
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| entry.unwrap_or_else(|e| unreadable(dir, &e)).path())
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
    let text = fs::read_to_string(path).unwrap_or_else(|e| unreadable(path, &e));
    if let Some((line, hit)) = scan_source_text(&text) {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
            hit,
            path.display(),
            line
        );
    }
}

// Position inside a `#[cfg(test)]` item at the end of a line.
#[derive(Clone, Copy)]
enum Skip {
    Nothing,
    // Before any body, with this many unclosed `(` and `[`.
    Item(usize),
    // Inside a body, with this many unclosed `{`.
    Body(usize),
}

// Line number and name of the first banned crate named outside `#[cfg(test)]` items.
fn scan_source_text(text: &str) -> Option<(usize, String)> {
    let code = strip_comments(text);
    let mut production = String::with_capacity(code.len());
    let mut skip = Skip::Nothing;
    for line in code.lines() {
        let trimmed = line.trim();
        let skipped = match skip {
            Skip::Body(braces) => Some(skip_body_line(braces, trimmed)),
            Skip::Item(groups) => skip_item_line(groups, trimmed),
            Skip::Nothing => trimmed
                .strip_prefix("#[cfg(test)]")
                .and_then(|rest| skip_item_line(0, rest)),
        };
        skip = skipped.unwrap_or(Skip::Nothing);
        if skipped.is_none() {
            production.push_str(line);
        }
        production.push('\n');
    }
    let hit = find_banned_reference(&production)?;
    let offset = hit.as_ptr() as usize - production.as_ptr() as usize;
    let line = production[..offset].matches('\n').count() + 1;
    Some((line, hit.to_owned()))
}

// None when the line closes the group around the item, so the line is production code. An item
// that seems to end early only exposes more code to the scan.
fn skip_item_line(mut groups: usize, line: &str) -> Option<Skip> {
    for (at, ch) in line.char_indices() {
        match ch {
            '(' | '[' => groups += 1,
            ')' | ']' => groups = groups.checked_sub(1)?,
            '{' => return Some(skip_body_line(0, &line[at..])),
            '}' => return None,
            _ => {}
        }
    }
    if line.ends_with(';') || (groups == 0 && line.ends_with(',')) {
        Some(Skip::Nothing)
    } else {
        Some(Skip::Item(groups))
    }
}

fn skip_body_line(mut braces: usize, line: &str) -> Skip {
    for ch in line.chars() {
        match ch {
            '{' => braces += 1,
            '}' => braces = braces.saturating_sub(1),
            _ => {}
        }
    }
    if braces == 0 {
        Skip::Nothing
    } else {
        Skip::Body(braces)
    }
}

fn mask_literal(out: &mut Vec<u8>, literal: &[u8]) {
    out.push(b' ');
    out.extend(literal.iter().copied().filter(|&b| b == b'\n'));
    out.push(b' ');
}

// Strip comments and mask literals while preserving newlines for diagnostic line numbers.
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
        // Raw string (`r`, `br`, `cr`) at a token boundary with matching `#` delimiters.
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
        // Char literal (`'/'`, `'\''`), not a lifetime (`'a`).
        if b == b'\'' {
            let len = if at(i + 1) == b'\\' {
                // Escaped byte at i + 2 cannot be the closing quote.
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

fn is_middle_path_segment(code: &str, start: usize) -> bool {
    let before = code[..start].trim_end();
    let before = before.strip_suffix("r#").unwrap_or(before).trim_end();
    let Some(pre) = before.strip_suffix("::") else {
        return false;
    };
    pre.trim_end()
        .as_bytes()
        .last()
        .is_some_and(|&b| is_ident_byte(b) || b == b'>' || b == b')')
}

// First banned crate named by a path (`ring::x`), a `use` root or an `extern crate`.
fn find_banned_reference(code: &str) -> Option<&str> {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let ident = &code[start..i];
        let rest = code[i..].trim_start();
        let named = match ident {
            "use" => banned_use_root(rest),
            "extern" => rest.strip_prefix("crate").and_then(leading_ident),
            _ if rest.starts_with("::") && !is_middle_path_segment(code, start) => Some(ident),
            _ => None,
        };
        if let Some(name) = named.filter(|name| is_banned_ident(name)) {
            return Some(name);
        }
    }
    None
}

// First banned root of the `use` tree at the start of `code`; deeper segments are not crate names.
fn banned_use_root(code: &str) -> Option<&str> {
    let tree = code.trim_start();
    let tree = tree.strip_prefix("::").unwrap_or(tree).trim_start();
    let Some(group) = tree.strip_prefix('{') else {
        return leading_ident(tree).filter(|root| is_banned_ident(root));
    };
    let mut depth = 0usize;
    let mut entry = 0;
    for (at, ch) in group.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ',' | '}' if depth == 0 => {
                if let Some(root) = banned_use_root(&group[entry..at]) {
                    return Some(root);
                }
                if ch == '}' {
                    return None;
                }
                entry = at + 1;
            }
            _ => {}
        }
    }
    None
}

fn leading_ident(code: &str) -> Option<&str> {
    let code = code.trim_start();
    let code = code.strip_prefix("r#").unwrap_or(code);
    let end = code
        .bytes()
        .position(|b| !is_ident_byte(b))
        .unwrap_or(code.len());
    (end > 0).then(|| &code[..end])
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

    let lock_path = find_lockfile(&manifest_dir).unwrap_or_else(|| {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: the transitive check needs a Cargo.lock in {} or above it",
            manifest_dir.display()
        )
    });
    println!("cargo::rerun-if-changed={}", lock_path.display());
    check_lock_bfs(&pkg_name, &direct_deps, &lock_path);

    scan_source_dir(&manifest_dir.join("src"));
}

// Regression tests compiled by `tests/crypto_gate.rs` (build scripts have no test target).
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

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = env::temp_dir().join(format!("crypto-gate-{tag}-{}", std::process::id()));
            fs::create_dir(&dir).expect("a fresh scratch directory");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // The panic text of a gate step, or None when it let its input through.
    fn refusal(step: impl FnOnce() + std::panic::UnwindSafe) -> Option<String> {
        std::panic::catch_unwind(step)
            .err()
            .map(|panic| *panic.downcast::<String>().expect("a formatted panic"))
    }

    fn scan_refusal(tag: &str, text: &str) -> Option<String> {
        let scratch = Scratch::new(tag);
        let source = scratch.0.join("source.rs");
        fs::write(&source, text).expect("a scratch source");
        refusal(|| scan_source_file(&source))
    }

    #[test]
    fn a_cfg_test_item_without_a_body_does_not_hide_later_production_code() {
        for (tag, text, line) in [
            (
                "field",
                "struct S {\n#[cfg(test)]\nhook: u32,\n}\nfn send() {\nring::digest::digest();\n}",
                6,
            ),
            (
                "field-impl",
                "struct S {\n#[cfg(test)]\nhook: u32,\n}\nimpl S {\nfn f() { ring::x(); }\n}",
                6,
            ),
            (
                "last-field",
                "struct S {\n#[cfg(test)]\nhook: u32\n}\nfn send() {\nring::x();\n}",
                6,
            ),
            (
                "same-line",
                "struct S {\n#[cfg(test)] hook: u32,\n}\nfn send() {\nring::x();\n}",
                5,
            ),
            (
                "variant",
                "enum E {\n#[cfg(test)]\nHook(\nu32,\n),\n}\nfn send() {\nring::x();\n}",
                8,
            ),
            (
                "arm",
                "fn f(x: u8) {\nmatch x {\n#[cfg(test)]\n1 => hook(),\n_ => { ring::x(); }\n}\n}",
                5,
            ),
        ] {
            let refused = scan_refusal(tag, text).unwrap_or_default();
            assert!(
                refused.contains("'ring'") && refused.ends_with(&format!(":{line}")),
                "{tag}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_cfg_test_body_is_still_skipped() {
        for (tag, text) in [
            (
                "module",
                "#[cfg(test)]\nmod t {\nfn f() { ring::x(); }\n}\nfn send() {}",
            ),
            (
                "module-line",
                "#[cfg(test)] mod t { fn f() { ring::x(); } }\nfn send() {}",
            ),
            (
                "function",
                "#[cfg(test)]\n#[inline]\nfn f(\na: u32,\nb: u32,\n) {\nring::x();\n}",
            ),
        ] {
            assert_eq!(scan_refusal(tag, text), None, "{tag}");
        }
    }

    #[test]
    fn a_banned_crate_is_found_without_a_following_path_separator() {
        for code in [
            "use ring as r;",
            "use ring;",
            "use {ring as r};",
            "use {std::fmt, {ring as r}};",
            "use ::ring as r;",
            "use r#ring as r;",
            "pub use ring as r;",
            "pub(crate) use ring as r;",
            "extern crate ring;",
            "pub extern crate ring;",
            "#[macro_use] extern crate ring;",
        ] {
            assert_eq!(find_banned_reference(code), Some("ring"), "{code}");
        }
        for code in [
            "use crate::digest;",
            "use foo::digest as d;",
            "use {crate::digest, foo::{ring, digest as d}};",
            "extern crate alloc;",
            "fn f() -> impl Sized + use<'_> {",
        ] {
            assert_eq!(find_banned_reference(code), None, "{code}");
        }
    }

    #[test]
    fn a_use_statement_split_over_lines_is_scanned_whole() {
        let refused = scan_refusal("split-use", "use {\n    std::fmt,\n    ring as r,\n};\n");
        assert!(
            refused.is_some_and(|text| text.contains("'ring'")),
            "a split alias import passed"
        );
    }

    #[test]
    fn an_unreadable_input_fails_the_gate() {
        let scratch = Scratch::new("unreadable");
        let missing = scratch.0.join("missing");
        let binary = scratch.0.join("binary");
        fs::write(&binary, b"\xff\xfe").expect("a scratch file");
        assert!(refusal(|| check_lock_bfs("p", &[], &missing)).is_some());
        assert!(refusal(|| check_lock_bfs("p", &[], &binary)).is_some());
        assert!(refusal(|| scan_source_file(&binary)).is_some());
        assert!(refusal(|| scan_source_dir(&missing)).is_some());
    }

    // Runs the whole gate in a child test process whose manifest directory has no lockfile above it.
    #[test]
    fn a_missing_lockfile_fails_the_gate() {
        let scratch = Scratch::new("no-lock");
        assert_eq!(find_lockfile(&scratch.0), None);
        fs::write(scratch.0.join("Cargo.toml"), "[package]\nname = \"p\"\n").expect("a manifest");
        fs::create_dir(scratch.0.join("src")).expect("a source directory");
        let run = std::process::Command::new(env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "gate::tests::the_gate_passes_on_this_tree_and_both_copies_match",
            ])
            .env("CARGO_MANIFEST_DIR", &scratch.0)
            .output()
            .expect("the child test process");
        let output = String::from_utf8_lossy(&run.stdout);
        assert!(
            !run.status.success() && output.contains("needs a Cargo.lock"),
            "{output}"
        );
    }

    #[test]
    fn the_gate_passes_on_this_tree_and_both_copies_match() {
        assert_eq!(
            include_str!("build.rs"),
            include_str!("../export-otlp-plugin/build.rs")
        );
        main();
    }
}
