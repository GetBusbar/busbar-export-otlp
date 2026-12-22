// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that wiping custody uses `busbar_plugin_sdk::secure::SecureVec` with no direct `zeroize` dependency.

use std::path::{Path, PathBuf};

const CRATE: &str = env!("CARGO_MANIFEST_DIR");

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source directory reads") {
        let path = entry.expect("source entry reads").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn names_zeroize(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("zeroize"))
        .collect()
}

#[test]
fn every_spelling_of_a_zeroize_dependency_is_found() {
    for manifest in [
        "[dependencies]\nzeroize = \"1\"",
        "[dependencies]\nzeroize.workspace = true",
        "[dependencies.zeroize]\nversion = \"1\"",
        "[target.'cfg(unix)'.dependencies.zeroize]\nversion = \"1\"",
        "[dependencies]\n\"zeroize\" = \"1\"",
        "[dependencies]\nwipe = { package = \"zeroize\", version = \"1\" }",
        "[dependencies]\nwipe = { path = \"a#b\", package = \"zeroize\" }",
    ] {
        assert_eq!(names_zeroize(manifest).len(), 1, "{manifest}");
    }
    for manifest in [
        "# zeroize = \"1\"",
        "serde = \"1\" # not zeroize",
        "[dependencies]\nserde = \"1\"",
    ] {
        assert!(names_zeroize(manifest).is_empty(), "{manifest}");
    }
}

#[test]
fn the_manifest_declares_no_wiping_crate_besides_the_abi() {
    let manifest =
        std::fs::read_to_string(Path::new(CRATE).join("Cargo.toml")).expect("the manifest reads");
    let declared: Vec<&str> = manifest
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("zeroize"))
        .collect();
    assert!(
        declared.is_empty(),
        "direct wiping dependency: {declared:?}"
    );
}

#[test]
fn the_sources_wipe_only_through_the_abi_secure_owner() {
    let mut files = Vec::new();
    sources(&Path::new(CRATE).join("src"), &mut files);
    assert!(!files.is_empty(), "no sources under {CRATE}/src");
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source reads");
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if code.contains("zeroize::") || code.contains(".zeroize()") {
                found.push(format!("{}:{}: {}", file.display(), n + 1, code));
            }
        }
    }
    assert!(
        found.is_empty(),
        "wipe outside busbar_plugin_sdk::secure:\n{}",
        found.join("\n")
    );
}
