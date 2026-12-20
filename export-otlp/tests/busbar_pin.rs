// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Holds the prose about the busbar pin to the form `.busbar-ref` and the workspace manifest use.

use std::path::Path;

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn sdk_row(manifest: &str) -> &str {
    manifest
        .lines()
        .find(|line| line.starts_with("busbar-plugin-sdk = "))
        .expect("the busbar-plugin-sdk row")
}

fn quoted<'a>(row: &'a str, field: &str) -> Option<&'a str> {
    let (_, value) = row.split_once(&format!("{field} = \""))?;
    value.split_once('"').map(|(value, _)| value)
}

#[test]
fn contributing_calls_the_pin_a_commit_only_when_it_is_one() {
    let workspace = read("../Cargo.toml");
    let tagged = quoted(sdk_row(&workspace), "tag").is_some();
    let text = read("../CONTRIBUTING.md");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !tagged || !text.contains("commit in `.busbar-ref`"),
        "Cargo.toml pins a tag, but CONTRIBUTING.md calls `.busbar-ref` a commit"
    );
}

#[test]
fn the_crate_manifest_does_not_call_a_tag_pin_a_rev() {
    let workspace = read("../Cargo.toml");
    let tagged = quoted(sdk_row(&workspace), "tag").is_some();
    assert!(!tagged || !read("Cargo.toml").contains("git rev"));
}
