// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OTLP trace export sink cdylib (`kind: export`, module `otlp`).
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_export_otlp::PLUGIN;

// Only the dropped-in cdylib exports `busbar_plugin`; linked builds must emit no entry symbol.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_export_otlp::PLUGIN);

#[cfg(test)]
mod tests {
    #[test]
    fn dropped_in_gates_the_one_export_invocation() {
        let source = include_str!("lib.rs");
        let needle = concat!("busbar_plugin_sdk", "::export!(");
        let lines: Vec<&str> = source.lines().collect();
        let at: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].starts_with(needle))
            .collect();
        assert_eq!(at.len(), 1, "exactly one export invocation");
        let gate = concat!("#[cfg(feature = ", "\"dropped-in\")]");
        assert!(at[0] > 0 && lines[at[0] - 1].trim() == gate);
    }
}
