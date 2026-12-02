// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **OTLP trace export sink as a droppable busbar plugin**: the `cdylib` a signed tarball of the sink
//! carries (`kind: export`, module `otlp`). The logic crate's `PLUGIN` is exported as this image's ONE
//! symbol, `busbar_plugin` (`export!`, IF §7.7). The logic crate exports nothing, so a build that links it
//! carries no symbol.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_export_otlp::PLUGIN;

// The exported entry, behind `dropped-in` (the cdylib build only): a build that links this crate as a row,
// alone or beside others, must carry no `busbar_plugin` symbol.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_export_otlp::PLUGIN);

#[cfg(test)]
mod tests {
    /// The default build exports no `busbar_plugin` symbol: the one `export!` invocation sits directly
    /// under `cfg(feature = "dropped-in")`, so only the dropped-in cdylib carries the entry.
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
