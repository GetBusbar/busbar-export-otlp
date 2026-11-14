// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **OTLP trace export sink as a droppable busbar plugin** — the `cdylib` a signed tarball of
//! the sink carries (`kind: export`, alias `otlp`): the logic crate re-exported whole, and its door
//! (`busbar_export_otlp::door`) exported as this image's ONE symbol, `busbar_plugin_door`
//! (`export_door!`), behind the `dropped-in` feature, so a build that links this crate as a row
//! carries no door symbol either. The logic crate is `#![forbid(unsafe_code)]` and exports
//! nothing. Pack it with
//! `busbar-plugin-pack --kind export --alias otlp --declares-file export-otlp/declares.json`.
//!
//! This crate is `deny`, not `forbid`: the export macro's `#[unsafe(no_mangle)]` is the one
//! reviewed exemption (a `forbid` cannot be lifted for it). No other `unsafe` exists here.

#![deny(unsafe_code)]

pub use busbar_export_otlp::{door, ALIAS, DECLARES, MACRO_DOOR, NAME};

/// The exported door, behind `dropped-in` (the cdylib build only): the macro's `#[no_mangle]`
/// symbol is the one exemption.
#[cfg(feature = "dropped-in")]
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "boot: the macro's #[no_mangle] symbol is the one exemption"
)]
mod exported {
    busbar_contract::export_door!(busbar_export_otlp::door);
}
