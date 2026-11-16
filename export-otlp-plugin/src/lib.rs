// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **OTLP trace export sink as a droppable busbar plugin**: the `cdylib` a signed tarball of the sink
//! carries (`kind: export`, module `otlp`). The logic crate's `PLUGIN` is exported as this image's ONE
//! symbol, `busbar_plugin` (`export!`, IF §7.7). The logic crate exports nothing, so a build that links it
//! carries no symbol.

pub use busbar_export_otlp::PLUGIN;

busbar_plugin_abi::export!(busbar_export_otlp::PLUGIN);
