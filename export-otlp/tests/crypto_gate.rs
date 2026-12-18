// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The zero-shadow-crypto build gate's regression tests: `build.rs` compiled as a module, since a
//! build script has no test target of its own.

#[path = "../build.rs"]
mod gate;
