// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink through the SDK's safe test host (IF §14): the export suite (describe, check, open, close,
//! `deliver` over a scripted FETCH, the generic panic/cancel/zeroize cases), `migrate` (the sink has no older
//! settings shape, so every bag settles nothing) and C-ERRORS. No `unsafe` anywhere in this repo's tests.

use busbar_export_otlp::PLUGIN;
use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

const URL: &str = "https://collector.example:4318/v1/traces";

fn bag(url: &str) -> Vec<u8> {
    format!(r#"{{"url":"{url}"}}"#).into_bytes()
}

#[test]
fn the_export_suite_runs_clean() {
    let mut needs = FakeNeeds::new();
    needs.fetch("POST", URL, 200, &[], b"");
    suites::export(&PLUGIN, &bag(URL), needs);
}

#[test]
fn the_export_suite_runs_clean_for_a_url_with_userinfo() {
    let mut needs = FakeNeeds::new();
    needs.fetch("POST", URL, 200, &[], b"");
    suites::export(
        &PLUGIN,
        &bag("https://user:pw@collector.example:4318/v1/traces"),
        needs,
    );
}

#[test]
fn a_current_bag_settles_nothing() {
    suites::migrate(
        &PLUGIN,
        &bag(URL),
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_bag_without_a_url_is_refused() {
    suites::migrate(
        &PLUGIN,
        b"{}",
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

#[test]
fn an_ambiguous_credential_url_is_refused() {
    suites::migrate(
        &PLUGIN,
        &bag("https://tok/en@collector.example/v1/traces"),
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

#[test]
fn the_diagnostics_file_matches_the_binary() {
    let file = include_bytes!("../../docs/diagnostics.json");
    let live = busbar_plugin_test::errors::diagnostics(file, "busbar-export-otlp")
        .expect("docs/diagnostics.json");
    busbar_plugin_test::errors::same_numbers(&live, busbar_export_otlp::ERRORS, &[])
        .expect("C-ERRORS");
}
