// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-URL-CREDENTIAL (pm/triage/PLUGIN-URL-CREDENTIAL.md): a credential written in the `url` setting is either
//! sent exactly as configured or the settings are refused. Today a userinfo whose username holds a `:` or whose
//! username or password holds an ASCII control character opens anyway: `userinfo::basic_authorization`
//! (export-otlp/src/userinfo.rs:62-88) answers `None`, `Endpoint::of` (export-otlp/src/otlp.rs:133-162) writes one
//! WARN line and every export goes to the collector WITHOUT the credential. These tests assert the fail-closed
//! rule hook-webrequest already applies: `check` and `open` refuse with R_CONFIG, the words carry nothing of the
//! credential, and no FETCH is ever made.
//!
//! EXPECTED RED at the pinned revision until the shared rule lands (consolidation step 6); the fix also has to
//! flip `a_userinfo_no_basic_credential_can_carry_is_cut_and_said` in export-otlp/src/otlp_tests.rs, which pins
//! today's warn-and-send-unauthenticated reading.

use busbar_export_otlp::PLUGIN;
use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::harness::{status_code, Harness, OpenError};
use busbar_plugin_test::FakeNeeds;

/// Text no refusal may echo: every malformed userinfo below carries it in both halves.
const CANARY: &str = "canary";

/// Userinfo no Basic credential can carry (RFC 7617), and why: today each opens and exports unauthenticated.
const MALFORMED: [(&str, &str); 4] = [
    (
        "https://canary%3Auser:canarypw@collector.example:4318/v1/traces",
        "username holds ':'",
    ),
    (
        "https://canary%1Fuser:canarypw@collector.example:4318/v1/traces",
        "username holds a control character",
    ),
    (
        "https://canaryuser:canary%7Fpw@collector.example:4318/v1/traces",
        "password holds a control character",
    ),
    (
        "https://canaryuser:canary%0Apw@collector.example:4318/v1/traces",
        "password holds a line feed",
    ),
];

/// Userinfo that does not percent-decode to UTF-8. Today it is sent as octets, which is "as configured"; the
/// proposed single rule (webrequest's) refuses it. Kept apart so the ruling can drop it without touching the rest.
const NOT_UTF8: [(&str, &str); 2] = [
    (
        "https://canary%FFuser:canarypw@collector.example:4318/v1/traces",
        "username is not UTF-8",
    ),
    (
        "https://canaryuser:canarypw%FF@collector.example:4318/v1/traces",
        "password is not UTF-8",
    ),
];

fn bag(url: &str) -> Vec<u8> {
    format!(r#"{{"url":"{url}"}}"#).into_bytes()
}

fn refused_without_the_credential(answer: Result<(), OpenError>, url: &str, why: &str, at: &str) {
    let Err(error) = answer else {
        panic!("{at} accepted a url whose {why}: {url}");
    };
    assert_eq!(
        status_code(&error),
        Some(refused::R_CONFIG),
        "{at}, {why}: {error:?}"
    );
    let OpenError::Config { text, .. } = &error else {
        panic!("{at}, {why}: not a settings refusal: {error:?}");
    };
    assert!(text.contains("url"), "{at}, {why}: {text}");
    assert!(!text.contains(CANARY), "{at}, {why}: {text}");
}

fn assert_all_refused(cases: &[(&str, &str)]) {
    for &(url, why) in cases {
        let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
        refused_without_the_credential(h.check("traces", &bag(url)), url, why, "check");
        refused_without_the_credential(
            h.open_export("traces", &bag(url)).map(|_| ()),
            url,
            why,
            "open",
        );
        let fetched: Vec<_> = h.seen().into_iter().filter(|s| s.op == "fetch").collect();
        assert!(fetched.is_empty(), "{why}: a refused sink sent {fetched:?}");
    }
}

#[test]
fn a_url_credential_basic_cannot_carry_is_refused_not_dropped() {
    assert_all_refused(&MALFORMED);
}

#[test]
fn a_url_credential_that_is_not_utf8_is_refused() {
    assert_all_refused(&NOT_UTF8);
}

/// The control: a credential Basic can carry is accepted, so the refusals above are about the credential.
#[test]
fn a_url_credential_basic_can_carry_is_accepted() {
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
    let ok = bag("https://user:p%40ss@collector.example:4318/v1/traces");
    h.check("traces", &ok).expect("check accepts");
    h.open_export("traces", &ok).expect("open accepts");
}
