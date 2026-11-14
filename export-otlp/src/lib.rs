// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **`busbar-export-otlp`** — the OTLP trace sink as a `kind: export` plugin:
//! `export.<name>.module: otlp`.
//!
//! **What it carries.** The `traces` stream: one record per closed span, built by the host's traces
//! producer — the span's `trace_id`, `span_id`, `parent_span_id`, `name`, `start`,
//! `duration_us` and whichever of `pool` / `ingress` / `op` / `lane` / `provider` / `model` it
//! carries. Each batch the host hands it becomes one OTLP/HTTP protobuf `ExportTraceServiceRequest`
//! ([`proto`]): one resource (`service.name = busbar`), one scope (`busbar`), one span per record.
//!
//! **Who dials.** The HOST: the sink declares one outbound need ([`door::STATEMENT`]) — framed
//! `http`, pinned to the instance's `url` setting with the userinfo stripped, under the
//! `loopback-allowed` egress class (`https://`, or plaintext `http://` to a loopback collector
//! only) — and a delivery is one
//! `exchange()` over it: `POST`, `content-type: application/x-protobuf`. The sink never dials.
//! Credentials the operator embedded in the URL (`https://user:pass@collector/…`) never ride the
//! request: they move into an `Authorization: Basic` header, and every line this sink writes masks
//! them; a url whose credential would be misread as its host is refused. A delivery is
//! fire-and-forget and never retried; a failed or non-2xx export, or a refusal after the first
//! answer, drops that batch, logged at warn.
//!
//! **Admission.** The host's connector judges every export against the need's egress class. Its
//! first answer settles the run: refused, the sink logs `…; disabling OTLP trace export` and sends
//! no later batch (that line at error, `BUSBAR-7140`); carried, it logs `OTLP tracing enabled`.
//!
//! **Settings** ([`OtlpSettings`]): `url`, required.
//!
//! One door, both ways in: [`door::door`] is the row a busbar build links, and the sibling
//! `busbar-export-otlp-plugin` cdylib exports the same door as its one symbol.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![deny(unsafe_code)]

#[cfg(test)]
#[allow(unsafe_code)]
#[path = "tests/abi.rs"]
mod abi_tests_support;

#[cfg(test)]
#[path = "tests/ownership_tests.rs"]
mod ownership_tests;
#[cfg(test)]
#[allow(unsafe_code)]
#[path = "tests/wipe_probe.rs"]
mod wipe_probe;

/// The suite's watchers over the buffers that hold a credential (the wipe probe and the settings
/// ownership check), as the test build wires them in.
#[cfg(test)]
#[path = "tests/seams.rs"]
mod seams;

/// Outside the suite the watchers are no-ops: nothing is watched.
#[cfg(not(test))]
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
mod seams {
    /// Nothing watches `bytes`.
    pub(crate) fn watch(_: &'static str, _: &[u8]) {}
    /// Nothing watches the parsed settings.
    pub(crate) fn watch_settings_value<T>(_: &T) {}
}

/// The parsed serialization is an owned allocation, separately from the settings text.
fn parsed_url(text: &str) -> Result<owners::ParsedUrl, url::ParseError> {
    let parsed = owners::ParsedUrl::parse(text)?;
    seams::watch("parsed url", parsed.as_str().as_bytes());
    Ok(parsed)
}

pub(crate) mod config;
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
pub(crate) mod doc;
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
pub(crate) mod door;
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
mod owners;
// busbar:request-path
mod cold;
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
pub(crate) mod proto;

use busbar_contract::abi::sdk::mask::mask_url;
use busbar_contract::abi::sdk::url::{self as sdk_url, cut_userinfo, Userinfo};
use busbar_contract::secure::SecureString;
pub(crate) use config::OtlpSettings;
use zeroize::Zeroize;

/// The plugin's canonical name.
pub const NAME: &str = "busbar-export-otlp";
/// The module name an `export:` instance names it by.
pub const ALIAS: &str = "otlp";
/// The manifest `declares` section the signed tarball carries (`--declares-file`).
pub const DECLARES: &str = include_str!("../declares.json");

/// OTLP/HTTP's binary protobuf encoding.
pub(crate) const CONTENT_TYPE: &str = "application/x-protobuf";
/// Each export's end-to-end deadline.
pub(crate) const EXPORT_TIMEOUT_MS: u64 = 10_000;
/// The OTLP/HTTP traces path (the specification's default), kept in a log line: it is not a secret.
const OTLP_TRACES_PATH: &str = "/v1/traces";

/// `url` as a log line or `Debug` names it: scheme, a masked userinfo, host
/// and port. A path becomes `/***` unless it is `/` or OTLP's own `/v1/traces`, since a collector key
/// may ride in the path. A query becomes `?***` (`?api-key=`). A fragment is dropped. A string that
/// is not a URL, or names no host (`admin:secret`, whose first word may be the credential), keeps
/// only an `http`/`https` scheme (see [`unparsed_target`]).
pub(crate) fn log_target(url: &str) -> String {
    let Ok(u) = parsed_url(url) else {
        return unparsed_target(url);
    };

    if u[url::Position::BeforePath..].contains('@') {
        return unparsed_target(url);
    }
    let Some(host) = u.host_str() else {
        return unparsed_target(url);
    };
    let mut out = format!("{}://", u.scheme());
    if !u.username().is_empty() || u.password().is_some() {
        out.push_str("***@");
    }
    out.push_str(host);
    if let Some(p) = u.port() {
        out.push_str(&format!(":{p}"));
    }
    match u.path() {
        "" | "/" => {}
        OTLP_TRACES_PATH => out.push_str(OTLP_TRACES_PATH),
        _ => out.push_str("/***"),
    }
    if u.query().is_some() {
        out.push_str("?***");
    }
    out
}

/// The parts of `url` that can carry a credential, as [`scrub`] cuts them from foreign text: the URL
/// as written and masked (`busbar_contract::abi::sdk::mask::mask_url`), the URL without userinfo,
/// its path (unless OTLP's own), query, fragment, password and username, each also
/// percent-decoded; longest first.
pub(crate) fn secret_parts(url: &str) -> Vec<String> {
    let (clean, mut unused_authorization) = split_credentials(url);
    unused_authorization.zeroize();
    // Each part is held in custody (`SecureString`); the list's own block holds only pointers and
    // lengths, so growing it frees no secret bytes unwiped.
    let mut parts: Vec<SecureString> = Vec::with_capacity(8);
    parts.push(SecureString::from(url));
    parts.push(SecureString::from(mask_url(url)));
    parts.push(SecureString::from(clean));
    if let Ok(u) = parsed_url(url) {
        if !matches!(u.path(), "" | "/" | OTLP_TRACES_PATH) {
            parts.push(SecureString::from(u.path()));
        }
        if let Some(q) = u.query().filter(|q| !q.is_empty()) {
            parts.push(SecureString::from(q));
        }
        if let Some(fragment) = u.fragment().filter(|fragment| !fragment.is_empty()) {
            parts.push(SecureString::from(fragment));
        }
        if let Some(p) = u.password() {
            parts.push(SecureString::from(p));
        }
        parts.push(SecureString::from(u.username()));
    }
    let decoded = sdk_url::and_decoded(parts.into_iter().map(SecureString::into_string).collect());
    let mut parts: Vec<SecureString> = decoded.into_iter().map(SecureString::from).collect();
    parts.retain(|p| !p.is_empty());
    parts.sort_by_key(|p| std::cmp::Reverse(p.len()));
    parts.dedup();
    for part in &parts {
        seams::watch("redaction part", part.as_bytes());
    }
    // Handed to the run, which wipes its secrets on drop.
    parts.into_iter().map(SecureString::into_string).collect()
}

/// `text` (the host's failure words, which may quote the target) with each of `parts`
/// ([`secret_parts`]) replaced by `***`: the SDK's `sdk::url::scrub`, unquoted.
#[must_use]
pub(crate) fn scrub(text: &str, parts: &[String]) -> String {
    sdk_url::scrub(text, parts.to_vec(), false)
}

/// What a line shows of url text that does not parse: `<scheme>:***` when it opens with `http` or
/// `https`, else `***` (any other word before a `:` may be a credential). Nothing after the scheme
/// is shown: without a parse there is no telling credential from host.
fn unparsed_target(url: &str) -> String {
    let scheme = url
        .split_once(':')
        .map(|(s, _)| s)
        .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"));
    scheme.map_or_else(|| "***".to_string(), |s| format!("{s}:***"))
}

/// The ambiguous-URL refusal: `Some(the refusal)` when `url` carries an `@` after its host —
/// `https://tok/en@collector/…` or `https://u:123/x@collector/…`,
/// a credential holding an unescaped `/`, `?` or `#`, which a URL parser reads as host `tok` (or
/// `u`, port `123`) and a path, so the credential would be dialled as a host and written into
/// lines. A url that does not parse and holds an `@` anywhere is refused the same way
/// (`https:svc:pa/ss@collector/…` fails on the port `pa`; its credential would silently be
/// dropped). A parsed url with no `@` after its host is not ambiguous. The refusal shows only
/// `<scheme>:***` ([`unparsed_target`]): the parser's host of an ambiguous url is the front of the
/// credential, so no part of the text is echoed. The words are the SDK's (`sdk::url::ambiguous_url`).
pub(crate) fn ambiguous_url(url: &str) -> Option<String> {
    let from_path = SecureString::from(match parsed_url(url) {
        Ok(parsed) => parsed[url::Position::BeforePath..].to_string(),
        Err(_) if url.contains('@') => "@".to_string(),
        Err(_) => return None,
    });
    sdk_url::ambiguous_url(&unparsed_target(url), &from_path)
}

/// Split any userinfo OUT of `endpoint`: `(the endpoint without it, Some(Authorization: Basic
/// base64(user:pass)))` — RFC 7617, the userinfo percent-decoded — or `(endpoint, None)` when it
/// carries none or is not a URL. A userinfo no Basic credential can carry (a username holding a
/// `:`, `%3A`) is cut all the same, with no `Authorization`: `(the endpoint without it, None)`.
/// What the request carries never holds the secret in its target.
pub(crate) fn split_credentials(endpoint: &str) -> (String, Option<String>) {
    let Ok(parsed) = parsed_url(endpoint) else {
        return (cut_userinfo(endpoint, ""), None);
    };
    if !has_userinfo(&parsed) {
        return (endpoint.to_string(), None);
    }

    let authorization =
        sdk_url::basic_authorization(parsed.username(), parsed.password(), Userinfo::Octets);
    if let Some(authorization) = &authorization {
        seams::watch("Basic value", authorization.as_bytes());
    }
    // A parsed URL holds a userinfo only beside a non-empty host and never under `file:` (the URL
    // standard refuses both), so the userinfo is exactly what lies between its scheme and host.
    let prefix = &parsed[..url::Position::BeforeUsername];
    let suffix = &parsed[url::Position::BeforeHost..];
    let mut clean = String::with_capacity(prefix.len() + suffix.len());
    clean.push_str(prefix);
    clean.push_str(suffix);
    (clean, authorization)
}

/// Whether `parsed` carries a userinfo: a username or a password.
fn has_userinfo(parsed: &url::Url) -> bool {
    !parsed.username().is_empty() || parsed.password().is_some()
}

/// Whether `url` parses and carries a userinfo (a username or a password).
pub(crate) fn carries_userinfo(url: &str) -> bool {
    parsed_url(url).is_ok_and(|parsed| has_userinfo(&parsed))
}

/// The request target `endpoint` names: its path and query (`/` when it has no path), or `/` when
/// it is not a URL.
pub(crate) fn request_target(endpoint: &str) -> String {
    match parsed_url(endpoint) {
        Ok(u) => {
            let target = &u[url::Position::BeforePath..url::Position::AfterQuery];
            if target.is_empty() { "/" } else { target }.to_string()
        }
        Err(_) => "/".to_string(),
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

/// The validated entry and generated registration descriptor.
pub use door::{door, MACRO_DOOR};

#[cfg(test)]
#[path = "../../testing/otlp-conformance/driver/main.rs"]
mod conformance_driver;

#[cfg(test)]
#[path = "../../testing/weaver-conformance/rig.rs"]
mod weaver_rig;
