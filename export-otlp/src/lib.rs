// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **`busbar-export-otlp`** — the OTLP trace sink as a `kind: export` plugin:
//! `export.<name>.module: otlp`.
//!
//! **What it carries.** The `traces` stream (`STREAM_TRACES`): one JSON line per closed span, built by
//! the host's traces producer. The full `span` record, requested with `FB_SPAN_RECORDS`, takes
//! precedence and supplies its own attributes. For a projected record, the sink uses the span's
//! identity, name and timing fields and maps the remaining non-null fields to `busbar.<name>` span
//! attributes. Each batch becomes one OTLP/HTTP protobuf `ExportTraceServiceRequest` ([`proto`]) with
//! one resource (`service.name = busbar`), one scope (`busbar`) and one span per record.
//!
//! **Who dials.** The HOST. A delivery is one FETCH Need: `POST`, `content-type: application/x-protobuf`,
//! to the instance's `url` setting with its userinfo stripped, under the `loopback-allowed` egress class
//! (`https://`, or plaintext `http://` to a loopback collector only). `check` states that one URL as
//! an endpoint. Credentials the operator embedded in the URL (`https://user:pass@collector/…`) never
//! ride the URL: they move into an `Authorization: Basic` header, and every line this sink writes masks
//! them; a url whose credential would be misread as its host is refused.
//!
//! **Delivery.** Core owns batching, retries, backoff and the drop policy; this sink answers each
//! `deliver` honestly. A 2xx is `ACK` of every line of the batch (a skipped record is counted and
//! logged, never retried), with no `CUSTODY` record: an OTLP 2xx is ACCEPTED, the default. A non-2xx
//! status, a refused or failed FETCH is a `Fail` core retries or drops by its policy.
//!
//! **Admission.** The host's connector judges every export against the egress class. A refusal on
//! the first completed FETCH logs `…; disabling OTLP trace export` (`BUSBAR-busbar-export-otlp-7140`)
//! and every later batch is refused without a Need. The first HTTP response for an active instance
//! logs `OTLP tracing enabled`.
//!
//! **Settings** ([`OtlpSettings`]): `url`, required, a `D_REF_PATH` position.
//!
//! One plugin, both ways in: [`PLUGIN`] is the header a linked build registers, and the sibling
//! `busbar-export-otlp-plugin` cdylib exports the same header as its one symbol.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cold;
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
mod mask;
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
mod otlp;
mod owners;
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
pub(crate) mod proto;
mod userinfo;

use std::fmt::Write as _;

use busbar_plugin_sdk::secure::SecureVec;
pub(crate) use config::OtlpSettings;
use mask::mask_url;
use url::Position;
use userinfo::{basic_authorization, cut_userinfo, scrub};

pub use otlp::{Otlp, ERRORS, PLUGIN};

/// OTLP/HTTP's binary protobuf encoding.
pub(crate) const CONTENT_TYPE: &str = "application/x-protobuf";
/// The OTLP/HTTP traces path (the specification's default), kept in a log line: it is not a secret.
const OTLP_TRACES_PATH: &str = "/v1/traces";

/// The parsed URL, wiped when it drops.
pub(crate) fn parsed_url(text: &str) -> Result<owners::ParsedUrl, url::ParseError> {
    owners::ParsedUrl::parse(text)
}

/// `url` as a log line or `Debug` names it: scheme, a masked userinfo, host
/// and port. A path becomes `/***` unless it is `/` or OTLP's own `/v1/traces`, since a collector key
/// may ride in the path. A query becomes `?***` (`?api-key=`). A fragment is dropped. A string that
/// is not a URL, or names no host (`admin:secret`, whose first word may be the credential), keeps
/// only an `http`/`https` scheme (see [`unparsed_target`]).
pub(crate) fn log_target(url: &str) -> String {
    let Ok(u) = parsed_url(url) else {
        return unparsed_target(url);
    };

    if has_at_after_authority(url, &u)
        || (!matches!(u.scheme(), "http" | "https") && url.contains('@'))
    {
        return unparsed_target(url);
    }
    let Some(host) = u.host_str() else {
        return unparsed_target(url);
    };
    let mut out = format!("{}://", u.scheme());
    if has_userinfo(&u) || source_userinfo(url, &u).is_some_and(has_ignored_userinfo_controls) {
        out.push_str("***@");
    }
    out.push_str(host);
    if let Some(p) = u.port() {
        let _ = write!(out, ":{p}");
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
/// as written and masked ([`mask_url`]), the URL without userinfo (`clean`), its nondefault path
/// and segments, query and its whole and alternate pair values, fragment, password and username.
/// These are also percent-decoded, and query values are additionally form-decoded. The `authorization` its
/// userinfo became ([`split_credentials`]) and that value's token are included verbatim.
/// Each part is wiped when the list is.
pub(crate) fn secret_parts(url: &str, clean: &str, authorization: Option<&[u8]>) -> Vec<SecureVec> {
    let mut parts: Vec<SecureVec> = Vec::with_capacity(18);
    let mut form_values = Vec::new();
    parts.push(SecureVec::from(url.as_bytes()));
    parts.push(mask_url(url));
    parts.push(SecureVec::from(clean.as_bytes()));
    if let Ok(u) = parsed_url(url) {
        if !matches!(u.path(), "" | "/" | OTLP_TRACES_PATH) {
            parts.push(SecureVec::from(u.path().as_bytes()));
            parts.extend(
                u.path()
                    .split('/')
                    .filter(|segment| !segment.is_empty())
                    .map(|segment| SecureVec::from(segment.as_bytes())),
            );
        }
        if let Some(q) = u.query().filter(|q| !q.is_empty()) {
            parts.push(SecureVec::from(q.as_bytes()));
            for value in query_values(q) {
                parts.push(SecureVec::from(value.as_bytes()));
                if value.contains('+') {
                    form_values.extend(userinfo::form_text(value.as_bytes()));
                }
            }
        }
        if let Some(fragment) = u.fragment().filter(|fragment| !fragment.is_empty()) {
            parts.push(SecureVec::from(fragment.as_bytes()));
        }
        if let Some(p) = u.password() {
            parts.push(SecureVec::from(p.as_bytes()));
        }
        parts.push(SecureVec::from(u.username().as_bytes()));
    }
    let mut parts = userinfo::and_decoded(parts);
    parts.extend(form_values);
    if let Some(value) = authorization {
        if let Some(token) = value.strip_prefix(userinfo::BASIC_PREFIX) {
            parts.push(SecureVec::from(token));
        }
        parts.push(SecureVec::from(value));
    }
    parts.retain(|p| !p.is_empty());
    parts.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.as_slice().cmp(b.as_slice()))
    });
    parts.dedup_by(|a, b| a.as_slice() == b.as_slice());
    parts
}

/// The whole values of standard query fields and the individual pair values recognized by the
/// partial mask. Each is split before decoding, so an escaped separator remains data.
fn query_values(query: &str) -> impl Iterator<Item = &str> {
    query
        .split('&')
        .flat_map(|field| {
            let mut subfields = field.split(mask::SECONDARY_PAIR_SEPARATORS);
            // An unsplit field is already included in full.
            let first = subfields.next().filter(|part| part.len() < field.len());
            std::iter::once(field).chain(first).chain(subfields)
        })
        .filter_map(|field| match field.split_once('=') {
            Some((_, value)) => Some(value),
            None if field.len() >= 8 => Some(field),
            None => None,
        })
        .filter(|value| !value.is_empty())
}

/// The display when the host is uncertain. An opening `http` or `https` scheme becomes
/// `<scheme>:***`. All other spellings become `***`.
fn unparsed_target(url: &str) -> String {
    let scheme = url
        .split_once(':')
        .map(|(s, _)| s)
        .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"));
    scheme.map_or_else(|| "***".to_string(), |s| format!("{s}:***"))
}

/// Borrow the HTTP(S) authority and its following text as written, after the URL parser has
/// identified the scheme. It skips tabs and newlines while consuming leading slashes and
/// backslashes. Ignored bytes after the last separator (or after the colon in a slashless URL)
/// belong to the original authority.
fn http_authority<'a>(url: &'a str, parsed: &url::Url) -> Option<(&'a str, &'a str)> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let (_, rest) = url.split_once(':')?;
    let first_content = rest.trim_start_matches(['/', '\\', '\t', '\r', '\n']);
    let introducers = &rest[..rest.len() - first_content.len()];
    let start = introducers.rfind(['/', '\\']).map_or(0, |at| at + 1);
    let rest = &rest[start..];
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    Some(rest.split_at(end))
}

/// A literal `@` after the original HTTP(S) authority might disappear during path normalization.
fn has_at_after_authority(url: &str, parsed: &url::Url) -> bool {
    let tail = match http_authority(url, parsed) {
        Some((_, tail)) => tail,
        None => &parsed[Position::BeforePath..],
    };
    tail.contains('@')
}

/// An `@` after the authority may mark a credential whose unescaped delimiter was read as the
/// end of the host. An unparseable URL containing an `@` is also ambiguous. Both refusals use the
/// same coarse display as an unparseable URL.
pub(crate) fn ambiguous_url(url: &str) -> Option<String> {
    const GUIDANCE: &str = "Percent-encode a `/`, `?` or `#` inside the credential (`%2F`, `%3F`, \
                            `%23`), or write an `@` meant for the path as `%40`";
    match parsed_url(url) {
        Ok(parsed) if has_at_after_authority(url, &parsed) => Some(format!(
            "settings: url `{}` is ambiguous: it has an `@` after its host, so what comes before that \
             `@` would be read as the host and path, not as a credential. {GUIDANCE}",
            unparsed_target(url)
        )),
        Err(error) if url.contains('@') => Some(format!(
            "settings: url `{}` is ambiguous: it contains an `@` and could not be parsed ({error}). \
             Check the URL syntax. {GUIDANCE}",
            unparsed_target(url)
        )),
        _ => None,
    }
}

/// Split any userinfo OUT of `endpoint`: `(the clean endpoint, Some(Authorization: Basic
/// base64(user:pass)))` — RFC 7617, each half percent-decoded — or `(clean, None)` when it carries
/// no usable credential. Unparseable URLs still have any `@`-delimited userinfo cut via
/// [`cut_userinfo`], and URLs without userinfo are canonicalized when they carry whitespace,
/// control characters, backslashes, or non-standard scheme introducers. Empty userinfo, userinfo
/// with a colon in the username, and userinfo with an ASCII control character in either field are
/// cut with no `Authorization`. What the request carries never holds the secret in its URL.
pub(crate) fn split_credentials(endpoint: &str) -> (String, Option<SecureVec>) {
    let Ok(parsed) = parsed_url(endpoint) else {
        return (cut_userinfo(endpoint, ""), None);
    };
    let raw_userinfo = source_userinfo(endpoint, &parsed);
    let parsed_has_userinfo = has_userinfo(&parsed);
    if !parsed_has_userinfo && raw_userinfo.is_none() {
        let clean = if needs_canonicalization(endpoint) {
            parsed.as_str().to_owned()
        } else {
            endpoint.to_string()
        };
        return (clean, None);
    }

    let authorization =
        if parsed_has_userinfo && !raw_userinfo.is_some_and(has_ignored_userinfo_controls) {
            basic_authorization(parsed.username(), parsed.password())
        } else {
            None
        };
    // A parsed URL holds a userinfo only beside a non-empty host and never under `file:` (the URL
    // standard refuses both), so the userinfo is exactly what lies between its scheme and host.
    let prefix = &parsed[..Position::BeforeUsername];
    let suffix = &parsed[Position::BeforeHost..];
    let mut clean = String::with_capacity(prefix.len() + suffix.len());
    clean.push_str(prefix);
    clean.push_str(suffix);
    (clean, authorization)
}

/// Whether a parsed URL without userinfo needs canonicalization from `parsed.as_str()` rather than
/// preserving `endpoint` verbatim.
fn needs_canonicalization(endpoint: &str) -> bool {
    if endpoint
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return true;
    }
    let bytes = endpoint.as_bytes();
    let after_scheme = if bytes
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        &bytes[7..]
    } else if bytes
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        &bytes[8..]
    } else {
        return true;
    };
    after_scheme.starts_with(b"/")
}

/// Whether `parsed` carries a userinfo: a username or a password.
fn has_userinfo(parsed: &url::Url) -> bool {
    !parsed.username().is_empty() || parsed.password().is_some()
}

/// Userinfo in the original HTTP(S) authority, including a syntactically empty label.
fn source_userinfo<'a>(url: &'a str, parsed: &url::Url) -> Option<&'a str> {
    http_authority(url, parsed)
        .and_then(|(authority, _)| authority.rsplit_once('@'))
        .map(|(userinfo, _)| userinfo)
}

/// Tabs and newlines in HTTP(S) userinfo are discarded by the parser. RFC 7617 still forbids
/// them, even when the parsed userinfo is empty.
fn has_ignored_userinfo_controls(userinfo: &str) -> bool {
    userinfo.contains(['\t', '\r', '\n'])
}

/// Whether the userinfo `url` carries cannot be sent exactly as written as an `Authorization: Basic` credential:
/// a `:` in the username, an ASCII control character in either half (or a tab, CR or LF the parser discards), a
/// half that is not UTF-8, or an allocation that fails. Such settings are refused, never sent without it.
pub(crate) fn userinfo_unsendable(url: &str) -> bool {
    let Ok(parsed) = parsed_url(url) else {
        return false;
    };
    if source_userinfo(url, &parsed).is_some_and(has_ignored_userinfo_controls) {
        return true;
    }
    has_userinfo(&parsed) && !userinfo::sendable_as_basic(parsed.username(), parsed.password())
}

/// Whether `url` parses and carries a username, a password, or discarded userinfo controls.
#[cfg(test)]
pub(crate) fn carries_userinfo(url: &str) -> bool {
    parsed_url(url).is_ok_and(|parsed| {
        has_userinfo(&parsed)
            || source_userinfo(url, &parsed).is_some_and(has_ignored_userinfo_controls)
    })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../testing/weaver-conformance/rig.rs"]
mod weaver_rig;

#[cfg(test)]
#[path = "../../testing/otlp-conformance/driver/main.rs"]
mod conformance_driver;

#[cfg(test)]
#[path = "../../testing/otlp-conformance/check.rs"]
mod otlp_check;

#[cfg(test)]
#[path = "../../testing/otlp-conformance/command_tests.rs"]
mod otlp_command_tests;
