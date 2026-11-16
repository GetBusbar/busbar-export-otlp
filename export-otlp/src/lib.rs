// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OTLP/HTTP trace export sink plugin (`kind: export`, module `otlp`).
//! Encodes `traces` batches into `ExportTraceServiceRequest` protobuf and delivers via host FETCH.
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

pub(crate) const CONTENT_TYPE: &str = "application/x-protobuf";
// Default OTLP traces path; safe to retain unmasked in logs.
const OTLP_TRACES_PATH: &str = "/v1/traces";

pub(crate) fn parsed_url(text: &str) -> Result<owners::ParsedUrl, url::ParseError> {
    owners::ParsedUrl::parse(text)
}

// Formats a URL for logs/Debug: masks userinfo, non-default paths, and queries; drops fragments.
// Hostless or ambiguous inputs keep only an http/https scheme to avoid leaking credentials.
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

// Collects credential-bearing URL parts (raw, percent/form-decoded, and Basic token) in wiping
// storage, sorted longest-first for scrubbing collector replies; None when a needle could not be allocated.
pub(crate) fn secret_parts(
    url: &str,
    clean: &str,
    authorization: Option<&[u8]>,
) -> Option<Vec<SecureVec>> {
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
                    form_values.push(userinfo::form_text(value.as_bytes())?);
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
    let mut parts = userinfo::and_decoded(parts)?;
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
    Some(parts)
}

// Splits query fields before decoding so percent-encoded separators stay data.
fn query_values(query: &str) -> impl Iterator<Item = &str> {
    query
        .split('&')
        .flat_map(|field| {
            let mut subfields = field.split(mask::SECONDARY_PAIR_SEPARATORS);
            let first = subfields.next().filter(|part| part.len() < field.len());
            std::iter::once(field).chain(first).chain(subfields)
        })
        // A field without `=`, or whose text after the first `=` is empty or all `=` padding
        // (such as a bare base64 token), can itself be the secret; scrub with and without padding.
        .flat_map(|field| {
            let (first, second) = match field.split_once('=') {
                None => (Some(field), None),
                Some((key, value)) if value.bytes().all(|b| b == b'=') => {
                    (Some(field), (!key.is_empty()).then_some(key))
                }
                Some((_, value)) => (Some(value), None),
            };
            first.into_iter().chain(second)
        })
        .filter(|value| !value.is_empty())
}

fn unparsed_target(url: &str) -> String {
    let scheme = url
        .split_once(':')
        .map(|(s, _)| s)
        .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"));
    scheme.map_or_else(|| "***".to_string(), |s| format!("{s}:***"))
}

// Slices raw HTTP(S) authority and tail, mirroring URL parser tab/newline/slash handling.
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

// Inspect raw tail because path normalization can drop a literal '@'.
fn has_at_after_authority(url: &str, parsed: &url::Url) -> bool {
    let tail = match http_authority(url, parsed) {
        Some((_, tail)) => tail,
        None => &parsed[Position::BeforePath..],
    };
    tail.contains('@')
}

// Reject URLs with '@' after the authority or unparseable '@' to prevent credential/host confusion.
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

// Splits RFC 7617 Basic userinfo out of the endpoint URL; unparseable URLs still strip userinfo.
// Drops credentials with control bytes or ':' in username, and canonicalizes non-canonical URLs.
// Drops the fragment too: HTTP never sends one, and the host refuses a FETCH destination holding `#`.
pub(crate) fn split_credentials(endpoint: &str) -> (String, Option<SecureVec>) {
    let Ok(parsed) = parsed_url(endpoint) else {
        return (cut_userinfo(endpoint, ""), None);
    };
    let raw_userinfo = source_userinfo(endpoint, &parsed);
    let parsed_has_userinfo = has_userinfo(&parsed);
    if !parsed_has_userinfo && raw_userinfo.is_none() {
        let clean = if needs_canonicalization(endpoint) {
            &parsed[..Position::AfterQuery]
        } else {
            endpoint
                .split_once('#')
                .map_or(endpoint, |(target, _)| target)
        };
        let clean = clean.to_owned();
        return (clean, None);
    }

    let authorization =
        if parsed_has_userinfo && !raw_userinfo.is_some_and(has_ignored_userinfo_controls) {
            basic_authorization(parsed.username(), parsed.password())
        } else {
            None
        };
    // Parsed URLs only hold userinfo beside a non-empty host (never `file:`), between scheme and host.
    let prefix = &parsed[..Position::BeforeUsername];
    let suffix = &parsed[Position::BeforeHost..Position::AfterQuery];
    let mut clean = String::with_capacity(prefix.len() + suffix.len());
    clean.push_str(prefix);
    clean.push_str(suffix);
    (clean, authorization)
}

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

fn has_userinfo(parsed: &url::Url) -> bool {
    !parsed.username().is_empty() || parsed.password().is_some()
}

fn source_userinfo<'a>(url: &'a str, parsed: &url::Url) -> Option<&'a str> {
    http_authority(url, parsed)
        .and_then(|(authority, _)| authority.rsplit_once('@'))
        .map(|(userinfo, _)| userinfo)
}

// URL parsers strip tabs/newlines in userinfo, which RFC 7617 still forbids.
fn has_ignored_userinfo_controls(userinfo: &str) -> bool {
    userinfo.contains(['\t', '\r', '\n'])
}

// True when configured userinfo cannot be sent verbatim as RFC 7617 UTF-8 Basic auth.
pub(crate) fn userinfo_unsendable(url: &str) -> bool {
    let Ok(parsed) = parsed_url(url) else {
        return false;
    };
    if source_userinfo(url, &parsed).is_some_and(has_ignored_userinfo_controls) {
        return true;
    }
    has_userinfo(&parsed) && !userinfo::sendable_as_basic(parsed.username(), parsed.password())
}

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
