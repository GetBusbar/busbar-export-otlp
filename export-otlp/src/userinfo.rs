// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! URL userinfo extraction, RFC 7617 Basic encoding, and reply scrubbing in `SecureVec` storage.

use std::borrow::Cow;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::secure::SecureVec;

pub(crate) const CUT: &str = "***";
pub(crate) const BASIC_PREFIX: &[u8] = b"Basic ";

// Infallible test wrapper around raw percent-decoding:
// leaves malformed `%` escapes untouched and does not map `+` to space.
#[cfg(test)]
#[must_use]
pub(crate) fn percent_decode(s: &[u8]) -> SecureVec {
    decode(s, false).expect("percent-decoded credential allocation")
}

// Form-decodes query values ('+' -> space, '%2B' -> '+'); returns None on allocation failure.
#[must_use]
pub(crate) fn form_text(s: &[u8]) -> Option<SecureVec> {
    Some(lossy_text(&decode(s, true)?))
}

fn decode(s: &[u8], form: bool) -> Option<SecureVec> {
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = SecureVec::with_capacity(s.len()).ok()?;
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if c == b'%' {
            if let (Some(hi), Some(lo)) = (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) {
                out.extend_from_slice(&[(hi << 4) | lo]);
                i += 3;
                continue;
            }
        }
        out.extend_from_slice(&[if form && c == b'+' { b' ' } else { c }]);
        i += 1;
    }
    Some(out)
}

// RFC 7617 validation: no ':' in username, no ASCII controls, not both empty.
fn decoded_userinfo(
    username: &str,
    password: Option<&str>,
) -> Option<(SecureVec, Option<SecureVec>)> {
    let username = decode(username.as_bytes(), false)?;
    if username.contains(&b':') || username.iter().any(u8::is_ascii_control) {
        return None;
    }
    let password = match password {
        Some(p) => {
            let p = decode(p.as_bytes(), false)?;
            if p.iter().any(u8::is_ascii_control) {
                return None;
            }
            Some(p)
        }
        None => None,
    };
    if username.is_empty() && password.as_deref().is_none_or(|p| p.is_empty()) {
        return None;
    }
    Some((username, password))
}

fn encode_basic(username: &[u8], password: Option<&[u8]>) -> Option<SecureVec> {
    let pass = password.unwrap_or_default();
    let capacity = username.len().checked_add(1)?.checked_add(pass.len())?;
    let mut user_pass = SecureVec::with_capacity(capacity).ok()?;
    user_pass.extend_from_slice(username);
    user_pass.extend_from_slice(b":");
    user_pass.extend_from_slice(pass);
    let encoded_length = base64::encoded_len(user_pass.len(), true)?;
    let mut value = SecureVec::zeroed(encoded_length.checked_add(BASIC_PREFIX.len())?);
    value[..BASIC_PREFIX.len()].copy_from_slice(BASIC_PREFIX);
    STANDARD
        .encode_slice(&user_pass, &mut value[BASIC_PREFIX.len()..])
        .ok()?;
    Some(value)
}

// Builds RFC 7617 `Basic <base64(user:pass)>` from percent-decoded userinfo octets.
#[must_use]
pub(crate) fn basic_authorization(username: &str, password: Option<&str>) -> Option<SecureVec> {
    let (username, password) = decoded_userinfo(username, password)?;
    encode_basic(&username, password.as_deref())
}

// Validates that userinfo can be sent verbatim as RFC 7617 UTF-8 Basic auth.
#[must_use]
pub(crate) fn sendable_as_basic(username: &str, password: Option<&str>) -> bool {
    let Some((username, password)) = decoded_userinfo(username, password) else {
        return false;
    };
    std::str::from_utf8(&username).is_ok()
        && password
            .as_deref()
            .is_none_or(|p| std::str::from_utf8(p).is_ok())
        && encode_basic(&username, password.as_deref()).is_some()
}

// Strips userinfo up to the last '@' for unparseable URLs.
#[must_use]
pub(crate) fn cut_userinfo(url: &str, with: &str) -> String {
    let Some(at) = url.rfind('@') else {
        return url.to_string();
    };
    // RFC 3986 scheme grammar; anything else before `://` is part of userinfo and stripped.
    if let Some((scheme, _)) = url[..at].split_once("://") {
        if scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            return format!("{scheme}://{with}{}", &url[at + 1..]);
        }
    }
    format!("{with}{}", &url[at + 1..])
}

// Appends percent-decoded variants so unescaped echoes are also scrubbed; None when one could not
// be allocated, since a shorter list would leave that echo in place.
#[must_use]
pub(crate) fn and_decoded(parts: Vec<SecureVec>) -> Option<Vec<SecureVec>> {
    and_decoded_with(parts, |part| decode(part, false))
}

pub(crate) fn and_decoded_with(
    mut parts: Vec<SecureVec>,
    decode: impl Fn(&[u8]) -> Option<SecureVec>,
) -> Option<Vec<SecureVec>> {
    let given = parts.len();
    for at in 0..given {
        if parts[at].contains(&b'%') {
            let decoded = decode(&parts[at])?;
            parts.push(lossy_text(&decoded));
        }
    }
    Some(parts)
}

pub(crate) fn text(bytes: &SecureVec) -> &str {
    std::str::from_utf8(bytes).expect("credential text is UTF-8")
}

// UTF-8 lossy replacement directly into wiping storage.
pub(crate) fn lossy_text(mut bytes: &[u8]) -> SecureVec {
    let mut out = SecureVec::new();
    loop {
        match std::str::from_utf8(bytes) {
            Ok(_) => {
                out.extend_from_slice(bytes);
                return out;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                out.extend_from_slice(&bytes[..valid]);
                out.extend_from_slice("\u{fffd}".as_bytes());
                match error.error_len() {
                    Some(len) => bytes = &bytes[valid + len..],
                    None => return out,
                }
            }
        }
    }
}

// Redacts all credential parts, merging overlapping matches; borrows input when untouched.
#[must_use]
pub(crate) fn scrub<'a>(input: &'a str, parts: &[SecureVec]) -> Cow<'a, str> {
    // Track furthest match end per start byte to bound scratch storage to input length.
    let mut ends = Vec::<usize>::new();
    for needle in parts.iter().map(text) {
        let Some(first) = needle.chars().next() else {
            continue;
        };
        let mut from = 0;
        while let Some(offset) = input[from..].find(needle) {
            let at = from + offset;
            if ends.is_empty() {
                ends.resize(input.len(), 0);
            }
            ends[at] = ends[at].max(at + needle.len());
            from = at + first.len_utf8();
        }
    }

    if ends.is_empty() {
        return Cow::Borrowed(input);
    }
    let mut out = String::new();
    let mut copied = 0;
    for (at, end) in ends.into_iter().enumerate().filter(|&(_, end)| end != 0) {
        if at >= copied {
            out.push_str(&input[copied..at]);
            out.push_str(CUT);
        }
        copied = copied.max(end);
    }
    out.push_str(&input[copied..]);
    Cow::Owned(out)
}
