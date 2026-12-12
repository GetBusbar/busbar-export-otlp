// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A CONFIGURED URL'S CREDENTIAL, KEPT TO ITS ONE USE: the userinfo of the operator's `url` becomes an
//! `Authorization: Basic` header value and leaves the URL; every piece of the URL that can carry a
//! credential is cut from foreign text (a collector's reply) before a line carries it. Every
//! intermediate that holds a credential is a `SecureVec` buffer, wiped when it drops.

use std::borrow::Cow;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::secure::SecureVec;

/// What a cut part reads as.
const CUT: &str = "***";
/// The `Authorization` header prefix for HTTP Basic credentials (RFC 7617).
pub(crate) const BASIC_PREFIX: &[u8] = b"Basic ";

/// `%XX` (two hex digits, either case) decoded to its octet; any other byte, a `%` not followed by two
/// hex digits included, stays as it is. A `+` is not a space. Only the tests ask for the infallible form.
#[cfg(test)]
#[must_use]
pub(crate) fn percent_decode(s: &[u8]) -> SecureVec {
    decode(s, false).expect("percent-decoded credential allocation")
}

/// A query value decoded as URL form text. Literal `+` becomes a space, and `%2B` becomes `+`. `None` when the
/// allocation fails (the caller then has one scrub part fewer, never a wrong credential).
#[must_use]
pub(crate) fn form_text(s: &[u8]) -> Option<SecureVec> {
    Some(lossy_text(&decode(s, true)?))
}

/// The decoded bytes in custody, or `None` when the allocation fails.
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

/// Percent-decode and validate userinfo for RFC 7617 Basic authentication: no `:` in username, no
/// ASCII control characters in either field, and not empty in both.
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

/// Encode pre-validated userinfo octets as `Basic <base64(user:pass)>`.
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

/// The userinfo as a Basic credential: `Basic ` and the padded standard base64 of `user:pass`
/// (RFC 7617; each half percent-decoded, read as octets whatever they spell). `None` when a username
/// holds a `:`, either field contains an ASCII control character, or the userinfo is empty. A
/// missing password is an empty one.
#[must_use]
pub(crate) fn basic_authorization(username: &str, password: Option<&str>) -> Option<SecureVec> {
    let (username, password) = decoded_userinfo(username, password)?;
    encode_basic(&username, password.as_deref())
}

/// Whether the userinfo can be sent as an `Authorization: Basic` credential exactly as written: both halves
/// percent-decode to UTF-8 (RFC 7617 `charset=UTF-8`), the username holds no `:`, neither half holds an ASCII
/// control character, and every allocation succeeds. `false` means the settings are refused, never that the
/// credential is dropped.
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

/// `url` with the text between its scheme's `://` and its last `@` replaced by `with`: a userinfo cut
/// out of text that is not (or may not be) a parseable URL. No `@` leaves it as it is.
#[must_use]
pub(crate) fn cut_userinfo(url: &str, with: &str) -> String {
    let Some(at) = url.rfind('@') else {
        return url.to_string();
    };
    // A scheme is ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ); anything else before the `://` is
    // part of the userinfo itself and is cut with it.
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

/// `parts` and each part percent-decoded (a credential written escaped may be echoed unescaped).
#[must_use]
pub(crate) fn and_decoded(mut parts: Vec<SecureVec>) -> Vec<SecureVec> {
    let given = parts.len();
    for at in 0..given {
        if parts[at].contains(&b'%') {
            if let Some(decoded) = decode(&parts[at], false) {
                parts.push(lossy_text(&decoded));
            }
        }
    }
    parts
}

/// Borrow text that was constructed from UTF-8 without transferring its secure owner.
pub(crate) fn text(bytes: &SecureVec) -> &str {
    std::str::from_utf8(bytes).expect("credential text is UTF-8")
}

/// String::from_utf8_lossy's replacement semantics, written directly into guarded storage.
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

/// Redact every occurrence of a credential part in the original collector text. Overlapping
/// occurrences share a mask, including overlapping occurrences of the same part. Borrow the
/// original text when it has no matches.
#[must_use]
pub(crate) fn scrub<'a>(input: &'a str, parts: &[SecureVec]) -> Cow<'a, str> {
    // Keep only the furthest match end for each start byte. Storage is bounded by input length
    // even when many parts match at the same position.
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
