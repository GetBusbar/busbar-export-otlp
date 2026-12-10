// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A partially masked URL spelling for the scrub inventory. The spelling can still contain
//! sensitive bytes, so [`mask_url`] builds it in wiping storage.

use busbar_plugin_sdk::secure::SecureVec;

/// What a masked part reads as.
const MASK: &[u8] = b"***";

/// Additional pair separators recognized when masking a query.
pub(crate) const SECONDARY_PAIR_SEPARATORS: [char; 2] = ['?', ';'];

/// Whether `b` is one of [`SECONDARY_PAIR_SEPARATORS`].
fn is_secondary_pair_separator(b: u8) -> bool {
    SECONDARY_PAIR_SEPARATORS.contains(&char::from(b))
}

/// A query or fragment key holding any of these (in any case) names a secret.
const SECRET_WORDS: &[&str] = &[
    "token",
    "key",
    "secret",
    "pass",
    "pwd",
    "auth",
    "sig",
    "credential",
    "session",
    "code",
];

/// `url` with its userinfo and every secret-looking query or fragment value masked; text with no
/// `://` is returned as it is.
#[must_use]
pub(crate) fn mask_url(url: &str) -> SecureVec {
    let Some((scheme, rest)) = url.split_once("://") else {
        return SecureVec::from(url.as_bytes());
    };
    let mut out = SecureVec::with_capacity(url.len()).expect("secure buffer allocation");
    out.extend_from_slice(scheme.as_bytes());
    out.extend_from_slice(b"://");
    match rest.rfind('@') {
        Some(at) => {
            out.extend_from_slice(MASK);
            out.extend_from_slice(b"@");
            mask_pairs(&mut out, &rest[at + 1..], rest[..at].contains(['?', '#']));
        }
        None => mask_pairs(&mut out, rest, false),
    }
    out
}

/// `s` onto `out`, its secret-looking pair values masked: from its first `?` or `#`, or from its
/// start when `open`. Each pair is read in place, never copied out of `s`.
fn mask_pairs(out: &mut SecureVec, s: &str, open: bool) {
    let start = if open {
        0
    } else {
        match s.find(['?', '#']) {
            Some(i) => i,
            None => {
                out.extend_from_slice(s.as_bytes());
                return;
            }
        }
    };
    out.extend_from_slice(&s.as_bytes()[..start]);
    // A raw `;` or `?` is legal inside a value (RFC 3986 3.4): a keyless segment they split off
    // right after a masked value is that value's tail, and is dropped with it.
    let mut masked = false;
    let mut after = None;
    let mut pair_at = start;
    for (i, separator) in s.as_bytes()[start..].iter().copied().enumerate() {
        if matches!(separator, b'#' | b'&') || is_secondary_pair_separator(separator) {
            let at = start + i;
            masked = push_pair(
                out,
                &s[pair_at..at],
                masked && after.is_some_and(is_secondary_pair_separator),
            );
            out.extend_from_slice(&[separator]);
            after = Some(separator);
            pair_at = at + 1;
        }
    }
    push_pair(
        out,
        &s[pair_at..],
        masked && after.is_some_and(is_secondary_pair_separator),
    );
}

/// `pair` onto `out`, its value masked when its key looks like a secret; whether the value that
/// ends here is masked (`continued`: `pair` is the keyless tail of a masked value, so it is dropped).
fn push_pair(out: &mut SecureVec, pair: &str, continued: bool) -> bool {
    match pair.split_once('=') {
        Some((key, value)) if !value.is_empty() && secret_looking(key) => {
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(b"=");
            out.extend_from_slice(MASK);
            true
        }
        None if continued => true,
        _ => {
            out.extend_from_slice(pair.as_bytes());
            false
        }
    }
}

/// Whether `key` names a secret: holds a [`SECRET_WORDS`] word in any ASCII case, compared in
/// place.
fn secret_looking(key: &str) -> bool {
    let key = key.as_bytes();
    SECRET_WORDS.iter().any(|word| {
        key.windows(word.len())
            .any(|at| at.eq_ignore_ascii_case(word.as_bytes()))
    })
}
