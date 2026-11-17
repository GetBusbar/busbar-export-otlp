// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A CONFIGURED URL'S CREDENTIAL, KEPT TO ITS ONE USE: the userinfo of the operator's `url` becomes an
//! `Authorization: Basic` header value and leaves the URL; every piece of the URL that can carry a
//! credential is cut from foreign text (a collector's reply) before a line carries it. Every
//! intermediate that holds a credential is a `SecureVec` buffer, wiped when it drops.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_abi::secure::SecureVec;
use std::io::Write as _;

/// What a cut part reads as.
const CUT: &str = "***";

/// `%XX` (two hex digits, either case) decoded to its octet; any other byte, a `%` not followed by two
/// hex digits included, stays as it is. A `+` is not a space.
#[must_use]
pub(crate) fn percent_decode(s: &[u8]) -> SecureVec {
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = SecureVec::with_capacity(s.len()).expect("percent-decoded credential allocation");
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
        out.extend_from_slice(&[c]);
        i += 1;
    }
    out
}

/// The userinfo as a Basic credential: `Basic ` and the padded standard base64 of `user:pass`
/// (RFC 7617; each half percent-decoded, read as octets whatever they spell). `None` when a username
/// holds a `:` (no Basic credential can carry it) or the userinfo is empty. A missing password is an
/// empty one.
#[must_use]
pub(crate) fn basic_authorization(username: &str, password: Option<&str>) -> Option<SecureVec> {
    let username = percent_decode(username.as_bytes());
    if username.contains(&b':') {
        return None;
    }
    let password = password.map(|p| percent_decode(p.as_bytes()));
    if username.is_empty() && password.is_none() {
        return None;
    }
    let pass: &[u8] = password.as_ref().map_or(&[][..], |p| &p[..]);
    let mut user_pass = SecureVec::with_capacity(username.len() + 1 + pass.len())
        .expect("Basic credential allocation");
    user_pass.extend_from_slice(&username);
    user_pass.extend_from_slice(b":");
    user_pass.extend_from_slice(pass);
    let encoded_length =
        base64::encoded_len(user_pass.len(), true).expect("Basic credential length");
    let mut value = SecureVec::zeroed(6 + encoded_length);
    value[..6].copy_from_slice(b"Basic ");
    STANDARD
        .encode_slice(&user_pass, &mut value[6..])
        .expect("exact Basic credential output length");
    Some(value)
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

/// The ambiguous-URL refusal: `Some(the refusal)` when `from_path` (what follows the parsed host)
/// carries an `@`, naming `shown` (the URL as a line may name it) and never the credential.
#[must_use]
pub(crate) fn ambiguous_url(shown: &str, from_path: &str) -> Option<String> {
    if !from_path.contains('@') {
        return None;
    }
    Some(format!(
        "settings: url `{shown}` is ambiguous: it has an `@` after its host, so what comes before that \
         `@` would be read as the host and path, not as a credential. Percent-encode a `/`, `?` or \
         `#` inside the credential (`%2F`, `%3F`, `%23`), or write an `@` meant for the path as \
         `%40`"
    ))
}

/// `parts` and each part percent-decoded (a credential written escaped may be echoed unescaped).
#[must_use]
pub(crate) fn and_decoded(mut parts: Vec<SecureVec>) -> Vec<SecureVec> {
    let given = parts.len();
    parts.reserve(given);
    for at in 0..given {
        let decoded = percent_decode(&parts[at]);
        parts.push(lossy_text(&decoded));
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

/// `text` with every occurrence of each part replaced by `***`, longest first so a prefix never
/// leaves its suffix showing. With `quoted`, also cut the interior of each part's Debug spelling.
#[must_use]
pub(crate) fn scrub(input: &str, parts: &[SecureVec], quoted: bool) -> String {
    let mut needles: Vec<SecureVec> = Vec::with_capacity(parts.len() * 2);
    for part in parts {
        needles.push(SecureVec::from(part.as_slice()));
        if quoted {
            let mut escaped = SecureVec::new();
            write!(&mut escaped, "{:?}", text(part)).expect("quoted credential allocation");
            escaped.truncate(escaped.len() - 1);
            escaped.consume(1);
            needles.push(escaped);
        }
    }
    needles.retain(|n| !n.is_empty());
    needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    needles.dedup_by(|a, b| a.as_slice() == b.as_slice());
    let mut out = SecureVec::from(input.as_bytes());
    for needle in &needles {
        if text(&out).contains(text(needle)) {
            let mut cut = SecureVec::new();
            let mut from = 0;
            for (at, _) in text(&out).match_indices(text(needle)) {
                cut.extend_from_slice(&out[from..at]);
                cut.extend_from_slice(CUT.as_bytes());
                from = at + needle.len();
            }
            cut.extend_from_slice(&out[from..]);
            out = cut;
        }
    }
    text(&out).to_string()
}
