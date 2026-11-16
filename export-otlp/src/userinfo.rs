// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A CONFIGURED URL'S CREDENTIAL, KEPT TO ITS ONE USE: the userinfo of the operator's `url` becomes an
//! `Authorization: Basic` header value and leaves the URL; every piece of the URL that can carry a
//! credential is cut from foreign text (a collector's reply) before a line carries it. Every
//! intermediate that holds a credential is a `Zeroizing` buffer, wiped when it drops.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use zeroize::{Zeroize, Zeroizing};

/// What a cut part reads as.
const CUT: &str = "***";

/// `%XX` (two hex digits, either case) decoded to its octet; any other byte, a `%` not followed by two
/// hex digits included, stays as it is. A `+` is not a space.
#[must_use]
pub(crate) fn percent_decode(s: &[u8]) -> Zeroizing<Vec<u8>> {
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if c == b'%' {
            if let (Some(hi), Some(lo)) = (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// The userinfo as a Basic credential: `Basic ` and the padded standard base64 of `user:pass`
/// (RFC 7617; each half percent-decoded, read as octets whatever they spell). `None` when a username
/// holds a `:` (no Basic credential can carry it) or the userinfo is empty. A missing password is an
/// empty one.
#[must_use]
pub(crate) fn basic_authorization(
    username: &str,
    password: Option<&str>,
) -> Option<Zeroizing<String>> {
    let username = percent_decode(username.as_bytes());
    if username.contains(&b':') {
        return None;
    }
    let password = password.map(|p| percent_decode(p.as_bytes()));
    if username.is_empty() && password.is_none() {
        return None;
    }
    let pass: &[u8] = password.as_ref().map_or(&[][..], |p| &p[..]);
    let mut user_pass = Zeroizing::new(Vec::with_capacity(username.len() + 1 + pass.len()));
    user_pass.extend_from_slice(&username);
    user_pass.push(b':');
    user_pass.extend_from_slice(pass);
    let mut encoded = STANDARD.encode(&*user_pass);
    let value = Zeroizing::new(format!("Basic {encoded}"));
    encoded.zeroize();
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
pub(crate) fn and_decoded(mut parts: Vec<Zeroizing<String>>) -> Vec<Zeroizing<String>> {
    let given = parts.len();
    parts.reserve(given);
    for at in 0..given {
        let decoded = percent_decode(parts[at].as_bytes());
        parts.push(Zeroizing::new(
            String::from_utf8_lossy(&decoded).into_owned(),
        ));
    }
    parts
}

/// `text` with every occurrence of each of `parts` replaced by `***`, longest part first so a
/// part that is a prefix of another never leaves the rest of it showing. With `quoted`, each part is
/// also cut in its `{:?}` spelling (a message that will be written quoted).
#[must_use]
pub(crate) fn scrub(text: &str, parts: &[String], quoted: bool) -> String {
    let mut needles: Vec<Zeroizing<String>> = Vec::with_capacity(parts.len() * 2);
    for part in parts {
        needles.push(Zeroizing::new(part.clone()));
        if quoted {
            let escaped = format!("{part:?}");
            needles.push(Zeroizing::new(escaped[1..escaped.len() - 1].to_string()));
        }
    }
    needles.retain(|n| !n.is_empty());
    needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    needles.dedup();
    let mut out = Zeroizing::new(text.to_string());
    for needle in &needles {
        if out.contains(needle.as_str()) {
            let mut cut = Zeroizing::new(String::with_capacity(out.len()));
            let mut from = 0;
            for (at, _) in out.match_indices(needle.as_str()) {
                cut.push_str(&out[from..at]);
                cut.push_str(CUT);
                from = at + needle.len();
            }
            cut.push_str(&out[from..]);
            out = cut;
        }
    }
    std::mem::take(&mut *out)
}
