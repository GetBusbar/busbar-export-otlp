// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` of an `export.<name>.module: otlp` instance, the bag core hands `check` and `open`
//! (the `url` position is a `D_REF_PATH`, so core has resolved a module reference to its plain
//! string). Parsed by the config parser the fleet names (`sonic-rs`, AGREED 223), with one-line
//! refusals for malformed settings, unknown fields and a missing `url`.

use std::io::Write as _;

use busbar_plugin_sdk::secure::SecureVec;
use serde::Deserialize;
use sonic_rs::error::Category;

/// `settings:` of an `export.<name>.module: otlp` instance. Its `Debug` names the url as every line
/// the sink writes names it: userinfo, a non-OTLP path and the query masked. It is not `Serialize`:
/// the url can carry a credential. The url is wiped when the settings drop.
#[derive(Deserialize)]
#[serde(from = "WireSettings")]
pub(crate) struct OtlpSettings {
    /// OTLP/HTTP traces endpoint URL (e.g. `http://localhost:4318/v1/traces`) — REQUIRED. When an
    /// `otlp` export instance is present busbar exports its spans there. A loopback, private or
    /// cluster collector is reached only through the instance's `private_reach` listing its exact
    /// origin (`http://localhost:4318` here, with `insecure_transport` for plaintext); otherwise the
    /// host refuses the dial (BUSBAR-5051).
    pub(crate) url: String,
}

#[derive(Deserialize)]
#[serde(rename = "OtlpSettings", deny_unknown_fields)]
struct WireSettings {
    url: WipingString,
}

/// Serde can drop the URL before the enclosing settings are fully deserialized.
#[derive(Deserialize)]
#[serde(transparent)]
struct WipingString(String);

impl Drop for WipingString {
    fn drop(&mut self) {
        crate::owners::wipe(&mut self.0);
    }
}

impl From<WireSettings> for OtlpSettings {
    fn from(mut wire: WireSettings) -> Self {
        Self {
            url: std::mem::take(&mut wire.url.0),
        }
    }
}

impl OtlpSettings {
    /// The settings `bag` names. An empty bag is `{}`, so it is refused for the missing `url`, not
    /// as JSON that ended early.
    pub(crate) fn parse(bag: &[u8]) -> Result<Self, sonic_rs::Error> {
        if bag.iter().all(u8::is_ascii_whitespace) {
            return sonic_rs::from_slice(b"{}");
        }
        sonic_rs::from_slice(bag)
    }
}

impl Drop for OtlpSettings {
    fn drop(&mut self) {
        crate::owners::wipe(&mut self.url);
    }
}

impl std::fmt::Debug for OtlpSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpSettings")
            .field("url", &crate::log_target(&self.url))
            .finish()
    }
}

/// The one-line settings refusal. Render the input-bearing sonic-rs diagnostic into wiping storage
/// before selecting what can appear in the refusal. Sonic-rs owns the context it attaches to the
/// error itself.
pub(crate) fn words(error: &sonic_rs::Error) -> String {
    let mut rendered = SecureVec::new();
    if write!(rendered, "{error}").is_err() {
        return INVALID_SETTINGS.into();
    }
    let Ok(text) = std::str::from_utf8(rendered.as_slice()) else {
        return INVALID_SETTINGS.into();
    };
    let Some(prefix) = diagnostic_prefix(error, text) else {
        return INVALID_SETTINGS.into();
    };
    let visible = match error.classify() {
        // Syntax and EOF codes from the slice decoder use fixed message text before the position.
        Category::Syntax | Category::Eof => prefix,
        Category::TypeUnmatched => data_words(prefix),
        _ => INVALID_SETTINGS,
    };
    let mut line = String::with_capacity(visible.len());
    for ch in visible.chars() {
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            line.extend(ch.escape_default());
        } else {
            line.push(ch);
        }
    }
    line
}

const INVALID_SETTINGS: &str = "invalid settings";

fn diagnostic_prefix<'a>(error: &sonic_rs::Error, text: &'a str) -> Option<&'a str> {
    if error.line() == 0 {
        return Some(text);
    }
    let position = format!(" at line {} column {}", error.line(), error.column());
    text.match_indices(&position).find_map(|(at, _)| {
        let rest = &text[at + position.len()..];
        (rest.is_empty() || rest.starts_with("\n\n\t")).then_some(&text[..at])
    })
}

fn data_words(text: &str) -> &str {
    match text {
        "missing field `url`" | "duplicate field `url`" => return text,
        "invalid length 0, expected struct WireSettings with 1 element" => {
            return "invalid length 0, expected struct OtlpSettings with 1 element";
        }
        _ => {}
    }
    if let Some(field) = text
        .strip_prefix("unknown field `")
        .and_then(|rest| rest.strip_suffix("`, expected `url`"))
    {
        // Ordinary setting names are useful in a typo diagnostic. Other text may be input data.
        let mut bytes = field.bytes();
        if field.len() <= 64
            && bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return text;
        }
        return "unknown field, expected `url`";
    }
    if text.starts_with("invalid type: ") {
        return if text.ends_with(", expected a string") {
            "invalid type, expected a string"
        } else {
            "invalid type, expected struct OtlpSettings"
        };
    }
    INVALID_SETTINGS
}
