// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` of an `export.<name>.module: otlp` instance, the bag core hands `check` and `open`
//! (the `url` position is a `D_REF_PATH`, so core has resolved a module reference to its plain
//! string). Parsed by the config parser the fleet names (`sonic-rs`, AGREED 223); an unknown field or a
//! missing `url` is refused in serde's words (`unknown field …` / `missing field `url``).

use serde::Deserialize;

/// `settings:` of an `export.<name>.module: otlp` instance. Its `Debug` names the url as every line
/// the sink writes names it: userinfo, a non-OTLP path and the query masked. It is not `Serialize`:
/// the url can carry a credential. The url is wiped when the settings drop.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OtlpSettings {
    /// OTLP/HTTP traces endpoint URL (e.g. `http://localhost:4318/v1/traces`) — REQUIRED. When an
    /// `otlp` export instance is present busbar exports its spans there.
    pub url: String,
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

/// serde's words for `e`, without the ` at line L column C` and input fragment sonic-rs appends: the
/// refusal is one line the host prefixes with the instance, and the fragment would echo the bag and
/// any credential its url carries.
pub(crate) fn words(e: &sonic_rs::Error) -> String {
    let text = e.to_string();
    if e.line() == 0 {
        return text;
    }
    let position = format!(" at line {} column {}", e.line(), e.column());
    text.match_indices(&position)
        .map(|(at, _)| at)
        .find(|&at| {
            let rest = &text[at + position.len()..];
            rest.is_empty() || rest.starts_with("\n\n\t")
        })
        .map_or_else(|| text.clone(), |at| text[..at].to_owned())
}
