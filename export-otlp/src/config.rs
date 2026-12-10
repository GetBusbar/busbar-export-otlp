// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` of an `export.<name>.module: otlp` instance, the bag core hands `check` and `open`
//! (the `url` position is a `D_REF_PATH`, so core has resolved a module reference to its plain
//! string). Parsed by the config parser the fleet names (`sonic-rs`, AGREED 223) using its borrowed
//! decoder over a wiping arena, with one-line refusals for malformed settings, unknown fields and a
//! missing `url`.

use busbar_plugin_sdk::secure::SecureVec;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sonic_rs::BorrowedError;

/// `settings:` of an `export.<name>.module: otlp` instance. Its `Debug` names the url as every line
/// the sink writes names it: userinfo, a non-OTLP path and the query masked. It is not `Serialize`:
/// the url can carry a credential. The url is wiped when the settings drop.
pub(crate) struct OtlpSettings {
    /// OTLP/HTTP traces endpoint URL (e.g. `http://localhost:4318/v1/traces`) — REQUIRED. When an
    /// `otlp` export instance is present busbar exports its spans there. A loopback, private or
    /// cluster collector is reached only through the instance's `private_reach` listing its exact
    /// origin (`http://localhost:4318` here, with `insecure_transport` for plaintext); otherwise the
    /// host refuses the dial (BUSBAR-5051).
    pub(crate) url: String,
}

/// Serde can drop the URL before the enclosing settings are fully deserialized.
struct WipingString(String);

impl Drop for WipingString {
    fn drop(&mut self) {
        crate::owners::wipe(&mut self.0);
    }
}

/// Why a settings bag could not be parsed. Never owns an input excerpt or credential text.
#[derive(Debug)]
pub(crate) enum SettingsError {
    MissingUrl,
    DuplicateUrl,
    UnknownField(Option<String>),
    EmptySeq,
    InvalidTypeSettings,
    InvalidTypeUrl,
    InvalidSettings,
    TrailingCharacters,
    Syntax(BorrowedError),
}

enum UrlValue {
    Str(WipingString),
    WrongType,
}

impl<'de> Deserialize<'de> for UrlValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UrlVisitor;

        impl<'de> Visitor<'de> for UrlVisitor {
            type Value = UrlValue;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UrlValue::Str(WipingString(v.to_owned())))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UrlValue::WrongType)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(UrlValue::WrongType)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(UrlValue::WrongType)
            }
        }

        deserializer.deserialize_any(UrlVisitor)
    }
}

struct ParsedBag(Result<OtlpSettings, SettingsError>);

impl<'de> Deserialize<'de> for ParsedBag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BagVisitor;

        impl<'de> Visitor<'de> for BagVisitor {
            type Value = ParsedBag;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("struct OtlpSettings")
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let Some(first) = seq.next_element::<UrlValue>()? else {
                    return Ok(ParsedBag(Err(SettingsError::EmptySeq)));
                };
                let mut extra = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    extra = true;
                }
                if extra {
                    return Ok(ParsedBag(Err(SettingsError::InvalidSettings)));
                }
                match first {
                    UrlValue::Str(mut url) => Ok(ParsedBag(Ok(OtlpSettings {
                        url: std::mem::take(&mut url.0),
                    }))),
                    UrlValue::WrongType => Ok(ParsedBag(Err(SettingsError::InvalidTypeUrl))),
                }
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut url: Option<WipingString> = None;
                let mut err: Option<SettingsError> = None;
                while let Some(key) = map.next_key::<&'de str>()? {
                    if sonic_rs::is_number_token(key) {
                        let _ = map.next_value::<IgnoredAny>()?;
                        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                        return Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)));
                    }
                    if key == "url" {
                        if url.is_some() {
                            let _ = map.next_value::<IgnoredAny>()?;
                            if err.is_none() {
                                err = Some(SettingsError::DuplicateUrl);
                            }
                        } else {
                            match map.next_value::<UrlValue>()? {
                                UrlValue::Str(value) => url = Some(value),
                                UrlValue::WrongType => {
                                    if err.is_none() {
                                        err = Some(SettingsError::InvalidTypeUrl);
                                    }
                                }
                            }
                        }
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                        if err.is_none() {
                            err = Some(SettingsError::UnknownField(
                                is_safe_field_name(key).then(|| key.to_owned()),
                            ));
                        }
                    }
                }
                if let Some(error) = err {
                    return Ok(ParsedBag(Err(error)));
                }
                let Some(mut url) = url else {
                    return Ok(ParsedBag(Err(SettingsError::MissingUrl)));
                };
                Ok(ParsedBag(Ok(OtlpSettings {
                    url: std::mem::take(&mut url.0),
                })))
            }
        }

        deserializer.deserialize_any(BagVisitor)
    }
}

fn is_safe_field_name(field: &str) -> bool {
    let mut bytes = field.bytes();
    field.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl OtlpSettings {
    /// The settings `bag` names. An empty bag is `{}`, so it is refused for the missing `url`, not
    /// as JSON that ended early. Decodes JSON escapes into a wiping arena so URL credentials never
    /// enter unwiped parser scratch.
    pub(crate) fn parse(bag: &[u8]) -> Result<Self, SettingsError> {
        if bag.iter().all(u8::is_ascii_whitespace) {
            return Err(SettingsError::MissingUrl);
        }
        let mut decoded = SecureVec::zeroed(bag.len());
        let parsed: ParsedBag = match sonic_rs::from_slice_borrowed(bag, &mut decoded) {
            Ok(parsed) => parsed,
            Err(err) => {
                if err.classify() == sonic_rs::error::Category::Syntax
                    && err.offset() > 0
                    && bag.get(..err.offset()).is_some_and(|prefix| {
                        sonic_rs::from_slice_borrowed::<IgnoredAny>(prefix, &mut decoded).is_ok()
                    })
                {
                    return Err(SettingsError::TrailingCharacters);
                }
                return Err(SettingsError::Syntax(err));
            }
        };
        parsed.0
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

/// The one-line settings refusal, constructed solely from fixed diagnostic text and validated
/// field names without ever copying credential input into an error buffer.
pub(crate) fn words(error: &SettingsError) -> String {
    match error {
        SettingsError::MissingUrl => "missing field `url`".to_owned(),
        SettingsError::DuplicateUrl => "duplicate field `url`".to_owned(),
        SettingsError::UnknownField(Some(field)) => {
            format!("unknown field `{field}`, expected `url`")
        }
        SettingsError::UnknownField(None) => "unknown field, expected `url`".to_owned(),
        SettingsError::EmptySeq => {
            "invalid length 0, expected struct OtlpSettings with 1 element".to_owned()
        }
        SettingsError::InvalidTypeSettings => {
            "invalid type, expected struct OtlpSettings".to_owned()
        }
        SettingsError::InvalidTypeUrl => "invalid type, expected a string".to_owned(),
        SettingsError::InvalidSettings => "invalid settings".to_owned(),
        SettingsError::TrailingCharacters => {
            "JSON has non-whitespace trailing characters after the value".to_owned()
        }
        SettingsError::Syntax(err) => err.reason().to_owned(),
    }
}
