// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Deserializer for `export.<name>.module: otlp` settings over a wiping arena.

use busbar_plugin_sdk::secure::SecureVec;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sonic_rs::BorrowedError;

// Debug masks credentials and Drop wipes `url`; intentionally not `Serialize`.
pub(crate) struct OtlpSettings {
    pub(crate) url: String,
}

macro_rules! visit_scalars_as {
    ($value:expr) => {
        visit_scalars_as!(@each $value; visit_bool: bool, visit_i64: i64, visit_i128: i128,
            visit_u64: u64, visit_u128: u128, visit_f64: f64);

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok($value)
        }
    };
    (@each $value:expr; $($name:ident: $ty:ty),*) => {
        $(
            fn $name<E: serde::de::Error>(self, _: $ty) -> Result<Self::Value, E> {
                Ok($value)
            }
        )*
    };
}

// Wipes the URL if serde aborts before OtlpSettings is constructed.
struct WipingString(String);

impl Drop for WipingString {
    fn drop(&mut self) {
        crate::owners::wipe(&mut self.0);
    }
}

// Never owns input excerpts or credential text.
#[derive(Debug)]
pub(crate) enum SettingsError {
    MissingUrl,
    DuplicateUrl,
    UnknownField(Option<String>),
    NotObject,
    InvalidTypeSettings,
    InvalidTypeUrl,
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

            visit_scalars_as!(UrlValue::WrongType);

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

            visit_scalars_as!(ParsedBag(Err(SettingsError::InvalidTypeSettings)));

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ParsedBag(Err(SettingsError::InvalidTypeSettings)))
            }

            // Schema requires an object; reject arrays rather than decoding as positional structs.
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ParsedBag(Err(SettingsError::NotObject)))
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
    // Empty input maps to MissingUrl; escapes decode into a wiping arena so credentials stay wiped.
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

// Built only from static text and validated field names so credentials are never echoed.
pub(crate) fn words(error: &SettingsError) -> String {
    match error {
        SettingsError::MissingUrl => "missing field `url`".to_owned(),
        SettingsError::DuplicateUrl => "duplicate field `url`".to_owned(),
        SettingsError::UnknownField(Some(field)) => {
            format!("unknown field `{field}`, expected `url`")
        }
        SettingsError::UnknownField(None) => "unknown field, expected `url`".to_owned(),
        SettingsError::NotObject => "expected a JSON object".to_owned(),
        SettingsError::InvalidTypeSettings => {
            "invalid type, expected struct OtlpSettings".to_owned()
        }
        SettingsError::InvalidTypeUrl => "invalid type, expected a string".to_owned(),
        SettingsError::TrailingCharacters => {
            "JSON has non-whitespace trailing characters after the value".to_owned()
        }
        SettingsError::Syntax(err) => err.reason().to_owned(),
    }
}
