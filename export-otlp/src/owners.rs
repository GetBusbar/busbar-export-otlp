// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::ops::Deref;

use busbar_plugin_abi::secure::SecureVec;

/// Hand an owned text to the shared ABI owner, which wipes its bytes as it drops (adopted without a
/// copy); `text` is left empty.
pub(crate) fn wipe(text: &mut String) {
    drop(SecureVec::from(std::mem::take(text).into_bytes()));
}

/// The URL parser owns a serialization separate from the operator's setting. Consume it through
/// Url's safe From<Url> implementation before wiping; never mutate Url's private representation.
pub(crate) struct ParsedUrl(Option<url::Url>);

impl ParsedUrl {
    pub(crate) fn parse(text: &str) -> Result<Self, url::ParseError> {
        url::Url::parse(text).map(|url| Self(Some(url)))
    }
}

impl Deref for ParsedUrl {
    type Target = url::Url;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("owned parsed URL")
    }
}

impl Drop for ParsedUrl {
    fn drop(&mut self) {
        if let Some(url) = self.0.take() {
            drop(SecureVec::from(String::from(url).into_bytes()));
        }
    }
}
