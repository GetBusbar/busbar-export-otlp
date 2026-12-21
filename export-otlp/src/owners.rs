// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::ops::Deref;

use busbar_plugin_sdk::secure::SecureVec;

// Moves owned text into SecureVec without copying so its bytes are wiped on drop.
pub(crate) fn wipe(text: &mut String) {
    drop(SecureVec::from(std::mem::take(text).into_bytes()));
}

// Wraps url::Url and wipes its owned serialization via From<Url> on drop.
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
