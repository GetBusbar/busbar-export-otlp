// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): what the door words or builds
//! only at open or refresh, or when something fails, kept out of line and outside the request-path
//! marker. Nothing here runs for a delivery that succeeds.

use std::borrow::Cow;

use busbar_contract::abi::sdk::conn::ConnFailure;
use busbar_contract::abi::sdk::exchange::Request;
use busbar_contract::abi::sdk::life::Refusal;

use crate::door::{AUTHORIZATION_FIELD, CONTENT_TYPE_FIELD, METHOD};
use crate::{scrub, CONTENT_TYPE, EXPORT_TIMEOUT_MS};

/// The request an endpoint's exports share, built once when the endpoint is: the plain fields of
/// every request, and the name its sealed `Authorization` field carries (empty when the settings
/// carry no credential).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Template {
    pub(crate) request: Request,
    pub(crate) authorization_name: Vec<u8>,
}

/// The template for the request target `path`; the SDK's `Request` owns its bytes, so they are
/// copied here once per endpoint, at open or refresh.
#[cold]
#[inline(never)]
pub(crate) fn template(path: &str, has_authorization: bool) -> Template {
    Template {
        request: Request {
            method: METHOD.to_vec(),
            target: path.as_bytes().to_vec(),
            fields: vec![(
                CONTENT_TYPE_FIELD.to_vec(),
                CONTENT_TYPE.as_bytes().to_vec(),
            )],
            body: Vec::new(),
            timeout_ms: EXPORT_TIMEOUT_MS,
        },
        authorization_name: if has_authorization {
            AUTHORIZATION_FIELD.to_vec()
        } else {
            Vec::new()
        },
    }
}

/// The Basic credential's token, an owned secret part of the endpoint.
#[cold]
#[inline(never)]
pub(crate) fn basic_token(value: &str) -> Option<String> {
    value.strip_prefix("Basic ").map(str::to_owned)
}

/// The one refusal of a settings document that does not parse.
#[cold]
#[inline(never)]
pub(crate) fn settings_refusal(error: &serde_json::Error) -> Refusal {
    Refusal::failed(format!("settings: {error}"))
}

/// `text` cut to `limit` characters, then `…`.
#[cold]
#[inline(never)]
pub(crate) fn capped(text: &str, limit: usize) -> Cow<'_, str> {
    let Some((end, _)) = text.char_indices().nth(limit) else {
        return Cow::Borrowed(text);
    };
    Cow::Owned(format!("{}…", &text[..end]))
}

/// The host's failure text, rendered once on the drop path, scrubbed of the endpoint's secrets.
#[cold]
#[inline(never)]
pub(crate) fn failure_text(error: &ConnFailure, secrets: &[String]) -> String {
    let raw = busbar_contract::secure::SecureString::from_args(format_args!("{error}"));
    scrub(&raw, secrets)
}
