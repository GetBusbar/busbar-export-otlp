// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one cold sibling of the request-path modules (`otlp`, `proto`, `doc`): the lines and refusals a
//! delivery formats only when something is off (a skipped record, a non-2xx answer, a collector's
//! partial rejection, an unreadable batch, refused settings). Every fn is `#[cold]`; none loops.

use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::typed::{refused, Fail, NeedErr};

use crate::otlp::{
    need_text, Note, Unreadable, DISABLED, NON_2XX, PARTIAL_REJECTION, PARTIAL_WARNING,
    SKIPPED_RECORD, TRANSPORT_FAILURE,
};

/// The first FETCH was refused by the host: the exporter is disabled.
#[cold]
pub(crate) fn disabled_note(shown: &str, error: NeedErr) -> Note {
    Note {
        level: level::ERROR,
        error: DISABLED,
        text: format!(
            "endpoint={shown} {:?}; disabling OTLP trace export",
            need_text(error)
        ),
    }
}

/// The first response for an active instance.
#[cold]
pub(crate) fn enabled_note(shown: &str) -> Note {
    Note {
        level: level::INFO,
        error: 0,
        text: format!("endpoint={shown} OTLP tracing enabled"),
    }
}

/// A non-2xx answer.
#[cold]
pub(crate) fn non_2xx_note(shown: &str, status: u16) -> Note {
    Note {
        level: level::WARN,
        error: NON_2XX,
        text: format!(
            "endpoint={shown} status={status} OTLP span export returned a non-2xx status"
        ),
    }
}

/// A failed FETCH.
#[cold]
pub(crate) fn transport_note(shown: &str, error: NeedErr) -> Note {
    Note {
        level: level::WARN,
        error: TRANSPORT_FAILURE,
        text: format!(
            "endpoint={shown} error={:?} OTLP span export {}",
            need_text(error),
            if matches!(error, NeedErr::Denied) {
                "was refused"
            } else {
                "failed"
            }
        ),
    }
}

/// A 2xx whose reply is not a valid protobuf response.
#[cold]
pub(crate) fn reply_invalid_note<E: std::fmt::Display>(
    shown: &str,
    status: u16,
    decode: &E,
) -> Note {
    Note {
        level: level::WARN,
        error: PARTIAL_WARNING,
        text: format!(
            "endpoint={shown} status={status} error={decode} OTLP collector reply is not a valid \
             protobuf response; partial-success details are unavailable"
        ),
    }
}

/// A collector's `partial_success`: a negative count, a rejection, or a warning.
#[cold]
pub(crate) fn partial_note(shown: &str, rejected_spans: i64, message: &str) -> Note {
    let (error, text) = if rejected_spans < 0 {
        (
            PARTIAL_WARNING,
            format!(
                "endpoint={shown} rejected_spans={rejected_spans} OTLP collector reply carries a \
                 negative rejected span count; partial-success details are unavailable: {message:?}"
            ),
        )
    } else if rejected_spans > 0 {
        (
            PARTIAL_REJECTION,
            format!(
                "endpoint={shown} rejected_spans={rejected_spans} OTLP collector rejected part of \
                 this batch: {message:?}"
            ),
        )
    } else {
        (
            PARTIAL_WARNING,
            format!("endpoint={shown} OTLP collector warned about this batch: {message:?}"),
        )
    };
    Note {
        level: level::WARN,
        error,
        text,
    }
}

/// `text` cut at byte `end`, then `…`.
#[cold]
pub(crate) fn cut(text: &str, end: usize) -> String {
    format!("{}…", &text[..end])
}

/// Records skipped because they are not JSON.
#[cold]
pub(crate) fn not_json_note(records: usize) -> Note {
    Note {
        level: level::WARN,
        error: SKIPPED_RECORD,
        text: format!("records={records} OTLP span export skipped a line that is not JSON"),
    }
}

/// Records skipped because they hold no span identity.
#[cold]
pub(crate) fn no_identity_note(records: usize) -> Note {
    Note {
        level: level::WARN,
        error: SKIPPED_RECORD,
        text: format!("records={records} OTLP span export skipped a record with no span identity"),
    }
}

/// Full spans skipped before any bytes of the span were written.
#[cold]
pub(crate) fn invalid_interval_note(records: usize) -> Note {
    Note {
        level: level::WARN,
        error: SKIPPED_RECORD,
        text: format!("records={records} OTLP span export skipped an invalid interval (expected unsigned start_ns <= end_ns)"),
    }
}

/// The refusal `deliver` answers for a batch it cannot read.
#[cold]
pub(crate) fn unreadable(why: Unreadable) -> Fail {
    match why {
        Unreadable::Framing => Fail::refused_because(
            refused::R_INVALID,
            "a delivered batch is one TEXT record per line; its records do not frame",
        ),
        Unreadable::Tag(found) => Fail::refused_because(
            refused::R_INVALID,
            format!("a delivered batch is one TEXT record per line; found record tag {found:#06x}"),
        ),
        Unreadable::Count { stated, found } => Fail::refused_because(
            refused::R_INVALID,
            format!("core stated {stated} lines for a delivered batch that holds {found}"),
        ),
    }
}

/// Settings serde refused, in serde's words.
#[cold]
pub(crate) fn settings_words(words: &str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, format!("settings: {words}"))
}

/// A url that is not an http(s) URL.
#[cold]
pub(crate) fn url_scheme(shown: &str) -> Fail {
    Fail::refused_because(
        refused::R_CONFIG,
        format!("settings: url `{shown}` must be an http:// or https:// URL"),
    )
}

/// A url that does not parse.
#[cold]
pub(crate) fn url_unparsed(shown: &str, error: &url::ParseError) -> Fail {
    Fail::refused_because(
        refused::R_CONFIG,
        format!("settings: url `{shown}` could not be parsed: {error}"),
    )
}
