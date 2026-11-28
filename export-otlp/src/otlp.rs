// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLUGIN: the OTLP sink on the export kind (`busbar_plugin_sdk::Export`, IF §8.5), opened by
//! [`Open`] and exported as [`PLUGIN`].
//!
//! * `check` — the settings parse as [`OtlpSettings`], refusing in serde's words, for a url that is
//!   not `http://` or `https://`, or for an ambiguous credential-bearing URL; it states the one
//!   endpoint a delivery will FETCH ([`Endpoints::fetch`], the URL without its userinfo).
//! * `open` — the settings become the [`Endpoint`] (userinfo split into a Basic header). There is no
//!   older settings shape and no data, so `open` converts nothing and `settled` writes nothing.
//! * `deliver` — the batch's spans as one OTLP request, sent as one FETCH Need; the answer is `ACK` of
//!   every line of the batch (a skipped record is logged, never retried) with no `CUSTODY` (an OTLP
//!   2xx is ACCEPTED), or a [`Fail`] core retries or drops by its own policy. A refusal on the first
//!   completed FETCH disables the exporter and every later batch is refused without a Need. The first
//!   HTTP response for an instance that stays active logs `OTLP tracing enabled`.
//! * `render` and `confirm` — the kind's defaults (unsupported): the sink serves no route and
//!   declares no `M_CONFIRM`.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::UNIX_EPOCH;

use busbar_plugin_sdk::export::{self, Ack};
use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::host::{level, Host, HostExt};
use busbar_plugin_sdk::need::need::{fetch, Fetch, Fetched, NeedErr};
use busbar_plugin_sdk::need::{egress, ChainBytes, TrustHandle};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::Export;

use crate::{
    log_target, proto, scrub, secret_parts, split_credentials, OtlpSettings, CONTENT_TYPE,
};

/// The settings schema this plugin's describe publishes (`url` is a `D_REF_PATH` position, so its plain
/// type is stated here).
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// The error numbers this sink's `Fail`s and lines carry (`D_ERRORS`, strictly ascending; their rows
/// are `docs/diagnostics.json`): the exporter disabled because the host refused its target, a non-2xx
/// answer, a transport failure, a collector's partial rejection, a record skipped (not JSON, or no
/// span identity), a collector's warning or unreadable reply on an accepted batch.
pub const ERRORS: &[u16] = &[
    DISABLED,
    NON_2XX,
    TRANSPORT_FAILURE,
    PARTIAL_REJECTION,
    SKIPPED_RECORD,
    PARTIAL_WARNING,
];
const DISABLED: u16 = 7140;
const NON_2XX: u16 = 7141;
const TRANSPORT_FAILURE: u16 = 7142;
const PARTIAL_REJECTION: u16 = 7143;
const SKIPPED_RECORD: u16 = 7144;
const PARTIAL_WARNING: u16 = 7145;

/// The most of a collector's reply body a FETCH carries back: the `partial_success` it reads is small.
const REPLY_LIMIT: u64 = 64 * 1024;
/// The most characters of a collector's message one line carries.
const MESSAGE_CAP: usize = 256;

const METHOD: &str = "POST";
const CONTENT_TYPE_FIELD: &str = "content-type";
const AUTHORIZATION_FIELD: &str = "authorization";
const RETRY_AFTER_FIELD: &str = "retry-after";

/// The longest HTTP-date has a full weekday name (e.g. Wednesday) in the obsolete RFC 850 form.
const MAX_HTTP_DATE_LEN: usize = 33;

/// One line this sink writes to the instance's own log (`Host::log_error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) level: u32,
    /// A declared error number, or 0.
    pub(crate) error: u16,
    pub(crate) text: String,
}

impl Note {
    fn new(level: u32, error: u16, text: String) -> Self {
        Self { level, error, text }
    }

    /// Written to the host's log.
    pub(crate) fn emit(&self, h: &Host) {
        h.log_error(self.level, self.error, &self.text);
    }
}

/// The collector and credential of an instance's exports. Its `Debug` carries no credential: the
/// collector is named as every line names it and the `Authorization` is redacted.
pub(crate) struct Endpoint {
    /// The settings' URL as every line names it ([`log_target`]: userinfo, a non-OTLP path and the
    /// query masked).
    pub(crate) shown: String,
    /// The collector the host dials — the settings' URL without its userinfo, exactly what `check`
    /// states as the FETCH endpoint.
    pub(crate) collector: String,
    /// The `Authorization` the settings' userinfo became, if it carried one.
    authorization: Option<SecureVec>,
    /// The parts of the settings' URL cut from a collector's text before it is logged
    /// ([`secret_parts`]).
    pub(crate) secrets: Vec<SecureVec>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        crate::owners::wipe(&mut self.collector);
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("shown", &self.shown)
            .field("collector", &log_target(&self.collector))
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// The endpoint `settings` name, and the lines opening it writes. A userinfo no Basic credential can carry never
    /// reaches here: [`parsed`] refuses those settings.
    pub(crate) fn of(settings: &OtlpSettings) -> (Self, Vec<Note>) {
        let (collector, authorization) = split_credentials(&settings.url);
        let secrets = secret_parts(&settings.url, &collector, authorization.as_deref());
        let shown = log_target(&settings.url);
        let notes = Vec::new();
        (
            Self {
                shown,
                collector,
                authorization,
                secrets,
            },
            notes,
        )
    }

    /// The request's header fields: the plain `content-type`, then the `Authorization` the
    /// settings' userinfo became, when it carried one.
    pub(crate) fn headers(&self) -> Headers<'_> {
        let authorization = self.authorization.as_deref();
        Headers(
            [
                (CONTENT_TYPE_FIELD, CONTENT_TYPE.as_bytes()),
                (AUTHORIZATION_FIELD, authorization.unwrap_or_default()),
            ],
            1 + usize::from(authorization.is_some()),
        )
    }
}

/// A request's header fields, held in place: the first one or both of two.
pub(crate) struct Headers<'a>([(&'a str, &'a [u8]); 2], usize);

impl<'a> std::ops::Deref for Headers<'a> {
    type Target = [(&'a str, &'a [u8])];

    fn deref(&self) -> &Self::Target {
        &self.0[..self.1]
    }
}

/// The text of a failed Need, fixed (the host never says more), as a line shows it.
const fn need_text(error: NeedErr) -> &'static str {
    match error {
        NeedErr::Denied => "the host refused the collector",
        NeedErr::Unavailable => "the collector is unreachable",
        NeedErr::Timeout => "the export timed out",
        NeedErr::Absent => "the collector was not found",
        NeedErr::Taken => "the collector is taken",
        NeedErr::Limit => "a size limit was exceeded",
        NeedErr::Tls => "the TLS handshake with the collector failed",
        NeedErr::Closed => "the connection to the collector closed",
        NeedErr::Skipped | NeedErr::Invalid => "the host could not carry the request",
    }
}

/// What became of one delivery: the lines it writes and the answer it gives core.
#[derive(Debug)]
pub(crate) struct Settled {
    pub(crate) notes: Vec<Note>,
    pub(crate) answer: Result<(), Fail>,
}

/// One opened instance: its endpoint and the state of its admission.
pub struct Otlp {
    endpoint: Endpoint,
    /// The first completed FETCH ends [`UNSETTLED`]. A refusal moves to [`REFUSED`]. Other
    /// errors move to [`TRANSIENT`] until a response puts the instance in [`ADMITTED`].
    admitted: AtomicU8,
}

const UNSETTLED: u8 = 0;
const ADMITTED: u8 = 1;
const REFUSED: u8 = 2;
const TRANSIENT: u8 = 3;

impl Otlp {
    pub(crate) fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            admitted: AtomicU8::new(UNSETTLED),
        }
    }

    /// Whether the host refused this instance's exports: its connector refused the first one (the
    /// egress class's verdict on the target).
    pub(crate) fn refused(&self) -> bool {
        self.admitted.load(Ordering::Relaxed) == REFUSED
    }

    /// Settles an unsettled instance as `verdict`; whether this call was the one that did.
    fn settled_as(&self, verdict: u8) -> bool {
        self.admitted
            .compare_exchange(UNSETTLED, verdict, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// The answer a refused instance gives every batch.
    pub(crate) fn disabled() -> Fail {
        Fail::refused_because(
            refused::R_DENIED,
            "the host refused this sink's collector; OTLP trace export is disabled",
        )
        .with_error(DISABLED)
    }

    /// What became of one export: the first FETCH can disable the instance and the first HTTP
    /// response for an active instance logs that tracing is enabled. A non-2xx or failed export
    /// is a `Fail` core retries or drops by its policy, logged at warn.
    fn settle_with_clock(
        &self,
        result: Result<Fetched, NeedErr>,
        now_s: impl FnOnce() -> u64,
    ) -> Settled {
        let shown = self.endpoint.shown.as_str();
        let secrets = self.endpoint.secrets.as_slice();
        let mut notes = Vec::new();
        match &result {
            Err(error @ NeedErr::Denied) if self.settled_as(REFUSED) => {
                notes.push(Note::new(
                    level::ERROR,
                    DISABLED,
                    format!(
                        "endpoint={shown} {:?}; disabling OTLP trace export",
                        need_text(*error)
                    ),
                ));
                return Settled {
                    notes,
                    answer: Err(Self::disabled()),
                };
            }
            Ok(_) => {
                // Either the first response or the first response after an error enables tracing.
                let first_response =
                    self.admitted
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                            matches!(state, UNSETTLED | TRANSIENT).then_some(ADMITTED)
                        });
                if first_response.is_ok() {
                    notes.push(Note::new(
                        level::INFO,
                        0,
                        format!("endpoint={shown} OTLP tracing enabled"),
                    ));
                }
            }
            Err(_) => {
                self.settled_as(TRANSIENT);
            }
        }
        let answer = match result {
            Ok(reply) if (200..300).contains(&reply.status) => {
                partial_success(shown, secrets, reply, &mut notes);
                Ok(())
            }
            Ok(reply) => {
                notes.push(Note::new(
                    level::WARN,
                    NON_2XX,
                    format!(
                        "endpoint={shown} status={} OTLP span export returned a non-2xx status",
                        reply.status
                    ),
                ));
                let mut fail = Fail::failed_because(
                    failed::F_UPSTREAM,
                    "the OTLP collector answered a non-2xx status",
                )
                .with_fact(fact::FACT_BACKEND_STATUS, u64::from(reply.status))
                .with_error(NON_2XX);
                if let Some(seconds) = retry_after(&reply, now_s) {
                    fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, seconds);
                }
                Err(fail)
            }
            Err(error) => {
                notes.push(Note::new(
                    level::WARN,
                    TRANSPORT_FAILURE,
                    format!(
                        "endpoint={shown} error={:?} OTLP span export {}",
                        need_text(error),
                        if matches!(error, NeedErr::Denied) {
                            "was refused"
                        } else {
                            "failed"
                        }
                    ),
                ));
                Err(Fail::from(error).with_error(TRANSPORT_FAILURE))
            }
        };
        Settled { notes, answer }
    }
}

/// A single Retry-After field on a throttled response is a delay hint for core's retry policy.
fn retry_after(reply: &Fetched, now_s: impl FnOnce() -> u64) -> Option<u64> {
    if !matches!(reply.status, 429 | 503) {
        return None;
    }
    let mut fields = reply
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(RETRY_AFTER_FIELD));
    let (_, value) = fields.next()?;
    if fields.next().is_some() {
        return None;
    }

    let value = std::str::from_utf8(value).ok()?.trim_matches([' ', '\t']);
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse().ok();
    }
    if value.len() > MAX_HTTP_DATE_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    // httpdate leaves the space after an RFC 850 two-digit year unchecked.
    if value
        .split_once(',')
        .is_some_and(|(weekday, date)| weekday.len() > 3 && date.as_bytes().get(10) != Some(&b' '))
    {
        return None;
    }
    let date_s = httpdate::parse_http_date(value)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    let now_s = now_s();
    // The host clock returns zero when it cannot supply a timestamp.
    (now_s != 0).then_some(date_s.saturating_sub(now_s))
}

/// The lines a delivered 2xx's reply writes: a `partial_success` the collector reported (a rejection,
/// a warning, a negative count), or a reply that is not a valid protobuf response.
fn partial_success(shown: &str, secrets: &[SecureVec], reply: Fetched, notes: &mut Vec<Note>) {
    let partial = match proto::collector_response(reply.body) {
        Ok(partial) => partial,
        Err(decode) => {
            notes.push(Note::new(
                level::WARN,
                PARTIAL_WARNING,
                format!(
                    "endpoint={shown} status={} error={decode} OTLP collector reply is not a valid \
                     protobuf response; partial-success details are unavailable",
                    reply.status
                ),
            ));
            return;
        }
    };
    let Some((rejected_spans, message)) = partial else {
        return;
    };
    let lossy;
    let message = match std::str::from_utf8(&message) {
        Ok(text) => text,
        Err(_) => {
            lossy = crate::userinfo::lossy_text(&message);
            crate::userinfo::text(&lossy)
        }
    };
    let message = scrub(message, secrets);
    let message = capped(&message);
    let text = if rejected_spans < 0 {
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
    notes.push(Note::new(level::WARN, text.0, text.1));
}

/// `text` cut to [`MESSAGE_CAP`] characters, then `…`.
fn capped(text: &str) -> Cow<'_, str> {
    let Some((end, _)) = text.char_indices().nth(MESSAGE_CAP) else {
        return Cow::Borrowed(text);
    };
    Cow::Owned(format!("{}…", &text[..end]))
}

/// What a JSON-lines batch makes: the request body (`None` when no line is a span), the number of
/// lines the batch held, and the lines skipping a record writes (one per kind of skip and batch,
/// `records` the lines it skipped, so a bad batch cannot flood the log).
pub(crate) struct Batched {
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) lines: u64,
    pub(crate) notes: Vec<Note>,
}

impl Batched {
    /// The count on the call must match the number of records, including blank records.
    fn validate_count(self, stated: u32) -> Result<Self, Unreadable> {
        if self.lines != u64::from(stated) {
            return Err(Unreadable::Count {
                stated,
                found: self.lines,
            });
        }
        Ok(self)
    }
}

/// Why a delivered batch cannot be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Unreadable {
    /// A record head or body that does not lie inside the batch.
    Framing,
    /// A record that is not generic `TEXT` (the tag is given).
    Tag(u16),
    /// The batch frames, but holds a different number of lines than core stated on the call (export 4.0).
    Count {
        /// The line count in `deliver`'s head.
        stated: u32,
        /// The TEXT records the batch holds.
        found: u64,
    },
}

impl Unreadable {
    /// The refusal `deliver` answers: the batch is the host's, and nothing of it was sent.
    pub(crate) fn fail(self) -> Fail {
        match self {
            Unreadable::Framing => Fail::refused_because(
                refused::R_INVALID,
                "a delivered batch is one TEXT record per line; its records do not frame",
            ),
            Unreadable::Tag(found) => Fail::refused_because(
                refused::R_INVALID,
                format!(
                    "a delivered batch is one TEXT record per line; found record tag {found:#06x}"
                ),
            ),
            Unreadable::Count { stated, found } => Fail::refused_because(
                refused::R_INVALID,
                format!("core stated {stated} lines for a delivered batch that holds {found}"),
            ),
        }
    }
}

/// The OTLP request a delivered batch makes: one generic `TEXT` record per line, the body exactly the line
/// (busbar-ports `codec::export`, ruling p3-1), read in place, each line that is no span skipped. A newline
/// byte inside a record is part of that record. Every record counts as a line of the batch (the answer accepts
/// a prefix of the host's lines); a blank one is nothing to skip and is not logged. A record that is not
/// `TEXT`, or that does not frame, refuses the whole batch: nothing has been sent.
///
/// The one pipeline from a `traces` batch to its request (a record encodes through [`proto::Batch`]).
pub(crate) fn batch_body(batch: &[u8]) -> Result<Batched, Unreadable> {
    let mut request = proto::Batch::default();
    let (mut not_json, mut no_identity, mut lines) = (0usize, 0usize, 0u64);
    for read in Records::new(batch) {
        let record = read.map_err(|_| Unreadable::Framing)?;
        if record.tag != tag::TEXT {
            return Err(Unreadable::Tag(record.tag));
        }
        lines += 1;
        if record.body.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match request.push_line(record.body) {
            proto::Line::Span => {}
            proto::Line::NotJson => not_json += 1,
            proto::Line::NoIdentity => no_identity += 1,
        }
    }
    let mut notes = Vec::new();
    if not_json > 0 {
        notes.push(Note::new(
            level::WARN,
            SKIPPED_RECORD,
            format!("records={not_json} OTLP span export skipped a line that is not JSON"),
        ));
    }
    if no_identity > 0 {
        notes.push(Note::new(
            level::WARN,
            SKIPPED_RECORD,
            format!(
                "records={no_identity} OTLP span export skipped a record with no span identity"
            ),
        ));
    }
    Ok(Batched {
        body: request.finish(),
        lines,
        notes,
    })
}

/// Why settings whose userinfo no Basic credential can carry are refused: no part of the URL is named.
const USERINFO_REFUSED: &str =
    "settings: url's userinfo cannot be sent as an Authorization: Basic credential \
     as written (RFC 7617: no colon in the username, no ASCII control characters, UTF-8 text); \
     percent-encode it correctly or remove it";

/// The settings as [`OtlpSettings`], or the one refusal `check` and `open` both give: serde's words,
/// a non-object bag, a non-HTTP(S) URL, or an ambiguous credential-bearing URL.
pub(crate) fn parsed(bag: &[u8]) -> Result<OtlpSettings, Fail> {
    let settings = OtlpSettings::parse(bag).map_err(|error| {
        Fail::refused_because(
            refused::R_CONFIG,
            format!("settings: {}", crate::config::words(&error)),
        )
    })?;
    // A Serde struct may also deserialize positionally. Its settings schema requires an object.
    if bag.trim_ascii_start().starts_with(b"[") {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "settings: expected a JSON object",
        ));
    }
    if let Some(refusal) = crate::ambiguous_url(&settings.url) {
        return Err(Fail::refused_because(refused::R_CONFIG, refusal));
    }
    if crate::userinfo_unsendable(&settings.url) {
        return Err(Fail::refused_because(refused::R_CONFIG, USERINFO_REFUSED));
    }
    match crate::parsed_url(&settings.url) {
        Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => Ok(settings),
        Ok(_) | Err(url::ParseError::RelativeUrlWithoutBase) => Err(Fail::refused_because(
            refused::R_CONFIG,
            format!(
                "settings: url `{}` must be an http:// or https:// URL",
                log_target(&settings.url)
            ),
        )),
        Err(error) => Err(Fail::refused_because(
            refused::R_CONFIG,
            format!(
                "settings: url `{}` could not be parsed: {error}",
                log_target(&settings.url)
            ),
        )),
    }
}

/// `ACK{accepted}`: the first `accepted` lines of the batch are the sink's. No `CUSTODY`: an OTLP 2xx is
/// ACCEPTED, which is what an answer without one means.
fn ack(accepted: u64) -> Result<Reply, Fail> {
    let mut reply = Reply::new();
    reply.put_pod(export::tag::ACK, &Ack { accepted })?;
    Ok(reply)
}

impl Open for Otlp {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settings = config.with(parsed)?;
        let (endpoint, notes) = Endpoint::of(&settings);
        for note in &notes {
            note.emit(h);
        }
        Ok(Self::new(endpoint))
    }

    fn check(h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let _ = h;
        let settings = parsed(config)?;
        let (mut collector, _) = split_credentials(&settings.url);
        ends.fetch(&collector, egress::LOOPBACK_ALLOWED);
        crate::owners::wipe(&mut collector);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(export::M_DELIVER)
            .facts(export::FB_SPAN_RECORDS)
            .schema(SETTINGS_SCHEMA)
            .ref_path("/url")
            .endpoint_path(busbar_plugin_sdk::records::endpoint_purpose::FETCH, "/url")
            .errors(ERRORS)
            .item(export::tag::D_STREAMS, &[export::STREAM_TRACES as u8]);
    }
}

/// Only the `traces` stream is carried; any other is REFUSED R_INVALID.
fn carried(stream: u32) -> Result<(), Fail> {
    if stream != export::STREAM_TRACES {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            "this sink carries only the traces stream",
        ));
    }
    Ok(())
}

impl Export for Otlp {
    async fn deliver(
        &self,
        h: &'static Host,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: u32,
        batch: ChainBytes,
    ) -> Result<Reply, Fail> {
        // The sink keeps no per-line key and does not retry (core owns both): `delivery` and `attempt`
        // name a line set an OTLP collector has no idempotency key for.
        let _ = (delivery, attempt);
        carried(stream)?;
        if self.refused() {
            return Err(Self::disabled());
        }
        let batched = batch
            .with(|bytes| batch_body(bytes)?.validate_count(lines))
            .map_err(Unreadable::fail)?;
        for note in &batched.notes {
            note.emit(h);
        }
        let Some(body) = batched.body else {
            return ack(batched.lines);
        };
        let headers = self.endpoint.headers();
        let request = Fetch {
            method: METHOD,
            url: self.endpoint.collector.as_str(),
            headers: &headers,
            body: &body,
            max_body: REPLY_LIMIT,
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::LOOPBACK_ALLOWED,
        };
        let result = fetch(&request).await;
        let settled = self.settle_with_clock(result, || h.now_s());
        for note in &settled.notes {
            note.emit(h);
        }
        settled.answer?;
        ack(batched.lines)
    }
}

busbar_plugin_sdk::plugin!(Export, Otlp, former_names: "otlp");

#[cfg(test)]
#[path = "otlp_tests.rs"]
mod tests;
