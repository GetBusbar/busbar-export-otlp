// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR: the OTLP sink on the export kind's table (`busbar_contract::abi::export`), its
//! lifecycle the SDK's generic one over [`Otlp`] (`abi::sdk::life`), every kind op a [`SafeSlot`].
//!
//! * `validate` — the settings parse as [`OtlpSettings`], refusing in serde's words or for an
//!   ambiguous credential-bearing URL.
//! * `open` / `refresh` — the settings become the endpoint (userinfo split into a Basic header).
//!   Settings that do not parse are refused in `validate`'s words; a refused `refresh` leaves the
//!   instance as it was.
//! * `deliver` — the batch's spans as one OTLP request, sent by `exchange()` over the declared need,
//!   PENDING while the host carries it; READY whatever became of it (a dropped export is logged at
//!   warn). The host's first answer settles the run: carried, `OTLP tracing enabled`; refused by
//!   the connector, `…; disabling OTLP trace export`, and no later batch is sent.
//! * `scrape` and `serve` — REFUSED, saying why: the sink carries no metrics and serves no route.
//! * `status` — READY with nothing to report.
//! * `check` — READY with nothing to report for an opened instance. The host owns the shared
//!   trace producer; each sink instance independently exports to its configured collector.
//!
//! `deliver` and `check` refuse with [`NO_INSTANCE`] when no instance is open.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::Poll;

use busbar_contract::abi::export::{cancel, CheckIn, CheckOut, DeliverIn, ExportStream, Tail};
use busbar_contract::abi::host::conn::connector::{
    Need, DIRECTION_OUTBOUND, EGRESS_LOOPBACK_ALLOWED, KEEP_NAMED,
};
use busbar_contract::abi::mechanism::call::{Blob, OutHead, Outcome};
use busbar_contract::abi::mechanism::door::{KindTailHead, Rewrite, Statement};
use busbar_contract::abi::sdk::conn::ConnFailure;
use busbar_contract::abi::sdk::cred::Cred;
use busbar_contract::abi::sdk::door::{abi_str, alias, statement};
use busbar_contract::abi::sdk::exchange::{
    exchange, Exchange, ExchangeResponse, Request, SealedField, REPLY_OVER_BOUND,
};
use busbar_contract::abi::sdk::export::tail;
#[cfg(test)]
use busbar_contract::abi::sdk::export::NO_ROUTE;
use busbar_contract::abi::sdk::life::{Held, Life, Refreshed, Refusal};
use busbar_contract::abi::sdk::{Instance, Lent, Out, Safe, SafeSlot};

use crate::{
    carries_userinfo, log_target, proto, request_target, scrub, secret_parts, split_credentials,
    OtlpSettings, ALIAS, CONTENT_TYPE, EXPORT_TIMEOUT_MS, NAME,
};

/// The settings path the need's target is read from.
pub(crate) const TARGET_FROM: &str = "settings.url";

/// The one need's index in [`STATEMENT`]'s needs.
pub const NEED: u32 = 0;

/// The collector, reached through the host: framed `http` under the `loopback-allowed` egress class,
/// its target read from the `url` setting. The host declares the need pinned to the operator's
/// collector, its userinfo left out, and refuses a dial to any other host. Each export names the
/// same collector ([`Endpoint::collector`], the URL with its userinfo stripped), so no credential is
/// ever part of what the host dials; the userinfo travels only as the request's `Authorization`.
pub(crate) const NEEDS: &[Need] = &[Need {
    direction: DIRECTION_OUTBOUND,
    egress_class: EGRESS_LOOPBACK_ALLOWED,
    transport: abi_str("http"),
    auth: abi_str(""),
    target_from: abi_str(TARGET_FROM),
    trust_from: abi_str(""),
    details: Blob::ABSENT,
    keep_response_headers: std::ptr::null(),
    keep_response_headers_len: 0,
    timeout_ms: EXPORT_TIMEOUT_MS,

    keep_mode: KEEP_NAMED,
    _reserved: 0,
    deny_response_headers: std::ptr::null(),
    deny_response_headers_len: 0,
}];

/// The one stream the sink carries.
const STREAMS: &[u8] = &[ExportStream::Traces as u8];

const TAIL: Tail = tail(STREAMS, &[]);

busbar_contract::statement_extensions!(EXTENSIONS: [
    (busbar_contract::abi::mechanism::extensions::EXT_REFERENCE_FIELDS, br#"["url"]"#),
    (busbar_contract::abi::mechanism::extensions::EXT_SPAN_RECORDS, b"true"),
]);

/// The most deliveries one instance holds in flight; past it the host sheds the batch.
pub const MAX_INFLIGHT: u32 = 64;

/// The module name an operator writes, as the alias the registry holds beside [`NAME`].
const REWRITES: &[Rewrite] = &[alias(ALIAS)];

/// This plugin's Statement: its name and version, the `traces` stream, the alias and the collector need.
pub const STATEMENT: Statement = Statement {
    settings_schema: Blob::json(include_bytes!("../settings.schema.json")),
    extensions: EXTENSIONS,
    kind_tail: (&TAIL as *const Tail).cast::<KindTailHead>(),
    needs: NEEDS.as_ptr(),
    needs_len: NEEDS.len(),

    rewrites: REWRITES.as_ptr(),
    rewrites_len: REWRITES.len(),
    ..statement(NAME, env!("CARGO_PKG_VERSION"), MAX_INFLIGHT)
};

/// The catalogue codes the sink's lines carry (`declares.json`): the exporter disabled because the
/// host refused its target, a non-2xx answer (batch dropped), a transport failure (batch dropped),
/// a collector's partial rejection, a record skipped (not JSON, or no span identity), a collector's
/// warning or unreadable reply on an accepted batch (`partial_success` with a message and no
/// rejected span, a negative rejected count, a reply that exceeded the body limit, or a reply that
/// is not a valid protobuf response).
const DISABLED: &str = "BUSBAR-7140";
const NON_2XX: &str = "BUSBAR-7141";
const TRANSPORT_FAILURE: &str = "BUSBAR-7142";
const PARTIAL_REJECTION: &str = "BUSBAR-7143";
const SKIPPED_RECORD: &str = "BUSBAR-7144";
const PARTIAL_WARNING: &str = "BUSBAR-7145";

/// The most of a collector's reply body this sink buffers: the `partial_success` it reads is small.
const REPLY_LIMIT: usize = 64 * 1024;

const METHOD: &[u8] = b"POST";
const CONTENT_TYPE_FIELD: &[u8] = b"content-type";
const AUTHORIZATION_FIELD: &[u8] = b"authorization";

/// The request target and credential of an endpoint's exports.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    /// The request target: the settings' path and query.
    pub path: String,
    /// The `Authorization` the settings' userinfo became, if it carried one, held as a `Cred` (it
    /// has no getter and no `Debug`): each request carries it sealed, so the SDK frames and wipes it.
    pub authorization: Option<Cred>,
}

impl Drop for Target {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.path);
    }
}

/// Where each export goes, as one instance's settings name it. Its `Debug` carries no credential:
/// the collector is named as every line names it, the request target and the `Authorization` the
/// url's userinfo became are redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The settings' URL as every line names it ([`log_target`]: userinfo, a non-OTLP path and the
    /// query masked).
    pub shown: String,
    /// The collector the host dials — the settings' URL without its userinfo.
    pub collector: String,
    /// What each request carries besides the body.
    pub target: Target,
    /// The parts of the settings' URL cut from the host's text before it is logged
    /// ([`secret_parts`]).
    pub secrets: Vec<String>,
    /// The request every export starts from, and the name of the sealed `Authorization` field.
    template: Template,
}

/// The request an endpoint's exports share, built once when the endpoint is: the plain fields of
/// every request, and the name its sealed `Authorization` field carries (empty when the settings
/// carry no credential).
#[derive(Clone, PartialEq, Eq)]
struct Template {
    request: Request,
    authorization_name: Vec<u8>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.collector);
        zeroize::Zeroize::zeroize(&mut self.secrets);
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let target = (
            "<redacted>",
            self.target.authorization.as_ref().map(|_| "<redacted>"),
        );
        f.debug_struct("Endpoint")
            .field("shown", &self.shown)
            .field("collector", &log_target(&self.collector))
            .field("target", &target)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// The endpoint `settings` name. A userinfo no Basic credential can carry is cut from the
    /// collector all the same, and a warn line says its exports go without it.
    #[must_use]
    pub fn of(settings: &OtlpSettings) -> Self {
        let (clean, authorization) = split_credentials(&settings.url);
        let mut secrets = secret_parts(&settings.url);
        let shown = log_target(&settings.url);

        if let Some(value) = &authorization {
            #[expect(
                clippy::disallowed_methods,
                reason = "config: the endpoint's secret parts are owned once, at open or refresh"
            )]
            secrets.extend(value.strip_prefix("Basic ").map(str::to_owned));
            secrets.push(value.clone());
        } else if carries_userinfo(&settings.url) {
            tracing::warn!(
                endpoint = %shown,
                "OTLP url's userinfo cannot be an Authorization: Basic credential (its username \
                 holds a `:`); exports go without it"
            );
        }
        let secure = clean
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
        let authorization = authorization.map(|value| {
            Cred::take(&mut serde_json::Value::String(value))
                .unwrap_or_else(|| {
                    tracing::warn!(
                        endpoint = %shown,
                        "OTLP url credential could not be held; exports go without it"
                    );
                    Cred::empty()
                })
                .require_secure_if(secure)
        });
        let path = request_target(&clean);
        #[expect(
            clippy::disallowed_methods,
            reason = "config: the request frame is built once per endpoint, at open or refresh; the SDK's Request owns its bytes"
        )]
        let template = Template {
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
            authorization_name: if authorization.is_some() {
                AUTHORIZATION_FIELD.to_vec()
            } else {
                Vec::new()
            },
        };
        Self {
            shown,
            target: Target {
                path,
                authorization,
            },
            collector: clean,
            secrets,
            template,
        }
    }

    /// The request carrying `body` to this endpoint, and the sealed fields it carries beside it
    /// ([`Exchange::request_sealed`]): the `Authorization` goes in after the plain `content-type`,
    /// the order it has always had on the wire.
    #[must_use]
    pub fn parts(&self, body: Vec<u8>) -> (Request, Vec<SealedField>) {
        let Template {
            mut request,
            authorization_name,
        } = self.template.clone();
        request.body = body;
        let at = request.fields.len();
        let sealed = match &self.target.authorization {
            Some(credential) => vec![(at, authorization_name, credential.field())],
            None => Vec::new(),
        };
        (request, sealed)
    }

    /// The exchange carrying `body` to this endpoint, framed.
    ///
    /// # Errors
    /// The SDK's refusal to frame the request.
    pub fn exchange(&self, body: Vec<u8>) -> Result<Exchange, ConnFailure> {
        let (request, sealed) = self.parts(body);
        Exchange::request_sealed(request, sealed)
    }
}

/// One run of the sink: an endpoint and whether the host's first answer admitted it. A refresh
/// starts a new one, so an answer for the endpoint it replaced cannot settle it.
#[derive(Debug)]
struct Run {
    endpoint: Endpoint,
    /// Whether this run takes spans, once the host's first answer settled it.
    admitted: Mutex<Option<bool>>,
}

/// A delivery parked on the host: its exchange, and the run it was framed for, so its answer is
/// settled and logged as that run's even when a refresh lands while it is parked.
struct Parked {
    exchange: Exchange,
    run: Arc<Run>,
}

/// One opened instance.
#[derive(Debug)]
pub struct Otlp {
    run: RwLock<Arc<Run>>,
}

impl Otlp {
    fn start(endpoint: Endpoint) -> Arc<Run> {
        Arc::new(Run {
            endpoint,
            admitted: Mutex::new(None),
        })
    }

    /// The current run.
    fn run(&self) -> Arc<Run> {
        Arc::clone(&self.run.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The endpoint this instance sends to.
    #[must_use]
    #[cfg(test)]
    pub fn endpoint(&self) -> Endpoint {
        self.run().endpoint.clone()
    }

    /// What became of one export framed for `run`. A refresh since then makes the answer a stale
    /// one: it settles nothing and says nothing of the current run. A stale failure or non-2xx
    /// answer is logged at warn as a dropped export; a stale 2xx still reports any collector
    /// rejection, warning or unreadable reply for the old endpoint.
    fn settle(&self, run: &Arc<Run>, result: &Result<ExchangeResponse, ConnFailure>) {
        let stale = !Arc::ptr_eq(run, &self.run());
        run.settle(stale, result);
    }
}

impl Run {
    /// The line a delivered 2xx whose reply passed [`REPLY_LIMIT`] writes, naming this run's
    /// endpoint: its `partial_success` was not read.
    fn unread_reply(&self, status: u16) {
        tracing::warn!(
            diag = %PARTIAL_WARNING,
            endpoint = %self.endpoint.shown,
            status,
            reply_limit = REPLY_LIMIT,
            "OTLP collector reply exceeded the body limit; partial-success details are unavailable"
        );
    }

    /// Whether the host refused this run's exports: its connector refused the first one (the
    /// egress class's verdict on the target, or no connector at all).
    fn refused(&self) -> bool {
        *self.admitted.lock().unwrap_or_else(PoisonError::into_inner) == Some(false)
    }

    /// What became of one export: the first answer the host gives settles whether this run takes
    /// spans (the line a rollout check greps for, or the refusal and that export is disabled); a
    /// non-2xx or failed export drops that batch, logged at warn. A `stale` answer (the run it was
    /// framed for was replaced by a refresh) settles nothing.
    fn settle(&self, stale: bool, result: &Result<ExchangeResponse, ConnFailure>) {
        let shown = self.endpoint.shown.as_str();
        let secrets = self.endpoint.secrets.as_slice();
        let announcement = if !stale {
            let mut admitted = self.admitted.lock().unwrap_or_else(PoisonError::into_inner);
            match (result, *admitted) {
                (Err(ConnFailure::Refused(_) | ConnFailure::Unarmed), None) => {
                    *admitted = Some(false);
                    Some(false)
                }
                (Ok(_), None) => {
                    *admitted = Some(true);
                    Some(true)
                }
                _ => None,
            }
        } else {
            None
        };

        match announcement {
            Some(false) => {
                if let Err(error) = result {
                    tracing::error!(
                        diag = %DISABLED,
                        endpoint = %shown,
                        "{:?}; disabling OTLP trace export",
                        failure_text(error, secrets)
                    );
                }
                return;
            }
            Some(true) => tracing::info!(endpoint = %shown, "OTLP tracing enabled"),
            None => {}
        }
        match result {
            Ok(reply) if (200..300).contains(&reply.status) => {
                let partial = match proto::collector_response(&reply.body) {
                    Ok(partial) => partial,
                    Err(decode) => {
                        tracing::warn!(
                            diag = %PARTIAL_WARNING,
                            endpoint = %shown,
                            status = reply.status,
                            error = %decode,
                            "OTLP collector reply is not a valid protobuf response; partial-success details are unavailable"
                        );
                        return;
                    }
                };
                if let Some((rejected_spans, message)) = partial {
                    let message = String::from_utf8_lossy(&message);
                    let message = scrub(&message, secrets);
                    let message = capped(&message);
                    if rejected_spans < 0 {
                        tracing::warn!(
                            diag = %PARTIAL_WARNING,
                            endpoint = %shown,
                            rejected_spans,
                            "OTLP collector reply carries a negative rejected span count; \
                             partial-success details are unavailable: {message:?}"
                        );
                    } else if rejected_spans > 0 {
                        tracing::warn!(
                            diag = %PARTIAL_REJECTION,
                            endpoint = %shown,
                            rejected_spans,
                            "OTLP collector rejected part of this batch: {message:?}"
                        );
                    } else {
                        tracing::warn!(
                            diag = %PARTIAL_WARNING,
                            endpoint = %shown,
                            "OTLP collector warned about this batch: {message:?}"
                        );
                    }
                }
            }
            Ok(reply) => tracing::warn!(
                diag = %NON_2XX,
                endpoint = %shown,
                status = reply.status,
                "OTLP span export returned a non-2xx status; this batch was dropped"
            ),
            Err(e) => dropped(shown, secrets, e),
        }
    }
}

/// [`ConnFailure::NoTicket`]'s text, the refusal of a call on no ticket (the suite pins it to the SDK's).
const NO_TICKET: &str = "the call runs on no ticket and cannot pend";

/// The error text of the door's REFUSED answer to `deliver` or `check` on no opened instance, so
/// the host's line names why instead of a bare outcome.
pub const NO_INSTANCE: &str = "no opened otlp instance";

/// The settings as [`OtlpSettings`], or the one refusal `validate`, `open` and `refresh` all give.
fn parsed(settings: &[u8]) -> Result<OtlpSettings, Refusal> {
    let value = busbar_contract::abi::sdk::cred::SettingsValue::from(
        busbar_contract::abi::sdk::life::settings_value(settings)?,
    );
    crate::seams::watch_settings_value(&value);
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a refusal owns its text, rendered once on the refusal path"
    )]
    let settings: OtlpSettings = serde::Deserialize::deserialize(&*value)
        .map_err(|e: serde_json::Error| Refusal::failed(format!("settings: {e}")))?;
    if let Some(refusal) = crate::ambiguous_url(&settings.url) {
        return Err(Refusal::failed(refusal));
    }
    Ok(settings)
}

impl Life for Otlp {
    type Kind = busbar_contract::plugin::markers::ExportKind;
    const CANCEL: u32 = cancel::ABORTED;

    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        parsed(settings).map(|_| ())
    }

    fn open(settings: &[u8], _: &[&[u8]], _: u64) -> Result<Self, Refusal> {
        Ok(Self {
            run: RwLock::new(Self::start(Endpoint::of(&parsed(settings)?))),
        })
    }

    fn refresh(&self, settings: &[u8], _: &[&[u8]], _: u64) -> Result<Refreshed, Refusal> {
        let endpoint = Endpoint::of(&parsed(settings)?);
        *self.run.write().unwrap_or_else(PoisonError::into_inner) = Self::start(endpoint);
        Ok(Refreshed::default())
    }
}

/// The OTLP request a JSON-lines batch makes, each line that is no span skipped (one warn line per
/// kind of skip and batch, `records` the lines it skipped, so a bad batch cannot flood the log): the
/// one pipeline from a `traces` batch to its request, the door's delivery and the conformance
/// driver both (a record encodes through [`proto::Batch`]).
pub fn batch_body(batch: &[u8]) -> Option<Vec<u8>> {
    let mut request = proto::Batch::default();
    let (mut not_json, mut no_identity) = (0usize, 0usize);
    for line in batch
        .split(|b| *b == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
    {
        match request.push_line(line) {
            proto::Line::Span => {}
            proto::Line::NotJson => not_json += 1,
            proto::Line::NoIdentity => no_identity += 1,
        }
    }
    if not_json > 0 {
        tracing::warn!(
            diag = %SKIPPED_RECORD,
            records = not_json,
            "OTLP span export skipped a line that is not JSON"
        );
    }
    if no_identity > 0 {
        tracing::warn!(
            diag = %SKIPPED_RECORD,
            records = no_identity,
            "OTLP span export skipped a record with no span identity"
        );
    }
    request.finish()
}

/// `deliver`: the batch as one OTLP request, exchanged over the need. A call on no ticket is REFUSED
/// with the `NoTicket` text: its batch was never attempted.
pub struct Deliver;

impl SafeSlot for Deliver {
    type Kind = busbar_contract::plugin::markers::ExportKind;
    type In = DeliverIn;
    type Out = OutHead;
    type State = Held<Otlp>;
    fn call(
        instance: Instance<'_, Held<Otlp>, busbar_contract::plugin::markers::ExportKind>,
        input: Lent<'_, DeliverIn>,
        mut out: Out<'_, OutHead>,
    ) -> Outcome {
        // Every delivery exports through the connector, and a ticketless call cannot pend, so the
        // batch could never be sent. REFUSED (deterministic, not retried) hands the drop to the
        // host's audited shed path; answering READY would claim delivery of a dropped batch.
        if instance.ticket().is_none() {
            return out.fail(Refusal::refused(NO_TICKET));
        }
        let Some(held) = instance.get() else {
            return out.fail(Refusal::refused(NO_INSTANCE));
        };
        let (mut state, run) = match instance.resume::<Parked>() {
            Some(parked) => {
                let Parked { exchange, run } = *parked;
                (exchange, run)
            }
            None => {
                let run = held.life().run();
                if run.refused() {
                    return Outcome::Ready;
                }
                let endpoint = &run.endpoint;
                let Some(body) = batch_body(input.field(|i| &i.batch).bytes()) else {
                    return Outcome::Ready;
                };
                match endpoint.exchange(body) {
                    Ok(state) => (state.reply_limit(REPLY_LIMIT), run),
                    Err(e) => {
                        dropped(&endpoint.shown, &endpoint.secrets, &e);
                        return Outcome::Ready;
                    }
                }
            }
        };
        let answer = match held.host() {
            Some(host) => exchange(
                &mut host.connector(instance.ticket()),
                &mut state,
                NEED,
                Some(run.endpoint.collector.as_str()),
            ),
            None => Poll::Ready(Err(ConnFailure::Unarmed)),
        };
        match answer {
            Poll::Pending => {
                instance.park(Parked {
                    exchange: state,
                    run,
                });
                Outcome::Pending
            }
            Poll::Ready(result) => {
                let (result, unread) = delivered_past_bound(result, state.head_status());
                held.life().settle(&run, &result);
                if let Some(status) = unread {
                    run.unread_reply(status);
                }
                Outcome::Ready
            }
        }
    }
}

/// The most characters of a collector's message one line carries.
const MESSAGE_CAP: usize = 256;

/// `text` cut to [`MESSAGE_CAP`] characters, then `…`.
fn capped(text: &str) -> Cow<'_, str> {
    let Some((end, _)) = text.char_indices().nth(MESSAGE_CAP) else {
        return Cow::Borrowed(text);
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a collector's over-long rejection message is cut once, on the warn path"
    )]
    let cut = format!("{}…", &text[..end]);
    Cow::Owned(cut)
}

/// A reply whose body passed [`REPLY_LIMIT`] fails the exchange ([`REPLY_OVER_BOUND`]) after its
/// head was read. The batch reached the collector all the same: with a head status, the answer is
/// that status with no body (a 2xx is delivered, its `partial_success` unread, and that 2xx status
/// is returned beside it for [`Run::unread_reply`] once the answer is settled; any other status is
/// the usual non-2xx drop, status named). Any other failure, or one with no head, stands.
fn delivered_past_bound(
    result: Result<ExchangeResponse, ConnFailure>,
    head_status: Option<u16>,
) -> (Result<ExchangeResponse, ConnFailure>, Option<u16>) {
    match (&result, head_status) {
        (Err(ConnFailure::Failed(text)), Some(status)) if text == REPLY_OVER_BOUND => (
            Ok(ExchangeResponse {
                status,
                ..ExchangeResponse::default()
            }),
            (200..300).contains(&status).then_some(status),
        ),
        _ => (result, None),
    }
}

/// The line an export that did not reach the collector writes, the host's text cut of the target's
/// credential-bearing parts.
fn dropped(shown: &str, secrets: &[String], error: &ConnFailure) {
    let message = failure_text(error, secrets);
    if matches!(error, ConnFailure::Refused(_) | ConnFailure::Unarmed) {
        tracing::warn!(
            diag = %TRANSPORT_FAILURE,
            endpoint = %shown,
            error = ?message,
            "OTLP span export was refused; this batch was dropped"
        );
    } else {
        tracing::warn!(
            diag = %TRANSPORT_FAILURE,
            endpoint = %shown,
            error = ?message,
            "OTLP span export failed; this batch was dropped"
        );
    }
}

fn failure_text(error: &ConnFailure, secrets: &[String]) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the host's failure text is rendered once, on the drop path, and wiped"
    )]
    let raw = zeroize::Zeroizing::new(error.to_string());
    scrub(&raw, secrets)
}

/// `check`: an opened sink has no additional configuration limits. The host's trace producer
/// can feed multiple independent collector instances.
pub struct Check;

impl SafeSlot for Check {
    type Kind = busbar_contract::plugin::markers::ExportKind;
    type In = CheckIn;
    type Out = CheckOut;
    type State = Held<Otlp>;
    fn call(
        instance: Instance<'_, Held<Otlp>, busbar_contract::plugin::markers::ExportKind>,
        _: Lent<'_, CheckIn>,
        mut out: Out<'_, CheckOut>,
    ) -> Outcome {
        if instance.get().is_none() {
            return out.fail(Refusal::refused(NO_INSTANCE));
        }
        Outcome::Ready
    }
}

mod table {
    use super::{Check, Deliver, Otlp, Safe};
    use busbar_contract::abi::sdk::export::{NoScrape, NoServe, Quiet};

    busbar_contract::plugin_door! {
        ops: busbar_contract::abi::export::Ops,
        statement: super::STATEMENT,
        lifecycle: life(Otlp),
        kind_ops: {
            deliver: Safe<Deliver>, scrape: Safe<NoScrape<Otlp>>, status: Safe<Quiet<Otlp>>,
            check: Safe<Check>, serve: Safe<NoServe<Otlp>>,
        },
    }
}

/// This plugin's door: the one a compiled-in build links and the dropped-in image exports.
/// `MACRO_DOOR` is the door as the macro built it, for the contract's test support
/// (`DoorView::of`), public as the other exports state it.
pub use table::{door, MACRO_DOOR};

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;

#[cfg(test)]
mod loader_ownership_tests {
    #[test]
    fn loader_owned_trace_stream_contract() {
        assert_eq!(
            super::STREAMS,
            &[busbar_contract::abi::export::ExportStream::Traces as u8]
        );
    }
}
