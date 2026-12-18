// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE `traces` BATCH → ONE OTLP/HTTP protobuf `ExportTraceServiceRequest`
//! (`opentelemetry/proto/collector/trace/v1/trace_service.proto`, OTLP 1.x). The encoder writes
//! protobuf fields using the `.proto` field numbers. The generated `opentelemetry-proto` types
//! provide an independent reference for the tests. The request carries one resource
//! (`service.name = busbar`), one scope (`busbar`) and one `Span` per record in batch order.
//! When a record carries a `span` object, `full_span` maps its nanosecond timestamps,
//! events, status and typed attributes instead of the projected-field path.
//!
//! The request is written straight into one buffer from the parsed line ([`Batch`]), field by field
//! in tag order with each proto3 default left out, which is the byte layout `prost`'s derive writes
//! for these messages. Only the collector's reply is decoded with `prost`.

use busbar_plugin_sdk::secure::SecureVec;
use prost::{bytes::Bytes, Message as _};

use crate::doc::{Doc, Kind, V};

/// `ResourceSpans.resource`, encoded: the resource whose one attribute is `service.name = busbar`.
const RESOURCE: &[u8] = b"\x0a\x1a\x0a\x18\x0a\x0cservice.name\x12\x08\x0a\x06busbar";
/// `ScopeSpans.scope`, encoded: the instrumentation scope named `busbar`.
const SCOPE: &[u8] = b"\x0a\x08\x0a\x06busbar";
/// The room a request's head takes at most: [`RESOURCE`], [`SCOPE`] and the tag and length of the
/// two messages that hold them.
const HEAD_ROOM: usize = RESOURCE.len() + SCOPE.len() + 2 * (1 + 10);
/// A producer-contributed attribute is the member `attr.<key>` of the export kind's record; the
/// span attribute is named `<key>`. A count of a declared unit (`usage.<class>`) is kept whole.
const ATTR_PREFIX: &str = "attr.";

/// SI conversion from the host's projected epoch microseconds to OTLP nanoseconds.
const NANOS_PER_MICROSECOND: u64 = 1_000;
/// OTLP trace/v1 TraceId width. The host's u64 identity occupies its trailing bytes.
const TRACE_ID_BYTES: usize = 16;
/// Host span identities are u64 values written as fixed-width hexadecimal text.
const RECORD_ID_BYTES: usize = std::mem::size_of::<u64>();
const RECORD_ID_HEX_DIGITS: usize = RECORD_ID_BYTES * 2;
const HEX_RADIX: u32 = 16;
/// OTLP trace/v1 reserves an all-zero trace or span identity as invalid.
const INVALID_RECORD_ID: u64 = 0;

/// The members of a `traces` line that make the span itself, as the export kind's record spells
/// them: the plugin names no core crate, so it states the ones it reads.
mod field {
    pub(super) const TRACE_ID: &str = "trace_id";
    pub(super) const SPAN_ID: &str = "span_id";
    pub(super) const PARENT_SPAN_ID: &str = "parent_span_id";
    pub(super) const NAME: &str = "name";
    pub(super) const START: &str = "start";
    pub(super) const DURATION_US: &str = "duration_us";
}

/// Full-span JSON vocabulary of the export kind's `traces` record (its `span` member: `key_values`,
/// events, status), and the host's non-finite double marker (an exact one-member object).
mod span_record {
    pub(super) const KEY: &str = "key";
    pub(super) const VALUE: &str = "value";
    pub(super) const ATTRIBUTES: &str = "attributes";
    pub(super) const EVENTS: &str = "events";
    pub(super) const TIME_NS: &str = "time_ns";
    pub(super) const CODE: &str = "code";
    pub(super) const STATUS: &str = "status";
    pub(super) const MESSAGE: &str = "message";
    pub(super) const ERROR: &str = "error";
    pub(super) const START_NS: &str = "start_ns";
    pub(super) const END_NS: &str = "end_ns";
    pub(super) const NON_FINITE_F64: &str = "$busbar_f64";
}

/// Wire types of a proto field's tag.
const WIRE_VARINT: u32 = 0;
const WIRE_FIXED64: u32 = 1;
const WIRE_LEN: u32 = 2;

/// `SPAN_KIND_INTERNAL`.
const SPAN_KIND_INTERNAL: u64 = 1;

/// `Status.code` `STATUS_CODE_ERROR`.
const STATUS_CODE_ERROR: u64 = 2;

/// The reserved member of a `traces` line carrying the full span record (the host hands it to a
/// sink that takes span records).
const SPAN_MEMBER: &str = "span";

/// Where a bare attribute name goes: Busbar's own namespace.
const BUSBAR_NAMESPACE: &str = "busbar.";
/// Where a bare name that is already taken goes, its UTF-8 bytes reversibly hex encoded after it.
const ORIGINAL_NAMESPACE: &str = "busbar.original.";
/// What each further collision of one name appends.
const ORIGINAL_SUFFIX: &str = ".original";
/// The most `.original` suffixes one escaped name takes. Every later copy of a bare key takes one
/// more suffix than the copy before, so without a cap a list repeating one key `n` times writes
/// names whose total length grows with `n²`; a copy past the cap is not sent.
const MAX_ORIGINAL_SUFFIXES: usize = 16;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The request's field numbers, from `trace_service.proto`, `trace.proto`, `common.proto` and
/// `resource.proto`.
mod fld {
    /// `ExportTraceServiceRequest.resource_spans`, `ResourceSpans.resource`, `Resource.attributes`,
    /// `ScopeSpans.scope`, `KeyValue.key`, `AnyValue.string_value`, `InstrumentationScope.name`,
    /// `Event.time_unix_nano`, `Span.trace_id`, `ArrayValue.values`.
    pub(super) const FIRST: u32 = 1;
    /// `ResourceSpans.scope_spans`, `ScopeSpans.spans`, `KeyValue.value`, `Span.span_id`,
    /// `Event.name`, `Status.message`.
    pub(super) const SECOND: u32 = 2;
    /// `AnyValue.int_value`, `Event.attributes`, `Status.code`.
    pub(super) const THIRD: u32 = 3;
    pub(super) const BOOL: u32 = 2;
    pub(super) const INT: u32 = 3;
    pub(super) const DOUBLE: u32 = 4;
    pub(super) const ARRAY: u32 = 5;
    pub(super) const PARENT_SPAN_ID: u32 = 4;
    pub(super) const NAME: u32 = 5;
    pub(super) const KIND: u32 = 6;
    pub(super) const START: u32 = 7;
    pub(super) const END: u32 = 8;
    pub(super) const ATTRIBUTES: u32 = 9;
    pub(super) const DROPPED_ATTRIBUTES: u32 = 10;
    pub(super) const EVENTS: u32 = 11;
    pub(super) const DROPPED_EVENTS: u32 = 12;
    pub(super) const EVENT_DROPPED_ATTRIBUTES: u32 = 4;
    pub(super) const STATUS: u32 = 15;
}

/// `ExportTraceServiceResponse` (collector/trace/v1): a collector's 2xx answer.
#[derive(Clone, PartialEq, prost::Message)]
struct ExportTraceServiceResponse {
    #[prost(message, optional, tag = "1")]
    partial_success: Option<ExportTracePartialSuccess>,
}

/// `ExportTracePartialSuccess` (collector/trace/v1).
#[derive(Clone, PartialEq, prost::Message)]
struct ExportTracePartialSuccess {
    #[prost(int64, tag = "1")]
    rejected_spans: i64,
    /// A proto `string`, read as bytes (same wire type) so a message that is not UTF-8 cannot fail
    /// the decode and lose the rejected count.
    #[prost(bytes = "bytes", tag = "2")]
    error_message: Bytes,
}

/// What a collector's 2xx body says it rejected: `Ok(Some((rejected_spans, error_message)))` when
/// its `partial_success` states a rejected count other than zero (a negative one included, which no
/// well-formed reply states) or carries a message (a view of the guarded reply body),
/// `Ok(None)` for an empty body or a fully accepted batch, and the decode error for a body that is
/// no `ExportTraceServiceResponse`: a malformed reply is never taken as a fully accepted batch.
pub(crate) fn collector_response(
    body: SecureVec,
) -> Result<Option<(i64, Bytes)>, prost::DecodeError> {
    if body.is_empty() {
        return Ok(None);
    }
    // Passing concrete Bytes lets prost keep the field as a view of the original SecureVec.
    let Some(partial) =
        ExportTraceServiceResponse::decode(Bytes::from_owner(body))?.partial_success
    else {
        return Ok(None);
    };
    Ok(
        (partial.rejected_spans != 0 || !partial.error_message.is_empty())
            .then_some((partial.rejected_spans, partial.error_message)),
    )
}

/// What one line of a batch was.
pub(crate) enum Line {
    /// A span, now in the request.
    Span,
    /// Not one JSON value.
    NotJson,
    /// A JSON value with no usable trace or span identity.
    NoIdentity,
    /// A full span without an ordered pair of unsigned nanosecond timestamps.
    InvalidInterval,
}

/// An encoded `ExportTraceServiceRequest` inside its buffer, starting at `start` so batch
/// finalization never shifts the payload across the reserved headroom.
#[derive(Debug)]
pub(crate) struct EncodedBatch {
    buf: Vec<u8>,
    start: usize,
}

impl std::ops::Deref for EncodedBatch {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

impl AsRef<[u8]> for EncodedBatch {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

/// One batch becoming one request: the parsed line, and the request's spans written after
/// [`HEAD_ROOM`] bytes, where the head goes once their length is known.
#[derive(Default)]
pub(crate) struct Batch {
    doc: Doc,
    attributes: Vec<usize>,
    out: Vec<u8>,
}

impl Batch {
    /// Takes one line of the batch: its span is written to the request when it has one.
    pub(crate) fn push_line(&mut self, line: &[u8]) -> Line {
        if !self.doc.parse(line) {
            return Line::NotJson;
        }
        let Some(record) = self.doc.root() else {
            return Line::NoIdentity;
        };
        if self.out.is_empty() {
            self.out.resize(HEAD_ROOM, 0);
        }
        span(&mut self.out, record, &mut self.attributes)
    }

    /// The encoded `ExportTraceServiceRequest` carrying the spans taken, in order, or `None` when
    /// there are none: one resource (`service.name = busbar`), one scope (`busbar`), the spans.
    pub(crate) fn finish(self) -> Option<EncodedBatch> {
        let mut out = self.out;
        if out.len() <= HEAD_ROOM {
            return None;
        }
        // Back from the spans: the scope, the `ScopeSpans` that holds it and them, the resource,
        // the `ResourceSpans` that holds it all.
        let mut from = HEAD_ROOM - SCOPE.len();
        out[from..HEAD_ROOM].copy_from_slice(SCOPE);
        from = frame_before(&mut out, from, fld::SECOND);
        out[from - RESOURCE.len()..from].copy_from_slice(RESOURCE);
        from = frame_before(&mut out, from - RESOURCE.len(), fld::FIRST);
        Some(EncodedBatch {
            buf: out,
            start: from,
        })
    }
}

/// The tag and length of the message `field` whose body is `out[at..]`, written to end at `at`;
/// where they start.
fn frame_before(out: &mut [u8], at: usize, field: u32) -> usize {
    let mut digits = [0u8; 10];
    let width = varint_digits((out.len() - at) as u64, &mut digits);
    out[at - width..at].copy_from_slice(&digits[..width]);
    out[at - width - 1] = (field << 3 | WIRE_LEN) as u8;
    at - width - 1
}

/// A span's ids: the trace id after 8 zero bytes, the span id, the parent when present.
struct Ids {
    trace: [u8; TRACE_ID_BYTES],
    span: [u8; RECORD_ID_BYTES],
    parent: Option<[u8; RECORD_ID_BYTES]>,
}

/// Decode only the last occurrence of each identity field.
fn ids(trace: Option<V<'_>>, span: Option<V<'_>>, parent: Option<V<'_>>) -> Option<Ids> {
    let trace_id = id(trace?)?;
    let span = id(span?)?;
    let parent = parent.and_then(id);
    let mut trace = [0u8; TRACE_ID_BYTES];
    trace[TRACE_ID_BYTES - RECORD_ID_BYTES..].copy_from_slice(&trace_id);
    Some(Ids {
        trace,
        span,
        parent,
    })
}

/// The span's ids and `SPAN_KIND_INTERNAL`, in field order around its name.
fn head(out: &mut Vec<u8>, ids: &Ids, name: &str) {
    bytes_field(out, fld::FIRST, &ids.trace);
    bytes_field(out, fld::SECOND, &ids.span);
    if let Some(parent) = &ids.parent {
        bytes_field(out, fld::PARENT_SPAN_ID, parent);
    }
    string_field(out, fld::NAME, name);
    tag(out, fld::KIND, WIRE_VARINT);
    varint(out, SPAN_KIND_INTERNAL);
}

/// Read the top-level members once. Assignments keep the last value, including a null or
/// mistyped replacement. A final full span takes precedence over every projected field.
fn span(out: &mut Vec<u8>, record: V<'_>, attributes: &mut Vec<usize>) -> Line {
    if !record.is_object() {
        return Line::NoIdentity;
    }
    attributes.clear();
    let (mut trace, mut span_id, mut parent, mut full) = (None, None, None, None);
    let (mut name, mut start, mut duration) = ("", 0, 0);
    for member in record.children() {
        match member.key() {
            SPAN_MEMBER => full = Some(member),
            field::TRACE_ID => trace = Some(member),
            field::SPAN_ID => span_id = Some(member),
            field::PARENT_SPAN_ID => parent = Some(member),
            field::NAME => name = member.as_str().unwrap_or_default(),
            field::START => start = member.as_u64().unwrap_or_default(),
            field::DURATION_US => duration = member.as_u64().unwrap_or_default(),
            _ => attributes.push(member.index()),
        }
    }
    if let Some(full) = full.filter(|v| v.is_object()) {
        return full_span(out, full);
    }
    let Some(ids) = ids(trace, span_id, parent) else {
        return Line::NoIdentity;
    };
    let start = start.saturating_mul(NANOS_PER_MICROSECOND);
    let end = start.saturating_add(duration.saturating_mul(NANOS_PER_MICROSECOND));
    nested(out, fld::SECOND, |span| {
        head(span, &ids, name);
        fixed64_field(span, fld::START, start);
        fixed64_field(span, fld::END, end);
        projected_attributes(span, record, attributes);
    });
    Line::Span
}

/// Group the batch's reusable node indices by wire name, then raw name, newest first.
/// A null shadows earlier copies of its raw name only. Of the remaining bare and `attr.`
/// variants, keep the later non-null one and restore input order before writing.
fn projected_attributes(out: &mut Vec<u8>, record: V<'_>, indices: &mut Vec<usize>) {
    let raw = |i| record.at_index(i).key();
    let wire = |i| {
        let key = raw(i);
        key.strip_prefix(ATTR_PREFIX).unwrap_or(key)
    };
    indices.sort_unstable_by_key(|&i| (wire(i), raw(i), std::cmp::Reverse(i)));
    indices.dedup_by_key(|i| raw(*i));
    indices.dedup_by(|next, kept| {
        if wire(*next) != wire(*kept) {
            return false;
        }
        if record.at_index(*kept).is_null() || (*next > *kept && !record.at_index(*next).is_null())
        {
            *kept = *next;
        }
        true
    });
    indices.sort_unstable();
    for &i in indices.iter() {
        let member = record.at_index(i);
        if !member.is_null() {
            attribute(out, fld::ATTRIBUTES, &Name::Busbar(wire(i)), member);
        }
    }
}

/// The full span record as its span: its ids and name, its start and end in nanoseconds, its
/// attributes in the order and types the host states them (an array an `array_value`; a repeated
/// qualified key once, see [`key_values`]), its events
/// (each its time, name and attributes), and its status (an error with its message; unset the
/// empty status), whatever `fields:` selected.
fn full_span(out: &mut Vec<u8>, full: V<'_>) -> Line {
    let Some(ids) = ids(
        full.get(field::TRACE_ID),
        full.get(field::SPAN_ID),
        full.get(field::PARENT_SPAN_ID),
    ) else {
        return Line::NoIdentity;
    };
    let (Some(start), Some(end)) = (
        full.get(span_record::START_NS).and_then(V::as_u64),
        full.get(span_record::END_NS).and_then(V::as_u64),
    ) else {
        return Line::InvalidInterval;
    };
    if end < start {
        return Line::InvalidInterval;
    }
    nested(out, fld::SECOND, |span| {
        head(span, &ids, text(full, field::NAME));
        fixed64_field(span, fld::START, start);
        fixed64_field(span, fld::END, end);
        let dropped = key_values(span, fld::ATTRIBUTES, full.get(span_record::ATTRIBUTES));
        count_field(span, fld::DROPPED_ATTRIBUTES, dropped);
        let mut dropped_events = 0u32;
        if let Some(events) = full.get(span_record::EVENTS).and_then(V::array) {
            for event in events {
                let name = text(event, field::NAME);
                if name.is_empty() {
                    dropped_events = dropped_events.saturating_add(1);
                    continue;
                }
                nested(span, fld::EVENTS, |body| {
                    fixed64_field(body, fld::FIRST, nanos(event, span_record::TIME_NS));
                    string_field(body, fld::SECOND, name);
                    let dropped = key_values(body, fld::THIRD, event.get(span_record::ATTRIBUTES));
                    count_field(body, fld::EVENT_DROPPED_ATTRIBUTES, dropped);
                });
            }
        }
        count_field(span, fld::DROPPED_EVENTS, dropped_events);
        let error_status = full.get(span_record::STATUS).filter(|status| {
            status.get(span_record::CODE).and_then(V::as_str) == Some(span_record::ERROR)
        });
        nested(span, fld::STATUS, |body| {
            if let Some(status) = error_status {
                string_field(body, fld::SECOND, text(status, span_record::MESSAGE));
                tag(body, fld::THIRD, WIRE_VARINT);
                varint(body, STATUS_CODE_ERROR);
            }
        });
    });
    Line::Span
}

/// `source`'s member `key` as text; empty when it is absent or no string.
fn text<'d>(source: V<'d>, key: &str) -> &'d str {
    source.get(key).and_then(V::as_str).unwrap_or_default()
}

/// `source`'s member `key` as an unsigned number; zero when it is absent or none.
fn nanos(source: V<'_>, key: &str) -> u64 {
    source.get(key).and_then(V::as_u64).unwrap_or_default()
}

/// A record's trace or span id — 16 hex digits — as its 8 big-endian bytes; `None` when it is not
/// one, or is zero (the invalid id in OTLP).
fn id(value: V<'_>) -> Option<[u8; RECORD_ID_BYTES]> {
    let text = value.as_str()?;
    if text.len() != RECORD_ID_HEX_DIGITS || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let n = u64::from_str_radix(text, HEX_RADIX)
        .ok()
        .filter(|n| *n != INVALID_RECORD_ID)?;
    Some(n.to_be_bytes())
}

/// An attribute's name as it goes on the wire. OTel attributes have a namespace: an already
/// qualified standard or custom key stays as it is, and Busbar's bare tracing and projected
/// fields go in its own namespace.
enum Name<'a> {
    /// The key, as it is.
    As(&'a str),
    /// `busbar.` and the key.
    Busbar(&'a str),
    /// `busbar.original.`, the key's bytes in lowercase hex, and `.original` the given number of
    /// times.
    Original(&'a str, usize),
}

impl Name<'_> {
    fn len(&self) -> usize {
        match *self {
            Name::As(key) => key.len(),
            Name::Busbar(key) => BUSBAR_NAMESPACE.len() + key.len(),
            Name::Original(key, times) => {
                ORIGINAL_NAMESPACE.len() + 2 * key.len() + ORIGINAL_SUFFIX.len() * times
            }
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match *self {
            Name::As(key) => out.extend_from_slice(key.as_bytes()),
            Name::Busbar(key) => {
                out.extend_from_slice(BUSBAR_NAMESPACE.as_bytes());
                out.extend_from_slice(key.as_bytes());
            }
            Name::Original(key, times) => {
                out.extend_from_slice(ORIGINAL_NAMESPACE.as_bytes());
                for byte in key.bytes() {
                    out.push(HEX_DIGITS[usize::from(byte >> 4)]);
                    out.push(HEX_DIGITS[usize::from(byte & 0x0f)]);
                }
                for _ in 0..times {
                    out.extend_from_slice(ORIGINAL_SUFFIX.as_bytes());
                }
            }
        }
    }
}

/// A `KeyValue` entry of an attribute list, as the host states it: a member `key` that is a string
/// and a `value` that is not null (the last of each, when the item repeats one). Anything else is
/// skipped. The item's members are read once.
fn entry(item: V<'_>) -> Option<(&str, V<'_>)> {
    let (mut key, mut value) = (None, None);
    for member in item.children() {
        match member.key() {
            span_record::KEY => key = Some(member),
            span_record::VALUE => value = Some(member),
            _ => {}
        }
    }
    let (key, value) = (key?.as_str()?, value?);
    (!value.is_null()).then_some((key, value))
}

/// A bare attribute name's hex-encoded form, either already hex (`Hex`) or raw UTF-8 (`Raw`)
/// expanded on the fly to its lowercase hex bytes for zero-allocation comparison.
#[derive(Copy, Clone)]
enum OriginalKey<'a> {
    Hex(&'a str),
    Raw(&'a str),
}

impl<'a> OriginalKey<'a> {
    fn hex_bytes(self) -> impl Iterator<Item = u8> + 'a {
        enum Iter<'a> {
            Hex(std::str::Bytes<'a>),
            Raw {
                bytes: std::str::Bytes<'a>,
                low: Option<u8>,
            },
        }

        impl Iterator for Iter<'_> {
            type Item = u8;

            fn next(&mut self) -> Option<u8> {
                match self {
                    Self::Hex(bytes) => bytes.next(),
                    Self::Raw { bytes, low } => {
                        if let Some(nibble) = low.take() {
                            return Some(nibble);
                        }
                        let byte = bytes.next()?;
                        *low = Some(HEX_DIGITS[usize::from(byte & 0x0f)]);
                        Some(HEX_DIGITS[usize::from(byte >> 4)])
                    }
                }
            }
        }

        match self {
            Self::Hex(hex) => Iter::Hex(hex.bytes()),
            Self::Raw(raw) => Iter::Raw {
                bytes: raw.bytes(),
                low: None,
            },
        }
    }
}

impl Ord for OriginalKey<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.hex_bytes().cmp(other.hex_bytes())
    }
}

impl PartialOrd for OriginalKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for OriginalKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for OriginalKey<'_> {}

/// `[{key, value}, …]` as `KeyValue` messages of `field`, in order. A caller can supply both `pool`
/// and `busbar.pool`: never merge or overwrite them, the later bare one goes to its reversibly hex
/// encoded name, taking `.original` until the name is free. A bare key whose free name would take
/// more than [`MAX_ORIGINAL_SUFFIXES`] suffixes is not sent, so the names stay linear in the list.
/// A qualified (dotted) key keeps its name, so a repeated one is sent once, its last copy in that
/// copy's place: OTLP attribute keys are unique. Return the count of omitted entries.
fn key_values(out: &mut Vec<u8>, field: u32, list: Option<V<'_>>) -> u32 {
    let Some(items) = list.and_then(V::array) else {
        return 0;
    };
    let mut dropped = 0u32;

    let mut taken_busbar = std::collections::BTreeSet::new();
    let mut taken_original: std::collections::BTreeMap<
        OriginalKey<'_>,
        std::collections::BTreeSet<usize>,
    > = std::collections::BTreeMap::new();
    let mut last_qualified = std::collections::BTreeMap::new();
    for item in items {
        let Some((key, _)) = entry(item) else {
            continue;
        };
        if key.contains('.') {
            last_qualified.insert(key, item.index());
        }
        if let Some(rest) = key.strip_prefix(BUSBAR_NAMESPACE) {
            taken_busbar.insert(rest);
        }
        if let Some(rest) = key.strip_prefix(ORIGINAL_NAMESPACE) {
            let (hex_part, mut tail) = match rest.find('.') {
                Some(dot) => (&rest[..dot], &rest[dot..]),
                None => (rest, ""),
            };
            let mut count = 0usize;
            while let Some(next) = tail.strip_prefix(ORIGINAL_SUFFIX) {
                count += 1;
                tail = next;
            }
            if tail.is_empty() {
                taken_original
                    .entry(OriginalKey::Hex(hex_part))
                    .or_default()
                    .insert(count);
            }
        }
    }

    let mut next_times = std::collections::BTreeMap::new();
    for item in items {
        let Some((key, value)) = entry(item) else {
            dropped = dropped.saturating_add(1);
            continue;
        };
        if key.contains('.') {
            if last_qualified.get(key) == Some(&item.index()) {
                attribute(out, field, &Name::As(key), value);
            } else {
                dropped = dropped.saturating_add(1);
            }
            continue;
        }
        let qualified = taken_busbar.contains(key);
        let prev_next = next_times.get(key).copied();
        if !qualified && prev_next.is_none() {
            next_times.insert(key, 0);
            attribute(out, field, &Name::Busbar(key), value);
            continue;
        }
        let mut times = prev_next.unwrap_or(0);
        if !taken_original.is_empty() {
            if let Some(taken_counts) = taken_original.get(&OriginalKey::Raw(key)) {
                while taken_counts.contains(&times) {
                    times += 1;
                }
            }
        }
        next_times.insert(key, times + 1);
        if times > MAX_ORIGINAL_SUFFIXES {
            dropped = dropped.saturating_add(1);
            continue;
        }
        attribute(out, field, &Name::Original(key, times), value);
    }
    dropped
}

fn count_field(out: &mut Vec<u8>, field: u32, count: u32) {
    if count != 0 {
        tag(out, field, WIRE_VARINT);
        varint(out, u64::from(count));
    }
}

/// One `KeyValue` message of `field`.
fn attribute(out: &mut Vec<u8>, field: u32, name: &Name<'_>, value: V<'_>) {
    nested(out, field, |body| {
        let len = name.len();
        if len > 0 {
            tag(body, fld::FIRST, WIRE_LEN);
            varint(body, len as u64);
            name.write(body);
        }
        nested(body, fld::SECOND, |any| any_value(any, value));
    });
}

/// A record value as its `AnyValue` member, typed as the record states it (as the previous
/// release's exporter typed a span's fields): a string its `string_value`, a boolean its
/// `bool_value`, an integer its `int_value` (a `u64` past `i64::MAX`, which no `int_value` holds, its
/// decimal digits as a `string_value`, as the previous release wrote such a field), any other
/// finite number its `double_value`, overflow its original text, an array its `array_value`;
/// an exact one-member `$busbar_f64`
/// marker its non-finite `double_value`; any other object its JSON text; a null nothing (an
/// attribute is omitted, an array item is an `AnyValue` with no value).
fn any_value(out: &mut Vec<u8>, value: V<'_>) {
    match value.kind() {
        Kind::Null => {}
        Kind::Str | Kind::Overflow => bytes_field(out, fld::FIRST, value.text().as_bytes()),
        Kind::Bool(b) => {
            tag(out, fld::BOOL, WIRE_VARINT);
            varint(out, u64::from(b));
        }
        Kind::Int(i) => {
            tag(out, fld::INT, WIRE_VARINT);
            varint(out, i as u64);
        }
        Kind::Big(u) => {
            let mut digits = [0u8; 20];
            bytes_field(out, fld::FIRST, decimal(u, &mut digits));
        }
        Kind::Float(f) => double(out, f),
        Kind::Array => nested(out, fld::ARRAY, |array| {
            for item in value.children() {
                nested(array, fld::FIRST, |any| any_value(any, item));
            }
        }),
        Kind::Object => match value.single_member() {
            Some(member) if member.key() == span_record::NON_FINITE_F64 => match member.as_str() {
                Some("NaN") => double(out, f64::NAN),
                Some("inf") => double(out, f64::INFINITY),
                Some("-inf") => double(out, f64::NEG_INFINITY),
                _ => json_text(out, value),
            },
            _ => json_text(out, value),
        },
    }
}

/// The value's JSON text as a `string_value`.
fn json_text(out: &mut Vec<u8>, value: V<'_>) {
    nested(out, fld::FIRST, |text| {
        let written = value.canonical(text);
        debug_assert!(written, "a parsed value always serializes");
    });
}

/// `double_value`.
fn double(out: &mut Vec<u8>, value: f64) {
    tag(out, fld::DOUBLE, WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

/// `n`'s decimal digits, written at the end of `digits`.
fn decimal(mut n: u64, digits: &mut [u8; 20]) -> &[u8] {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &digits[at..]
}

/// A field's tag.
fn tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    varint(out, u64::from((field << 3) | wire));
}

/// `n` as a base-128 varint, its bytes at the start of `digits`; how many there are (one or more).
fn varint_digits(mut n: u64, digits: &mut [u8; 10]) -> usize {
    let mut len = 0;
    while n >= 0x80 {
        digits[len] = (n & 0x7f) as u8 | 0x80;
        n >>= 7;
        len += 1;
    }
    digits[len] = n as u8;
    len + 1
}

/// `n` as a base-128 varint.
fn varint(out: &mut Vec<u8>, n: u64) {
    let mut digits = [0u8; 10];
    let len = varint_digits(n, &mut digits);
    out.extend_from_slice(&digits[..len]);
}

/// A bytes field, always written.
fn bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    tag(out, field, WIRE_LEN);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A proto3 string field: left out when empty.
fn string_field(out: &mut Vec<u8>, field: u32, text: &str) {
    if !text.is_empty() {
        bytes_field(out, field, text.as_bytes());
    }
}

/// A proto3 `fixed64` field: left out when zero.
fn fixed64_field(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        tag(out, field, WIRE_FIXED64);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

/// A message field of `out`: its tag, then its length once `body` has written it. One byte is kept
/// for the length, so only a body of 128 bytes or more is moved (to make room for the rest of it).
fn nested(out: &mut Vec<u8>, field: u32, body: impl FnOnce(&mut Vec<u8>)) {
    tag(out, field, WIRE_LEN);
    let at = out.len();
    out.push(0);
    body(out);
    let mut digits = [0u8; 10];
    let width = varint_digits((out.len() - at - 1) as u64, &mut digits);
    out.extend_from_slice(&digits[1..width]);
    out[at + 1..].rotate_right(width - 1);
    out[at..at + width].copy_from_slice(&digits[..width]);
}
