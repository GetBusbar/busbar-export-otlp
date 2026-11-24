// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE `traces` BATCH → ONE OTLP/HTTP protobuf `ExportTraceServiceRequest`
//! (`opentelemetry/proto/collector/trace/v1/trace_service.proto`, OTLP 1.x), encoded by `prost`
//! over the messages it takes, declared here with their `.proto` field numbers. Not through
//! `opentelemetry-proto`, which would link the OpenTelemetry SDK into the shipped plugin; its
//! generated types stay the suite's oracle. One resource (`service.name = busbar`), one scope
//! (`busbar`), one `Span` per record in batch order, from the record's projected fields.
//! When a record carries a `span` object, `full_span` maps its nanosecond timestamps,
//! events, status and typed attributes instead of the projected-field path.
//!
//! The request is written straight into one buffer from the parsed line ([`Batch`]), field by field
//! in tag order with each proto3 default left out, which is the byte layout `prost`'s derive writes
//! for these messages. Only the collector's reply is decoded with `prost`.

use prost::bytes::{Buf, Bytes};
use prost::Message as _;

use crate::doc::{Children, Doc, Kind, V};

/// `ResourceSpans.resource`, encoded: the resource whose one attribute is `service.name = busbar`.
const RESOURCE: &[u8] = b"\x0a\x1a\x0a\x18\x0a\x0cservice.name\x12\x08\x0a\x06busbar";
/// `ScopeSpans.scope`, encoded: the instrumentation scope named `busbar`.
const SCOPE: &[u8] = b"\x0a\x08\x0a\x06busbar";
/// Maximum width of a protobuf u64 varint (seven payload bits per byte).
const MAX_VARINT_BYTES: usize = 10;
/// Maximum decimal width of a u64 attribute encoded as a string.
const MAX_U64_DECIMAL_DIGITS: usize = 20;
/// The room a request's head takes at most: [`RESOURCE`], [`SCOPE`] and the tag and length of the
/// two messages that hold them.
const HEAD_ROOM: usize = RESOURCE.len() + SCOPE.len() + 2 * (1 + MAX_VARINT_BYTES);
/// A producer-contributed attribute is the member `attr.<key>` of the export kind's record; the
/// span attribute is named `<key>`. A count of a declared unit (`usage.<class>`) is kept whole.
const ATTR_PREFIX: &str = "attr.";
/// The members of a `traces` line that are the span itself (identity, name, timing, the full span
/// record). Every other member is a span attribute, whichever producer wrote it.
const SPAN_OWN: [&str; 7] = [
    field::TRACE_ID,
    field::SPAN_ID,
    field::PARENT_SPAN_ID,
    field::NAME,
    field::START,
    field::DURATION_US,
    SPAN_MEMBER,
];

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
    pub(super) const EVENTS: u32 = 11;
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
    #[prost(bytes = "vec", tag = "2")]
    error_message: Vec<u8>,
}

/// What a collector's 2xx body says it rejected: `Ok(Some((rejected_spans, error_message)))` when
/// its `partial_success` states a rejected count other than zero (a negative one included, which no
/// well-formed reply states) or carries a message (its bytes, to be read lossily as text),
/// `Ok(None)` for an empty body or a fully accepted batch, and the decode error for a body that is
/// no `ExportTraceServiceResponse`: a malformed reply is never taken as a fully accepted batch.
pub(crate) fn collector_response(
    body: &[u8],
) -> Result<Option<(i64, Vec<u8>)>, prost::DecodeError> {
    let Some(partial) = ExportTraceServiceResponse::decode(body)?.partial_success else {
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
}

/// One batch becoming one request: the parsed line, and the request's spans written after
/// [`HEAD_ROOM`] bytes, where the head goes once their length is known.
#[derive(Default)]
pub(crate) struct Batch {
    doc: Doc,
    out: Vec<u8>,
}

impl Batch {
    /// Takes one line of the batch: its span is written to the request when it has one.
    pub(crate) fn push_line(&mut self, line: &[u8]) -> Line {
        let Some(record) = self.doc.parse(line) else {
            return Line::NotJson;
        };
        if self.out.is_empty() {
            self.out.resize(HEAD_ROOM, 0);
        }
        if span(&mut self.out, record) {
            Line::Span
        } else {
            Line::NoIdentity
        }
    }

    /// The encoded `ExportTraceServiceRequest` carrying the spans taken, in order, or `None` when
    /// there are none: one resource (`service.name = busbar`), one scope (`busbar`), the spans.
    pub(crate) fn finish(self) -> Option<Bytes> {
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
        // Expose the request at its offset without shifting the entire batch.
        let mut body = Bytes::from(out);
        body.advance(from);
        Some(body)
    }
}

/// The tag and length of the message `field` whose body is `out[at..]`, written to end at `at`;
/// where they start.
fn frame_before(out: &mut [u8], at: usize, field: u32) -> usize {
    let mut digits = [0u8; MAX_VARINT_BYTES];
    let width = varint_digits((out.len() - at) as u64, &mut digits);
    out[at - width..at].copy_from_slice(&digits[..width]);
    out[at - width - 1] = (field << 3 | WIRE_LEN) as u8;
    at - width - 1
}

/// The span a record (or its full span record) makes, written to `out` as a `ScopeSpans.spans`
/// entry: from the record's `span` member where the host handed one ([`full_span`]), else from its
/// projected fields. `false`, with nothing written, when it has no usable trace or span id.
fn span(out: &mut Vec<u8>, record: V<'_>) -> bool {
    match record.get(SPAN_MEMBER).filter(|member| member.is_object()) {
        Some(full) => full_span(out, full),
        None => projected_span(out, record),
    }
}

/// A span's ids: the trace id after 8 zero bytes, the span id, the parent when present.
struct Ids {
    trace: [u8; TRACE_ID_BYTES],
    span: [u8; RECORD_ID_BYTES],
    parent: Option<[u8; RECORD_ID_BYTES]>,
}

/// Read the common span head and visit the format-specific fields in the same pass.
/// Repeated fields keep their final value.
fn read_head<'d>(source: V<'d>, mut other: impl FnMut(&'d str, V<'d>)) -> Option<(Ids, &'d str)> {
    if !source.is_object() {
        return None;
    }
    let (mut trace_id, mut span_id, mut parent_id) = (None, None, None);
    let mut name = "";
    for member in source.children() {
        match member.key() {
            field::TRACE_ID => trace_id = Some(member),
            field::SPAN_ID => span_id = Some(member),
            field::PARENT_SPAN_ID => parent_id = Some(member),
            field::NAME => name = member.as_str().unwrap_or_default(),
            key => other(key, member),
        }
    }
    let trace_id = id(trace_id?)?;
    let span = id(span_id?)?;
    let parent = parent_id.and_then(id);
    let mut trace = [0u8; TRACE_ID_BYTES];
    trace[TRACE_ID_BYTES - RECORD_ID_BYTES..].copy_from_slice(&trace_id);
    Some((
        Ids {
            trace,
            span,
            parent,
        },
        name,
    ))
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

/// The span of a record's projected fields: its name, start and duration, and whichever of
/// attribute (every member that is not [`SPAN_OWN`]) it carries.
fn projected_span(out: &mut Vec<u8>, record: V<'_>) -> bool {
    let (mut start_us, mut duration_us) = (0, 0);
    let mut previous_attribute = None;
    let mut attributes_ordered = true;
    let mut repeated_attribute = false;
    let Some((ids, name)) = read_head(record, |key, value| match key {
        field::START => start_us = value.as_u64().unwrap_or_default(),
        field::DURATION_US => duration_us = value.as_u64().unwrap_or_default(),
        SPAN_MEMBER => {}
        _ if attributes_ordered => {
            if let Some(previous) = previous_attribute {
                match key.cmp(previous) {
                    std::cmp::Ordering::Less => attributes_ordered = false,
                    std::cmp::Ordering::Equal => repeated_attribute = true,
                    std::cmp::Ordering::Greater => {}
                }
            }
            previous_attribute = Some(key);
        }
        _ => {}
    }) else {
        return false;
    };
    let start = start_us.saturating_mul(NANOS_PER_MICROSECOND);
    let end = start.saturating_add(duration_us.saturating_mul(NANOS_PER_MICROSECOND));
    nested(out, fld::SECOND, |span| {
        head(span, &ids, name);
        fixed64_field(span, fld::START, start);
        fixed64_field(span, fld::END, end);
        let mut members = record.children();
        while let Some(member) = members.next() {
            let key = member.key();
            if member.is_null() || SPAN_OWN.contains(&key) {
                continue;
            }
            // A later member with the same key supersedes this one, even when it is null.
            let mut later = members;
            let superseded = if attributes_ordered {
                repeated_attribute
                    && later
                        .find(|other| !SPAN_OWN.contains(&other.key()))
                        .is_some_and(|other| other.key() == key)
            } else {
                later.any(|other| other.key() == key)
            };
            if !superseded {
                attribute(
                    span,
                    fld::ATTRIBUTES,
                    &Name::Busbar(key.strip_prefix(ATTR_PREFIX).unwrap_or(key)),
                    member,
                );
            }
        }
    });
    true
}

/// The full span record as its span: its ids and name, its start and end in nanoseconds, its
/// attributes in the order and types the host states them (an array an `array_value`), its events
/// (each its time, name and attributes), and its status (an error with its message; unset the
/// empty status), whatever `fields:` selected.
fn full_span(out: &mut Vec<u8>, full: V<'_>) -> bool {
    let (mut start, mut end) = (0, 0);
    let (mut attributes, mut events, mut status) = (None, None, None);
    let Some((ids, name)) = read_head(full, |key, value| match key {
        span_record::START_NS => start = value.as_u64().unwrap_or_default(),
        span_record::END_NS => end = value.as_u64().unwrap_or_default(),
        span_record::ATTRIBUTES => attributes = Some(value),
        span_record::EVENTS => events = value.array(),
        span_record::STATUS => status = Some(value),
        _ => {}
    }) else {
        return false;
    };
    nested(out, fld::SECOND, |span| {
        head(span, &ids, name);
        fixed64_field(span, fld::START, start);
        fixed64_field(span, fld::END, end);
        key_values(span, fld::ATTRIBUTES, attributes);
        if let Some(events) = events {
            for event in events {
                nested(span, fld::EVENTS, |body| write_event(body, event));
            }
        }
        let error = status
            .and_then(|status| status.get(span_record::CODE))
            .and_then(V::as_str)
            == Some(span_record::ERROR);
        nested(span, fld::STATUS, |body| {
            if error {
                string_field(
                    body,
                    fld::SECOND,
                    status.map_or("", |status| text(status, span_record::MESSAGE)),
                );
                tag(body, fld::THIRD, WIRE_VARINT);
                varint(body, STATUS_CODE_ERROR);
            }
        });
    });
    true
}

/// `source`'s member `key` as text; empty when it is absent or no string.
fn text<'d>(source: V<'d>, key: &str) -> &'d str {
    source.get(key).and_then(V::as_str).unwrap_or_default()
}

/// Write an event in wire order after one pass over its members.
fn write_event(out: &mut Vec<u8>, event: V<'_>) {
    if !event.is_object() {
        return;
    }
    let (mut time, mut name, mut attributes) = (0, "", None);
    for member in event.children() {
        match member.key() {
            span_record::TIME_NS => time = member.as_u64().unwrap_or_default(),
            field::NAME => name = member.as_str().unwrap_or_default(),
            span_record::ATTRIBUTES => attributes = Some(member),
            _ => {}
        }
    }
    fixed64_field(out, fld::FIRST, time);
    string_field(out, fld::SECOND, name);
    key_values(out, fld::THIRD, attributes);
}

/// A record's trace or span id — 16 hex digits — as its 8 big-endian bytes; `None` when it is not
/// one, or is zero (the invalid id in OTLP).
fn id(value: V<'_>) -> Option<[u8; RECORD_ID_BYTES]> {
    let text = value.as_str()?;
    // The radix parser checks the digits but accepts a leading '+', which the record forbids.
    if text.len() != RECORD_ID_HEX_DIGITS || text.starts_with('+') {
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

    /// Whether `taken` is this name written out.
    fn is(&self, taken: &str) -> bool {
        match *self {
            Name::As(key) => taken == key,
            Name::Busbar(key) => taken.strip_prefix(BUSBAR_NAMESPACE) == Some(key),
            Name::Original(key, times) => {
                let Some(rest) = taken.strip_prefix(ORIGINAL_NAMESPACE) else {
                    return false;
                };
                let rest = rest.as_bytes();
                let digits = 2 * key.len();
                if rest.len() != digits + ORIGINAL_SUFFIX.len() * times {
                    return false;
                }
                for (byte, pair) in key.bytes().zip(rest.chunks(2)) {
                    if pair[0] != HEX_DIGITS[usize::from(byte >> 4)]
                        || pair[1] != HEX_DIGITS[usize::from(byte & 0x0f)]
                    {
                        return false;
                    }
                }
                let mut tail = &rest[digits..];
                for _ in 0..times {
                    match tail.strip_prefix(ORIGINAL_SUFFIX.as_bytes()) {
                        Some(after) => tail = after,
                        None => return false,
                    }
                }
                tail.is_empty()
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

/// Whether some entry of `items` has `name` for its key.
fn names_taken(items: Children<'_>, name: &Name<'_>) -> bool {
    for item in items {
        if let Some((key, _)) = entry(item) {
            if name.is(key) {
                return true;
            }
        }
    }
    false
}

/// One bit per key hash. A clear bit rules out a collision; a set bit requires a key comparison.
fn key_bit(key: &str) -> (usize, u64) {
    let hash = key
        .bytes()
        .fold(0u8, |hash, byte| hash.wrapping_mul(31).wrapping_add(byte));
    (usize::from(hash >> 6), 1u64 << (hash & 63))
}

/// The qualified keys that could reserve a generated attribute name. Keep only a fixed-size
/// filter; a possible collision is checked against the actual list.
#[derive(Default)]
struct ReservedNames {
    bare: [u64; 4],
    originals: bool,
}

impl ReservedNames {
    fn from_items(items: Children<'_>) -> Self {
        let mut reserved = Self::default();
        for item in items {
            let Some((key, _)) = entry(item) else {
                continue;
            };
            if let Some(bare) = key.strip_prefix(BUSBAR_NAMESPACE) {
                if !bare.contains('.') {
                    let (word, bit) = key_bit(bare);
                    reserved.bare[word] |= bit;
                } else if key.starts_with(ORIGINAL_NAMESPACE) {
                    reserved.originals = true;
                }
            }
        }
        reserved
    }

    /// The next unused suffix at or after `from`, skipping the first `skip` available ones.
    fn free_suffix(
        &self,
        items: Children<'_>,
        key: &str,
        mut from: usize,
        mut skip: usize,
    ) -> usize {
        if !self.originals {
            return from + skip;
        }
        loop {
            if !names_taken(items, &Name::Original(key, from)) {
                if skip == 0 {
                    return from;
                }
                skip -= 1;
            }
            from += 1;
        }
    }
}

/// `[{key, value}, …]` as `KeyValue` messages of `field`, in order. A caller can supply both `pool`
/// and `busbar.pool`: never merge or overwrite them, the later bare one goes to its reversibly hex
/// encoded name, taking `.original` until the name is free.
fn key_values(out: &mut Vec<u8>, field: u32, list: Option<V<'_>>) {
    let Some(items) = list.and_then(V::array) else {
        return;
    };
    let mut reserved = None;
    // Qualified and skipped entries do not consume any suffix of a bare key.
    let mut previous_bare = None;
    // The bare keys met so far, each as one bit by a one-byte hash: a key whose bit is clear has no
    // earlier namesake, so only a key whose bit is set is looked for among the entries before it.
    let mut met = [0u64; 4];
    for item in items {
        let Some((key, value)) = entry(item) else {
            continue;
        };
        if key.contains('.') {
            attribute(out, field, &Name::As(key), value);
            continue;
        }
        // The names already given out are every qualified key of the list, and what each earlier
        // entry took: its bare name when nothing held it, else its `original` name.
        let reserved = reserved.get_or_insert_with(|| ReservedNames::from_items(items));
        let (from, skip) = match previous_bare {
            Some((previous, next_suffix)) if previous == key => (next_suffix, 0),
            _ => {
                let (word, bit) = key_bit(key);
                let mut earlier = 0;
                if met[word] & bit != 0 {
                    for before in items {
                        if before.index() == item.index() {
                            break;
                        }
                        if entry(before).is_some_and(|(taken, _)| taken == key) {
                            earlier += 1;
                        }
                    }
                }
                met[word] |= bit;
                let bare = Name::Busbar(key);
                let qualified = reserved.bare[word] & bit != 0 && names_taken(items, &bare);
                if !qualified && earlier == 0 {
                    attribute(out, field, &bare, value);
                    previous_bare = Some((key, 0));
                    continue;
                }
                // Earlier originals used the first free suffixes, skipping qualified names.
                (0, if qualified { earlier } else { earlier - 1 })
            }
        };
        let times = reserved.free_suffix(items, key, from, skip);
        previous_bare = Some((key, times + 1));
        attribute(out, field, &Name::Original(key, times), value);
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
/// number its `double_value`, an array its `array_value`; an exact one-member `$busbar_f64`
/// marker its non-finite `double_value`; any other object its JSON text; a null nothing (an
/// attribute is omitted, an array item is an `AnyValue` with no value).
fn any_value(out: &mut Vec<u8>, value: V<'_>) {
    match value.kind() {
        Kind::Null => {}
        Kind::Str(_) => bytes_field(
            out,
            fld::FIRST,
            value.as_str().unwrap_or_default().as_bytes(),
        ),
        Kind::Bool(b) => {
            tag(out, fld::BOOL, WIRE_VARINT);
            varint(out, u64::from(b));
        }
        Kind::Int(i) => {
            tag(out, fld::INT, WIRE_VARINT);
            varint(out, i as u64);
        }
        Kind::Big(u) => {
            let mut digits = [0u8; MAX_U64_DECIMAL_DIGITS];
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
fn decimal(mut n: u64, digits: &mut [u8; MAX_U64_DECIMAL_DIGITS]) -> &[u8] {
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
fn varint_digits(mut n: u64, digits: &mut [u8; MAX_VARINT_BYTES]) -> usize {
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
    let mut digits = [0u8; MAX_VARINT_BYTES];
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
    let mut digits = [0u8; MAX_VARINT_BYTES];
    let width = varint_digits((out.len() - at - 1) as u64, &mut digits);
    if width > 1 {
        let end = out.len();
        out.resize(end + width - 1, 0);
        out.copy_within(at + 1..end, at + width);
    }
    out[at..at + width].copy_from_slice(&digits[..width]);
}
