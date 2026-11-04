// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Encodes `traces` batches directly into canonical OTLP 1.x `ExportTraceServiceRequest` protobuf
//! (`opentelemetry/proto/collector/trace/v1/trace_service.proto`); only collector replies use `prost`.

use busbar_plugin_sdk::secure::SecureVec;
use prost::{bytes::Bytes, Message as _};

use crate::doc::{Doc, Kind, V};

// Pre-encoded ResourceSpans.resource (`service.name = busbar`).
const RESOURCE: &[u8] = b"\x0a\x1a\x0a\x18\x0a\x0cservice.name\x12\x08\x0a\x06busbar";
// Pre-encoded ScopeSpans.scope (`busbar`).
const SCOPE: &[u8] = b"\x0a\x08\x0a\x06busbar";
// Max leading bytes for RESOURCE, SCOPE, and two length-delimited headers.
const HEAD_ROOM: usize = RESOURCE.len() + SCOPE.len() + 2 * (1 + 10);
// Producer attribute prefix stripped on projected records; `usage.*` stays intact.
const ATTR_PREFIX: &str = "attr.";

const NANOS_PER_MICROSECOND: u64 = 1_000;
// OTLP TraceId is 16 bytes (host u64 occupies trailing 8); all-zero IDs are invalid.
const TRACE_ID_BYTES: usize = 16;
const RECORD_ID_BYTES: usize = std::mem::size_of::<u64>();
const RECORD_ID_HEX_DIGITS: usize = RECORD_ID_BYTES * 2;
const HEX_RADIX: u32 = 16;
const INVALID_RECORD_ID: u64 = 0;

mod field {
    pub(super) const TRACE_ID: &str = "trace_id";
    pub(super) const SPAN_ID: &str = "span_id";
    pub(super) const PARENT_SPAN_ID: &str = "parent_span_id";
    pub(super) const NAME: &str = "name";
    pub(super) const START: &str = "start";
    pub(super) const DURATION_US: &str = "duration_us";
}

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

const WIRE_VARINT: u32 = 0;
const WIRE_FIXED64: u32 = 1;
const WIRE_LEN: u32 = 2;

const SPAN_KIND_INTERNAL: u64 = 1;
const STATUS_CODE_ERROR: u64 = 2;

const SPAN_MEMBER: &str = "span";

const BUSBAR_NAMESPACE: &str = "busbar.";
const ORIGINAL_NAMESPACE: &str = "busbar.original.";
const ORIGINAL_SUFFIX: &str = ".original";
// Cap `.original` collision suffixes to prevent O(n^2) output growth on repeated bare keys.
const MAX_ORIGINAL_SUFFIXES: usize = 16;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

// OTLP protobuf field tags (`trace_service.proto`, `trace.proto`, `common.proto`, `resource.proto`).
mod fld {
    // resource_spans, resource, attributes, scope, KeyValue.key, string_value, scope.name,
    // Event.time_unix_nano, Span.trace_id, ArrayValue.values.
    pub(super) const FIRST: u32 = 1;
    // scope_spans, spans, KeyValue.value, Span.span_id, Event.name, Status.message.
    pub(super) const SECOND: u32 = 2;
    // int_value, Event.attributes, Status.code.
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

#[derive(Clone, PartialEq, prost::Message)]
struct ExportTraceServiceResponse {
    #[prost(message, optional, tag = "1")]
    partial_success: Option<ExportTracePartialSuccess>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ExportTracePartialSuccess {
    #[prost(int64, tag = "1")]
    rejected_spans: i64,
    // Decoded as raw bytes (same wire type as string) so invalid UTF-8 never loses rejected_spans.
    #[prost(bytes = "bytes", tag = "2")]
    error_message: Bytes,
}

// Malformed replies return Err so they are never treated as fully accepted.
pub(crate) fn collector_response(
    body: SecureVec,
) -> Result<Option<(i64, Bytes)>, prost::DecodeError> {
    if body.is_empty() {
        return Ok(None);
    }
    // Concrete Bytes lets prost keep error_message as a view into the original SecureVec.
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

pub(crate) enum Line {
    Span,
    NotJson,
    NoIdentity,
    InvalidInterval,
}

// Slice starts at `start` so finalization writes headers in headroom without shifting spans.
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

#[derive(Default)]
pub(crate) struct Batch {
    doc: Doc,
    attributes: Vec<usize>,
    out: Vec<u8>,
}

impl Batch {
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

    pub(crate) fn finish(self) -> Option<EncodedBatch> {
        let mut out = self.out;
        if out.len() <= HEAD_ROOM {
            return None;
        }
        // Write ScopeSpans and ResourceSpans headers backwards into the reserved headroom.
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

fn frame_before(out: &mut [u8], at: usize, field: u32) -> usize {
    let mut digits = [0u8; 10];
    let width = varint_digits((out.len() - at) as u64, &mut digits);
    out[at - width..at].copy_from_slice(&digits[..width]);
    out[at - width - 1] = (field << 3 | WIRE_LEN) as u8;
    at - width - 1
}

struct Ids {
    trace: [u8; TRACE_ID_BYTES],
    span: [u8; RECORD_ID_BYTES],
    parent: Option<[u8; RECORD_ID_BYTES]>,
}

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

// Last occurrence wins for each top-level key; a final `span` object overrides projected fields.
fn span(out: &mut Vec<u8>, record: V<'_>, attributes: &mut Vec<usize>) -> Line {
    if !record.is_object() {
        return Line::NoIdentity;
    }
    attributes.clear();
    let (mut trace, mut span_id, mut parent, mut full) = (None, None, None, None);
    let (mut name, mut start, mut duration) = ("", 0, 0);
    for member in record.children() {
        match member.key() {
            SPAN_MEMBER => {
                full = Some(member);
                attributes.push(member.index());
            }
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

// Sends each wire key once, in record order: the later non-null of its bare and `attr.` variants.
// A null shadows earlier copies of its own raw key only. `indices` are in record order.
fn projected_attributes(out: &mut Vec<u8>, record: V<'_>, indices: &[usize]) {
    let named = |i: usize| {
        let key = record.at_index(i).key();
        match key.strip_prefix(ATTR_PREFIX) {
            Some(bare) => (bare, 1_usize),
            None => (key, 0),
        }
    };
    // Wire key -> the last occurrence of its bare and of its `attr.` variant.
    let mut last = std::collections::BTreeMap::<&str, [Option<usize>; 2]>::new();
    for &i in indices {
        let (wire, variant) = named(i);
        last.entry(wire).or_default()[variant] = Some(i);
    }
    for &i in indices {
        let (wire, _) = named(i);
        let sent = last.get(wire).and_then(|variants| {
            variants
                .iter()
                .flatten()
                .copied()
                .filter(|&at| !record.at_index(at).is_null())
                .max()
        });
        if sent == Some(i) {
            attribute(
                out,
                fld::ATTRIBUTES,
                &Name::Busbar(wire),
                record.at_index(i),
            );
        }
    }
}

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
        if let Some(events_val) = full.get(span_record::EVENTS) {
            if let Some(events) = events_val.array() {
                for event in events {
                    let name = text(event, field::NAME);
                    let time = match event.get(span_record::TIME_NS) {
                        None => 0,
                        Some(value) => match value.as_u64() {
                            Some(t) => t,
                            None => {
                                dropped_events = dropped_events.saturating_add(1);
                                continue;
                            }
                        },
                    };
                    if name.is_empty() {
                        dropped_events = dropped_events.saturating_add(1);
                        continue;
                    }
                    nested(span, fld::EVENTS, |body| {
                        fixed64_field(body, fld::FIRST, time);
                        string_field(body, fld::SECOND, name);
                        let dropped =
                            key_values(body, fld::THIRD, event.get(span_record::ATTRIBUTES));
                        count_field(body, fld::EVENT_DROPPED_ATTRIBUTES, dropped);
                    });
                }
            } else if !events_val.is_null() {
                dropped_events = 1;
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

fn text<'d>(source: V<'d>, key: &str) -> &'d str {
    source.get(key).and_then(V::as_str).unwrap_or_default()
}

// Decodes 16 hex digits into 8 big-endian bytes; rejects zero (invalid in OTLP).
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

enum Name<'a> {
    As(&'a str),
    Busbar(&'a str),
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

// Compares hex strings against raw UTF-8 expanded on the fly without allocating.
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

// Encodes unique OTLP keys: dotted keys keep their last copy; bare keys use `busbar.<key>`,
// falling back to hex-escaped `busbar.original.<hex>` with up to MAX_ORIGINAL_SUFFIXES suffixes.
fn key_values(out: &mut Vec<u8>, field: u32, list: Option<V<'_>>) -> u32 {
    let Some(list) = list else {
        return 0;
    };
    if list.is_null() {
        return 0;
    }
    let Some(items) = list.array() else {
        return 1;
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

// Encodes JSON values to OTLP AnyValue: u64 > i64::MAX and overflow serialize as string_value;
// exact single-key `$busbar_f64` objects decode to non-finite doubles; other objects become JSON.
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

fn json_text(out: &mut Vec<u8>, value: V<'_>) {
    nested(out, fld::FIRST, |text| {
        let written = value.canonical(text);
        debug_assert!(written, "a parsed value always serializes");
    });
}

fn double(out: &mut Vec<u8>, value: f64) {
    tag(out, fld::DOUBLE, WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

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

fn tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    varint(out, u64::from((field << 3) | wire));
}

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

fn varint(out: &mut Vec<u8>, n: u64) {
    let mut digits = [0u8; 10];
    let len = varint_digits(n, &mut digits);
    out.extend_from_slice(&digits[..len]);
}

fn bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    tag(out, field, WIRE_LEN);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn string_field(out: &mut Vec<u8>, field: u32, text: &str) {
    if !text.is_empty() {
        bytes_field(out, field, text.as_bytes());
    }
}

fn fixed64_field(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        tag(out, field, WIRE_FIXED64);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

// Reserves 1 length byte so bodies < 128 bytes avoid shifting; larger bodies rotate right.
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
