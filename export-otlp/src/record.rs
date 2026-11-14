// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The delivery pipeline's single pass: each `traces` line is read straight into a borrowed view of
//! the span it states (every string a slice of the batch, its escapes decoded only as it is
//! written), and the views are written as the `ExportTraceServiceRequest` into one buffer of exactly
//! its length. No JSON DOM and no owned OTLP message is built on the way: a batch costs a handful
//! of allocations however many spans it carries.
//!
//! The output is the request [`crate::proto`] encodes, byte for byte: every member is read with
//! the `serde_json::Value` semantics [`crate::proto::span`] reads it with (the last of a repeated
//! key wins, a member of the wrong type reads as absent, every line the `Value` parse refuses is
//! refused here too), and the protobuf is written in `prost`'s field order with its default-value
//! omissions. Scalars are read as their raw JSON text and numbers from their lexeme, as the
//! `Value` parse's arbitrary-precision `Number` reads them. A line this reader does not take apart
//! itself (an array or object where a scalar is read, such as an array attribute or a non-finite
//! marker, or serde_json's private raw-value token as an object's first key) takes the `Value`
//! path, so it reads the same too. The suite pins all of this against the `Value` path over an
//! adversarial and a generated corpus.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::ops::Range;
use std::sync::OnceLock;

use busbar_contract::abi::export::ExportField;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Number, Value};

use crate::proto::{self, span_record, ATTRIBUTES, NANOS_PER_MICROSECOND, SPAN_MEMBER};

/// serde_json's private object key that marks an arbitrary-precision number (its lexeme the value).
const NUMBER_TOKEN: &str = "$serde_json::private::Number";
/// serde_json's private object key that marks embedded raw JSON text.
const RAW_TOKEN: &str = "$serde_json::private::RawValue";

/// Whether this build's `serde_json::Value` parse reads [`NUMBER_TOKEN`] and [`RAW_TOKEN`] as an
/// object's first key specially (serde_json's `arbitrary_precision` and `raw_value` features, which
/// the contract's own manifest turns on): asked of serde_json once. The view reads numbers and
/// scalars as their raw text, which is the `Value` parse's own reading only with both on; a build
/// without them takes the `Value` path for every line.
fn native() -> bool {
    static NATIVE: OnceLock<bool> = OnceLock::new();
    *NATIVE.get_or_init(|| {
        let number = serde_json::from_str::<Value>(r#"{"$serde_json::private::Number":"1"}"#)
            .is_ok_and(|v| v.is_number());
        let raw = serde_json::from_str::<Value>(r#"{"$serde_json::private::RawValue":"1"}"#)
            .is_ok_and(|v| v.is_number());
        number && raw
    })
}

/// One line's parse state: whether the line must take the `Value` path (set just before the parse
/// is abandoned with an error).
#[derive(Default)]
struct Ctx {
    fallback: Cell<bool>,
}

impl Ctx {
    fn fallback<E: de::Error>(&self) -> E {
        self.fallback.set(true);
        E::custom("a value the view does not read")
    }
}

/// An attribute value as the `AnyValue` member it becomes ([`crate::proto`]'s `any_value`).
#[derive(Debug, PartialEq)]
enum Any<'a> {
    Text(Text<'a>),
    Bool(bool),
    Int(i64),
    Double(f64),
}

/// One `{key, value}` attribute (or a projected field) and the name it is written under.
struct Attr<'a> {
    key: Cow<'a, str>,
    /// Whether `key` is already namespaced (holds a `.`): written as it is, else under `busbar.`.
    dotted: bool,
    /// The collision-free name when `busbar.<key>` was taken (`busbar.original.<hex>…`).
    renamed: Option<Box<str>>,
    value: Any<'a>,
}

/// A span event: its time, name and attributes (a range of the batch's attributes).
struct Event<'a> {
    time: u64,
    name: Text<'a>,
    attrs: Range<usize>,
}

/// A full span record's status: the error with its message, or the empty status.
struct Status<'a> {
    error: bool,
    message: Text<'a>,
}

/// One span, its lists as ranges of the batch's attributes and events.
struct SpanView<'a> {
    trace: [u8; 8],
    span: [u8; 8],
    parent: Option<[u8; 8]>,
    name: Text<'a>,
    start: u64,
    end: u64,
    attrs: Range<usize>,
    events: Range<usize>,
    /// `None` on the projected-field path (no status member is written).
    status: Option<Status<'a>>,
}

/// A span of the batch: a view, or the `prost` message of a line that took the `Value` path.
enum Entry<'a> {
    View(SpanView<'a>),
    Owned(Box<proto::Span>),
}

/// What a batch's lines became: its spans in order and the lists they index, plus the counts of
/// lines skipped as not JSON and as carrying no span identity.
#[derive(Default)]
pub(crate) struct Batch<'a> {
    spans: Vec<Entry<'a>>,
    attrs: Vec<Attr<'a>>,
    events: Vec<Event<'a>>,
    pub(crate) not_json: usize,
    pub(crate) no_identity: usize,
}

impl<'a> Batch<'a> {
    /// Every line of `batch` (newline-separated, blank lines ignored) read as its span.
    pub(crate) fn read(batch: &'a [u8]) -> Self {
        let native = native();
        let mut out = Self::default();
        let mut sized = false;
        let mut rest = batch;
        loop {
            let (line, next) = match memchr::memchr(b'\n', rest) {
                Some(at) => (&rest[..at], Some(&rest[at + 1..])),
                None => (rest, None),
            };
            if !line.iter().all(u8::is_ascii_whitespace) {
                if native {
                    out.line(line);
                } else {
                    out.owned(line);
                }
                if !sized && !out.spans.is_empty() {
                    // The lines of one batch are alike: size the lists for the rest of it from the
                    // first span (bounded by the bytes left, so a short first line over a long
                    // batch reserves no more than the batch could fill).
                    sized = true;
                    let more = next.map_or(0, |n| n.len() / line.len().max(1));
                    let _ = out.spans.try_reserve(more);
                    let _ = out.attrs.try_reserve(out.attrs.len().saturating_mul(more));
                    let _ = out
                        .events
                        .try_reserve(out.events.len().saturating_mul(more));
                }
            }
            match next {
                Some(next) => rest = next,
                None => break,
            }
        }
        out
    }

    fn line(&mut self, line: &'a [u8]) {
        let mark = (self.attrs.len(), self.events.len());
        let ctx = Ctx::default();
        // A line that is not UTF-8 is no JSON the `Value` parse takes (a byte past ASCII is no
        // token outside a string and refused inside one): checked once here, so the parse reads
        // `str` and its raw values need no check of their own.
        let Ok(line_text) = std::str::from_utf8(line) else {
            self.not_json += 1;
            return;
        };
        let mut de = serde_json::Deserializer::from_str(line_text);
        let read = RecordSeed {
            ctx: &ctx,
            lists: Lists {
                attrs: &mut self.attrs,
                events: &mut self.events,
            },
        }
        .deserialize(&mut de)
        .and_then(|span| de.end().map(|()| span));
        match read {
            Ok(Some(span)) => {
                self.spans.push(Entry::View(span));
                return;
            }
            Ok(None) => self.no_identity += 1,
            Err(_) if ctx.fallback.get() => {
                self.attrs.truncate(mark.0);
                self.events.truncate(mark.1);
                self.owned(line);
                return;
            }
            Err(_) => self.not_json += 1,
        }
        self.attrs.truncate(mark.0);
        self.events.truncate(mark.1);
    }

    /// `line` through the `Value` path ([`proto::span`]).
    fn owned(&mut self, line: &[u8]) {
        match serde_json::from_slice::<Value>(line) {
            Ok(record) => match proto::span(&record) {
                Some(span) => self.spans.push(Entry::Owned(Box::new(span))),
                None => self.no_identity += 1,
            },
            Err(_) => self.not_json += 1,
        }
    }

    /// The encoded `ExportTraceServiceRequest` carrying every span in order, in a buffer of exactly
    /// its length, or `None` when there are none.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        if self.spans.is_empty() {
            return None;
        }
        let mut spans = 0usize;
        for entry in &self.spans {
            let len = self.entry_len(entry);
            spans += 1 + varint_len(len as u64) + len;
        }
        let scope_spans = SCOPE.len() + spans;
        let resource_spans = RESOURCE.len() + 1 + varint_len(scope_spans as u64) + scope_spans;
        let total = 1 + varint_len(resource_spans as u64) + resource_spans;
        let mut out = Vec::with_capacity(total);
        key(&mut out, 1, LEN);
        varint(&mut out, resource_spans as u64);
        out.extend_from_slice(&RESOURCE);
        key(&mut out, 2, LEN);
        varint(&mut out, scope_spans as u64);
        out.extend_from_slice(&SCOPE);
        for entry in &self.spans {
            match entry {
                Entry::View(span) => {
                    key(&mut out, 2, LEN);
                    varint(&mut out, self.span_len(span) as u64);
                    self.write_span(&mut out, span);
                }
                Entry::Owned(span) => prost::encoding::message::encode(2, &**span, &mut out),
            }
        }
        debug_assert_eq!(out.len(), total);
        Some(out)
    }

    fn entry_len(&self, entry: &Entry<'_>) -> usize {
        match entry {
            Entry::View(span) => self.span_len(span),
            Entry::Owned(span) => prost::Message::encoded_len(&**span),
        }
    }

    fn span_len(&self, span: &SpanView<'_>) -> usize {
        let mut len = 2 + TRACE_ID_BYTES + 2 + 8 + 2; // trace_id, span_id, kind
        if span.parent.is_some() {
            len += 2 + 8;
        }
        len += str_len(&span.name);
        len += fixed64_len(span.start) + fixed64_len(span.end);
        len += self.attrs_len(&span.attrs);
        for event in &self.events[span.events.clone()] {
            len += field_len(self.event_len(event));
        }
        if let Some(status) = &span.status {
            len += field_len(status_len(status));
        }
        len
    }

    fn attrs_len(&self, attrs: &Range<usize>) -> usize {
        self.attrs[attrs.clone()]
            .iter()
            .map(|a| field_len(kv_len(a)))
            .sum()
    }

    fn event_len(&self, event: &Event<'_>) -> usize {
        fixed64_len(event.time) + str_len(&event.name) + self.attrs_len(&event.attrs)
    }

    fn write_span(&self, out: &mut Vec<u8>, span: &SpanView<'_>) {
        key(out, 1, LEN);
        varint(out, TRACE_ID_BYTES as u64);
        out.extend_from_slice(&[0; TRACE_ID_BYTES - 8]);
        out.extend_from_slice(&span.trace);
        key(out, 2, LEN);
        varint(out, 8);
        out.extend_from_slice(&span.span);
        if let Some(parent) = &span.parent {
            key(out, 4, LEN);
            varint(out, 8);
            out.extend_from_slice(parent);
        }
        put_str(out, 5, &span.name);
        key(out, 6, VARINT);
        varint(out, SPAN_KIND_INTERNAL);
        put_fixed64(out, 7, span.start);
        put_fixed64(out, 8, span.end);
        self.write_attrs(out, 9, &span.attrs);
        for event in &self.events[span.events.clone()] {
            key(out, 11, LEN);
            varint(out, self.event_len(event) as u64);
            put_fixed64(out, 1, event.time);
            put_str(out, 2, &event.name);
            self.write_attrs(out, 3, &event.attrs);
        }
        if let Some(status) = &span.status {
            key(out, 15, LEN);
            varint(out, status_len(status) as u64);
            if status.error {
                put_str(out, 2, &status.message);
                key(out, 3, VARINT);
                varint(out, STATUS_CODE_ERROR);
            }
        }
    }

    fn write_attrs(&self, out: &mut Vec<u8>, tag: u32, attrs: &Range<usize>) {
        for attr in &self.attrs[attrs.clone()] {
            key(out, tag, LEN);
            varint(out, kv_len(attr) as u64);
            let name_len = name_len(attr);
            if name_len > 0 {
                key(out, 1, LEN);
                varint(out, name_len as u64);
                match (&attr.renamed, attr.dotted) {
                    (Some(name), _) => out.extend_from_slice(name.as_bytes()),
                    (None, true) => out.extend_from_slice(attr.key.as_bytes()),
                    (None, false) => {
                        out.extend_from_slice(BUSBAR_PREFIX.as_bytes());
                        out.extend_from_slice(attr.key.as_bytes());
                    }
                }
            }
            key(out, 2, LEN);
            varint(out, any_len(&attr.value) as u64);
            write_any(out, &attr.value);
        }
    }
}

// --- protobuf writing -----------------------------------------------------------------------------

const VARINT: u8 = 0;
const FIXED64: u8 = 1;
const LEN: u8 = 2;
/// OTLP trace/v1 TraceId width; the host's u64 identity occupies its trailing 8 bytes.
const TRACE_ID_BYTES: usize = 16;
/// `SPAN_KIND_INTERNAL`.
const SPAN_KIND_INTERNAL: u64 = 1;
/// `Status.code` `STATUS_CODE_ERROR`.
const STATUS_CODE_ERROR: u64 = 2;
/// The namespace a bare attribute key is written under.
const BUSBAR_PREFIX: &str = "busbar.";

/// `ResourceSpans.resource`: `Resource { attributes: [service.name = busbar] }`, key and length
/// included (every tag here is below 16, so each key is one byte).
const RESOURCE: [u8; 28] = *b"\x0a\x1a\x0a\x18\x0a\x0cservice.name\x12\x08\x0a\x06busbar";
/// `ScopeSpans.scope`: `InstrumentationScope { name: busbar }`, key and length included.
const SCOPE: [u8; 10] = *b"\x0a\x08\x0a\x06busbar";

/// The length of `value` as a protobuf varint (`prost::encoding::encoded_len_varint`).
#[inline]
fn varint_len(value: u64) -> usize {
    ((((value | 1).leading_zeros() ^ 63) * 9 + 73) / 64) as usize
}

#[inline]
fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A field key: every tag this sink writes is below 16, so the key is one byte.
#[inline]
fn key(out: &mut Vec<u8>, tag: u32, wire: u8) {
    debug_assert!(tag < 16);
    out.push(((tag as u8) << 3) | wire);
}

/// A length-delimited field of `len` payload bytes, key and length included.
#[inline]
fn field_len(len: usize) -> usize {
    1 + varint_len(len as u64) + len
}

/// A proto3 `string` field: omitted when empty.
#[inline]
fn str_len(s: &Text<'_>) -> usize {
    if s.is_empty() {
        0
    } else {
        field_len(s.len())
    }
}

#[inline]
fn put_str(out: &mut Vec<u8>, tag: u32, s: &Text<'_>) {
    if !s.is_empty() {
        key(out, tag, LEN);
        varint(out, s.len() as u64);
        s.write(out);
    }
}

/// A proto3 `fixed64` field: omitted when zero.
#[inline]
fn fixed64_len(value: u64) -> usize {
    if value == 0 {
        0
    } else {
        9
    }
}

#[inline]
fn put_fixed64(out: &mut Vec<u8>, tag: u32, value: u64) {
    if value != 0 {
        key(out, tag, FIXED64);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn name_len(attr: &Attr<'_>) -> usize {
    match (&attr.renamed, attr.dotted) {
        (Some(name), _) => name.len(),
        (None, true) => attr.key.len(),
        (None, false) => BUSBAR_PREFIX.len() + attr.key.len(),
    }
}

/// A `KeyValue`'s payload: its name (omitted when empty) and its `AnyValue`.
fn kv_len(attr: &Attr<'_>) -> usize {
    let name = name_len(attr);
    let name = if name == 0 { 0 } else { field_len(name) };
    name + field_len(any_len(&attr.value))
}

/// An `AnyValue`'s payload: its one `oneof` member, written even when it holds a default.
fn any_len(value: &Any<'_>) -> usize {
    match value {
        Any::Text(s) => field_len(s.len()),
        Any::Bool(_) => 2,
        Any::Int(i) => 1 + varint_len(*i as u64),
        Any::Double(_) => 9,
    }
}

fn write_any(out: &mut Vec<u8>, value: &Any<'_>) {
    match value {
        Any::Text(s) => {
            key(out, 1, LEN);
            varint(out, s.len() as u64);
            s.write(out);
        }
        Any::Bool(b) => {
            key(out, 2, VARINT);
            varint(out, u64::from(*b));
        }
        Any::Int(i) => {
            key(out, 3, VARINT);
            varint(out, *i as u64);
        }
        Any::Double(d) => {
            key(out, 4, FIXED64);
            out.extend_from_slice(&d.to_le_bytes());
        }
    }
}

fn status_len(status: &Status<'_>) -> usize {
    if status.error {
        str_len(&status.message) + 2
    } else {
        0
    }
}

// --- naming -------------------------------------------------------------------------------------

/// Above this many attributes the quadratic collision probe gives way to the set the `Value`
/// path uses.
const PROBE_LIMIT: usize = 32;

/// Names `attrs` as [`crate::proto`]'s `key_values` names them: a bare key goes under `busbar.`,
/// and one whose `busbar.<key>` is already taken (by a namespaced key of the list, or by the same
/// bare key earlier in it) is reversibly renamed `busbar.original.<hex>`.
fn name(attrs: &mut [Attr<'_>]) {
    if attrs.len() <= PROBE_LIMIT && !collides(attrs) {
        return;
    }
    let mut occupied: std::collections::BTreeSet<String> = attrs
        .iter()
        .filter(|a| a.dotted)
        .map(|a| a.key.to_string())
        .collect();
    for attr in attrs {
        let mut name = if attr.dotted {
            attr.key.to_string()
        } else {
            format!("{BUSBAR_PREFIX}{}", attr.key)
        };
        if !attr.dotted && occupied.contains(&name) {
            let encoded: String = attr
                .key
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            name = format!("busbar.original.{encoded}");
            while occupied.contains(&name) {
                name.push_str(".original");
            }
            attr.renamed = Some(name.clone().into_boxed_str());
        }
        occupied.insert(name);
    }
}

/// Whether any bare key's `busbar.<key>` is taken: by a namespaced key anywhere in the list, or by
/// the same bare key earlier in it. (A renamed key starts `busbar.original.`, which no bare key's
/// name can, so no other collision is possible.)
fn collides(attrs: &[Attr<'_>]) -> bool {
    // Usually no namespaced key is under `busbar.` at all, and only the bare keys are compared.
    let busbar = attrs
        .iter()
        .any(|a| a.dotted && a.key.starts_with(BUSBAR_PREFIX));
    attrs.iter().enumerate().any(|(i, attr)| {
        !attr.dotted
            && (attrs[..i]
                .iter()
                .any(|other| !other.dotted && other.key == attr.key)
                || busbar
                    && attrs.iter().any(|other| {
                        other.dotted
                            && other
                                .key
                                .strip_prefix(BUSBAR_PREFIX)
                                .is_some_and(|rest| rest == attr.key)
                    }))
    })
}

// --- reading --------------------------------------------------------------------------------------

/// The lists a span's attributes and events are appended to.
struct Lists<'b, 'a> {
    attrs: &'b mut Vec<Attr<'a>>,
    events: &'b mut Vec<Event<'a>>,
}

impl<'a> Lists<'_, 'a> {
    fn reborrow(&mut self) -> Lists<'_, 'a> {
        Lists {
            attrs: self.attrs,
            events: self.events,
        }
    }
}

/// An object key: which field it names, and whether it is one of serde_json's private tokens
/// (special only as an object's first key).
struct Key<F> {
    field: F,
    token: Option<Token>,
}

#[derive(Clone, Copy)]
enum Token {
    Number,
    Raw,
}

struct KeySeed<F>(fn(&str) -> F);

impl<'de, F> DeserializeSeed<'de> for KeySeed<F> {
    type Value = Key<F>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Key<F>, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de, F> Visitor<'de> for KeySeed<F> {
    type Value = Key<F>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string key")
    }
    fn visit_str<E: de::Error>(self, s: &str) -> Result<Key<F>, E> {
        let token = match s {
            NUMBER_TOKEN => Some(Token::Number),
            RAW_TOKEN => Some(Token::Raw),
            _ => None,
        };
        Ok(Key {
            field: (self.0)(s),
            token,
        })
    }
}

/// The first key of an object as the `Value` parse classifies it.
enum First<F> {
    /// `{}`.
    Empty,
    /// An arbitrary-precision number (the token key and its lexeme consumed and checked): not an
    /// object.
    Number,
    /// An object whose first key names `F`.
    Field(F),
}

fn first<'de, A: MapAccess<'de>, F>(
    ctx: &Ctx,
    map: &mut A,
    fields: fn(&str) -> F,
) -> Result<First<F>, A::Error> {
    let Some(first) = map.next_key_seed(KeySeed(fields))? else {
        return Ok(First::Empty);
    };
    match first.token {
        Some(Token::Number) => {
            map.next_value_seed(NumberSeed)?;
            Ok(First::Number)
        }
        Some(Token::Raw) => Err(ctx.fallback()),
        _ => Ok(First::Field(first.field)),
    }
}

/// Walks an object's members, `each` reading the value of every key (the first one included).
/// `Ok(false)` when the "object" is an arbitrary-precision number instead.
fn members<'de, A: MapAccess<'de>, F>(
    ctx: &Ctx,
    mut map: A,
    fields: fn(&str) -> F,
    mut each: impl FnMut(F, &mut A) -> Result<(), A::Error>,
) -> Result<bool, A::Error> {
    match first(ctx, &mut map, fields)? {
        First::Empty => return Ok(true),
        First::Number => return Ok(false),
        First::Field(field) => each(field, &mut map)?,
    }
    while let Some(key) = map.next_key_seed(KeySeed(fields))? {
        each(key.field, &mut map)?;
    }
    Ok(true)
}

/// The lexeme of an arbitrary-precision number, as serde_json's `NumberFromString` reads it.
struct NumberSeed;

impl<'de> DeserializeSeed<'de> for NumberSeed {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for NumberSeed {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("string containing a number")
    }
    fn visit_str<E: de::Error>(self, s: &str) -> Result<(), E> {
        s.parse::<Number>().map(drop).map_err(E::custom)
    }
}

/// Generates the visitor methods of a seed that reads an object into `$ty`: any other value, as
/// the `Value` parse would accept it, reads as `$other` (an array checked through [`Skip`]), and an
/// object goes to the seed's own `map` method.
macro_rules! object_visitor {
    ($ty:ty, other: $other:expr) => {
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_unit<E: de::Error>(self) -> Result<$ty, E> {
            Ok($other)
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<$ty, E> {
            Ok($other)
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<$ty, E> {
            Ok($other)
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<$ty, E> {
            Ok($other)
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<$ty, E> {
            Ok($other)
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<$ty, E> {
            Ok($other)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<$ty, A::Error> {
            Skip(self.ctx()).visit_seq(seq)?;
            Ok($other)
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<$ty, A::Error> {
            self.map(map)
        }
    };
}

/// Reads any value only to check it as the `Value` parse checks it, keeping nothing.
#[derive(Clone, Copy)]
struct Skip<'c>(&'c Ctx);

impl<'de> DeserializeSeed<'de> for Skip<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Skip<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(self)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        members(self.0, map, |_| (), |(), map| map.next_value_seed(self)).map(|_| ())
    }
}

/// A string member (`Value::as_str`); any other scalar reads as absent ([`scalar`]).
struct StrSeed<'c>(&'c Ctx);

impl<'de> DeserializeSeed<'de> for StrSeed<'_> {
    type Value = Option<Text<'de>>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        Ok(match scalar(self.0, d)? {
            Scalar::Text(text) => Some(text),
            _ => None,
        })
    }
}

/// A trace or span id member: 16 hex digits, not all zero, as its 8 big-endian bytes; anything
/// else reads as absent.
struct IdSeed<'c>(&'c Ctx);

impl<'de> DeserializeSeed<'de> for IdSeed<'_> {
    type Value = Option<[u8; 8]>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        Ok(match scalar(self.0, d)? {
            Scalar::Text(text) => proto::id_of(&text.to_cow()),
            _ => None,
        })
    }
}

/// A scalar member read as its raw JSON text: borrowed, and checked as serde_json checks a value
/// it skips (its grammar and UTF-8). A string with an escape is decoded (its surrogates checked) as
/// the `Value` parse decodes it; an array or object takes the line to the `Value` path.
enum Scalar<'a> {
    Null,
    Bool(bool),
    /// A number's lexeme, exactly as the line writes it.
    Number(&'a str),
    Text(Text<'a>),
}

fn scalar<'de, D: de::Deserializer<'de>>(ctx: &Ctx, d: D) -> Result<Scalar<'de>, D::Error> {
    let raw = <&'de RawValue as serde::Deserialize>::deserialize(d)?.get();
    Ok(match raw.as_bytes().first() {
        Some(b'n') => Scalar::Null,
        Some(b't') => Scalar::Bool(true),
        Some(b'f') => Scalar::Bool(false),
        Some(b'"') => {
            let body = &raw[1..raw.len() - 1];
            Scalar::Text(if memchr::memchr(b'\\', body.as_bytes()).is_none() {
                Text::plain(body)
            } else {
                Text::escaped(body).ok_or_else(|| de::Error::custom("lone surrogate"))?
            })
        }
        Some(b'[' | b'{') => return Err(ctx.fallback()),
        _ => Scalar::Number(raw),
    })
}

/// A JSON string's text as the request carries it: its body borrowed from the line, any escapes
/// decoded only as it is written (or when a key or id needs it as `str`).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Text<'a> {
    body: &'a str,
    /// The decoded length.
    len: usize,
    escaped: bool,
}

impl<'a> Text<'a> {
    const EMPTY: Text<'static> = Text::plain("");

    const fn plain(body: &'a str) -> Self {
        Self {
            body,
            len: body.len(),
            escaped: false,
        }
    }

    /// A body holding an escape: `None` when serde_json's string parse refuses it ([`decode`]).
    fn escaped(body: &'a str) -> Option<Self> {
        let mut len = 0;
        decode(body, |part| len += part.len())?;
        Some(Self {
            body,
            len,
            escaped: true,
        })
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn write(&self, out: &mut Vec<u8>) {
        if self.escaped {
            let _ = decode(self.body, |part| out.extend_from_slice(part.as_bytes()));
        } else {
            out.extend_from_slice(self.body.as_bytes());
        }
    }

    fn to_cow(self) -> Cow<'a, str> {
        if self.escaped {
            let mut text = String::with_capacity(self.len);
            let _ = decode(self.body, |part| text.push_str(part));
            Cow::Owned(text)
        } else {
            Cow::Borrowed(self.body)
        }
    }
}

/// The body of a JSON string decoded as serde_json's string parse decodes it, each run of plain
/// text and each decoded escape handed to `push` in order: `None` for the surrogates it refuses (a
/// trailing one alone, or a leading one not followed by a `\\u` trailing one). Every escape is
/// already known well formed (serde_json checked the value as it skipped it: a known letter, or
/// `u` and four hex digits).
fn decode(text: &str, mut push: impl FnMut(&str)) -> Option<()> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(skip) = memchr::memchr(b'\\', &bytes[at..]) {
        push(&text[at..at + skip]);
        at += skip + 1;
        let escape = *bytes.get(at)?;
        at += 1;
        let ch = match escape {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let n = hex4(bytes.get(at..at + 4)?)?;
                at += 4;
                match n {
                    0xDC00..=0xDFFF => return None,
                    0xD800..=0xDBFF => {
                        if bytes.get(at..at + 2)? != b"\\u" {
                            return None;
                        }
                        let low = hex4(bytes.get(at + 2..at + 6)?)?;
                        at += 6;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        char::from_u32((((n - 0xD800) << 10) | (low - 0xDC00)) + 0x1_0000)?
                    }
                    n => char::from_u32(n)?,
                }
            }
            _ => return None,
        };
        push(ch.encode_utf8(&mut [0; 4]));
    }
    push(&text[at..]);
    Some(())
}

/// Four hex digits as their value.
fn hex4(digits: &[u8]) -> Option<u32> {
    digits
        .iter()
        .try_fold(0u32, |n, d| Some((n << 4) | char::from(*d).to_digit(16)?))
}

/// An unsigned integer member (`Value::as_u64`); any other value reads as absent.
struct U64Seed<'c>(&'c Ctx);

impl<'de> DeserializeSeed<'de> for U64Seed<'_> {
    type Value = Option<u64>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        Ok(match scalar(self.0, d)? {
            Scalar::Number(lexeme) => lexeme.parse().ok(),
            _ => None,
        })
    }
}

/// Any attribute value as its `AnyValue` member ([`crate::proto`]'s `any_value`); a null `None`.
struct AnySeed<'c>(&'c Ctx);

impl<'de> DeserializeSeed<'de> for AnySeed<'_> {
    type Value = Option<Any<'de>>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        Ok(match scalar(self.0, d)? {
            Scalar::Null => None,
            Scalar::Bool(b) => Some(Any::Bool(b)),
            Scalar::Text(text) => Some(Any::Text(text)),
            Scalar::Number(lexeme) => Some(number(lexeme)),
        })
    }
}

/// A number's `AnyValue` member, from its lexeme as the `Value` parse's arbitrary-precision
/// `Number` reads it: an `int_value` when it is an `i64` (`-0` included), a `u64` past `i64::MAX`
/// its decimal digits, any other its `double_value` (a non-finite one `0`).
fn number(lexeme: &str) -> Any<'_> {
    if let Ok(i) = lexeme.parse::<i64>() {
        Any::Int(i)
    } else if lexeme.parse::<u64>().is_ok() {
        Any::Text(Text::plain(lexeme))
    } else {
        Any::Double(
            lexeme
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .unwrap_or_default(),
        )
    }
}

/// A list of `{key, value}` attributes, appended to the batch's attributes: each with a string key
/// and a non-null value, in order, then named ([`name`]). Not an array: no attributes.
struct AttrsSeed<'c, 'b, 'a> {
    ctx: &'c Ctx,
    attrs: &'b mut Vec<Attr<'a>>,
}

impl<'de> DeserializeSeed<'de> for AttrsSeed<'_, '_, 'de> {
    type Value = Range<usize>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Range<usize>, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> AttrsSeed<'_, '_, 'de> {
    fn map<A: MapAccess<'de>>(self, map: A) -> Result<Range<usize>, A::Error> {
        Skip(self.ctx).visit_map(map)?;
        let at = self.attrs.len();
        Ok(at..at)
    }
    fn empty(&self) -> Range<usize> {
        let at = self.attrs.len();
        at..at
    }
}

impl<'de> Visitor<'de> for AttrsSeed<'_, '_, 'de> {
    type Value = Range<usize>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Range<usize>, A::Error> {
        let start = self.attrs.len();
        while let Some(kv) = seq.next_element_seed(KvSeed(self.ctx))? {
            if let Some(attr) = kv {
                self.attrs.push(attr);
            }
        }
        name(&mut self.attrs[start..]);
        Ok(start..self.attrs.len())
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Range<usize>, A::Error> {
        self.map(map)
    }
}

/// One `{key, value}` item: an attribute when its key is a string and its value is not null.
struct KvSeed<'c>(&'c Ctx);

#[derive(Clone, Copy)]
enum KvField {
    Key,
    Value,
    Other,
}

impl<'de> DeserializeSeed<'de> for KvSeed<'_> {
    type Value = Option<Attr<'de>>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> KvSeed<'_> {
    fn map<A: MapAccess<'de>>(self, map: A) -> Result<Option<Attr<'de>>, A::Error> {
        let ctx = self.0;
        let (mut key, mut value) = (None, None);
        let fields = |s: &str| match s {
            span_record::KEY => KvField::Key,
            span_record::VALUE => KvField::Value,
            _ => KvField::Other,
        };
        let object = members(ctx, map, fields, |field, map| {
            match field {
                KvField::Key => key = map.next_value_seed(StrSeed(ctx))?.map(Text::to_cow),
                KvField::Value => value = map.next_value_seed(AnySeed(ctx))?,
                KvField::Other => map.next_value_seed(Skip(ctx))?,
            }
            Ok(())
        })?;
        Ok(match (object, key, value) {
            (true, Some(key), Some(value)) => Some(Attr {
                dotted: key.contains('.'),
                key,
                renamed: None,
                value,
            }),
            _ => None,
        })
    }
    fn ctx(&self) -> &Ctx {
        self.0
    }
}

impl<'de> Visitor<'de> for KvSeed<'_> {
    type Value = Option<Attr<'de>>;
    object_visitor!(Option<Attr<'de>>, other: None);
}

/// A list of events, appended to the batch's events (an item that is no object is an event with
/// no time, name or attributes). Not an array: no events.
struct EventsSeed<'c, 'b, 'a> {
    ctx: &'c Ctx,
    lists: Lists<'b, 'a>,
}

impl<'de> DeserializeSeed<'de> for EventsSeed<'_, '_, 'de> {
    type Value = Range<usize>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Range<usize>, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> EventsSeed<'_, '_, 'de> {
    fn map<A: MapAccess<'de>>(self, map: A) -> Result<Range<usize>, A::Error> {
        Skip(self.ctx).visit_map(map)?;
        Ok(self.empty())
    }
    fn empty(&self) -> Range<usize> {
        let at = self.lists.events.len();
        at..at
    }
}

impl<'de> Visitor<'de> for EventsSeed<'_, '_, 'de> {
    type Value = Range<usize>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Range<usize>, E> {
        Ok(self.empty())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Range<usize>, A::Error> {
        let ctx = self.ctx;
        let lists = self.lists;
        let start = lists.events.len();
        while let Some(event) = seq.next_element_seed(EventSeed {
            ctx,
            attrs: &mut *lists.attrs,
        })? {
            lists.events.push(event);
        }
        Ok(start..lists.events.len())
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Range<usize>, A::Error> {
        self.map(map)
    }
}

/// One event: its `time_ns`, `name` and `attributes`, each absent read as its default.
struct EventSeed<'c, 'b, 'a> {
    ctx: &'c Ctx,
    attrs: &'b mut Vec<Attr<'a>>,
}

#[derive(Clone, Copy)]
enum EventField {
    Time,
    Name,
    Attributes,
    Other,
}

impl<'de> DeserializeSeed<'de> for EventSeed<'_, '_, 'de> {
    type Value = Event<'de>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Event<'de>, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> EventSeed<'_, '_, 'de> {
    fn empty(&self) -> Event<'de> {
        let at = self.attrs.len();
        Event {
            time: 0,
            name: Text::EMPTY,
            attrs: at..at,
        }
    }
    fn map<A: MapAccess<'de>>(self, map: A) -> Result<Event<'de>, A::Error> {
        let ctx = self.ctx;
        let attrs = self.attrs;
        let at = attrs.len();
        let (mut time, mut name, mut list) = (None, None, at..at);
        let fields = |s: &str| match s {
            span_record::TIME_NS => EventField::Time,
            s if s == ExportField::Name.as_token() => EventField::Name,
            span_record::ATTRIBUTES => EventField::Attributes,
            _ => EventField::Other,
        };
        let object = members(ctx, map, fields, |field, map| {
            match field {
                EventField::Time => time = map.next_value_seed(U64Seed(ctx))?,
                EventField::Name => name = map.next_value_seed(StrSeed(ctx))?,
                EventField::Attributes => {
                    list = map.next_value_seed(AttrsSeed {
                        ctx,
                        attrs: &mut *attrs,
                    })?;
                }
                EventField::Other => map.next_value_seed(Skip(ctx))?,
            }
            Ok(())
        })?;
        if !object {
            return Ok(Event {
                time: 0,
                name: Text::EMPTY,
                attrs: at..at,
            });
        }
        Ok(Event {
            time: time.unwrap_or_default(),
            name: name.unwrap_or(Text::EMPTY),
            attrs: list,
        })
    }
}

impl<'de> Visitor<'de> for EventSeed<'_, '_, 'de> {
    type Value = Event<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Event<'de>, E> {
        Ok(self.empty())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Event<'de>, E> {
        Ok(self.empty())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Event<'de>, E> {
        Ok(self.empty())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Event<'de>, E> {
        Ok(self.empty())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Event<'de>, E> {
        Ok(self.empty())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Event<'de>, E> {
        Ok(self.empty())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Event<'de>, A::Error> {
        Skip(self.ctx).visit_seq(seq)?;
        Ok(self.empty())
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Event<'de>, A::Error> {
        self.map(map)
    }
}

/// A full span record's `status`: an error (`code` the string `error`) with its `message`, else
/// the empty status.
struct StatusSeed<'c>(&'c Ctx);

#[derive(Clone, Copy)]
enum StatusField {
    Code,
    Message,
    Other,
}

impl<'de> DeserializeSeed<'de> for StatusSeed<'_> {
    type Value = Status<'de>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Status<'de>, D::Error> {
        d.deserialize_any(self)
    }
}

const UNSET: Status<'static> = Status {
    error: false,
    message: Text::EMPTY,
};

impl<'de> StatusSeed<'_> {
    fn map<A: MapAccess<'de>>(self, map: A) -> Result<Status<'de>, A::Error> {
        let ctx = self.0;
        let (mut code, mut message) = (None, None);
        let fields = |s: &str| match s {
            span_record::CODE => StatusField::Code,
            span_record::MESSAGE => StatusField::Message,
            _ => StatusField::Other,
        };
        let object = members(ctx, map, fields, |field, map| {
            match field {
                StatusField::Code => code = map.next_value_seed(StrSeed(ctx))?,
                StatusField::Message => message = map.next_value_seed(StrSeed(ctx))?,
                StatusField::Other => map.next_value_seed(Skip(ctx))?,
            }
            Ok(())
        })?;
        let error = object && code.is_some_and(|code| code.to_cow() == span_record::ERROR);
        Ok(if error {
            Status {
                error,
                message: message.unwrap_or(Text::EMPTY),
            }
        } else {
            UNSET
        })
    }
    fn ctx(&self) -> &Ctx {
        self.0
    }
}

impl<'de> Visitor<'de> for StatusSeed<'_> {
    type Value = Status<'de>;
    object_visitor!(Status<'de>, other: UNSET);
}

/// A full span record (the `span` member): `Some(its span, if it has a usable identity)` when it
/// is an object, `None` when it is any other value (the projected fields then apply).
struct SpanSeed<'c, 'b, 'a> {
    ctx: &'c Ctx,
    lists: Lists<'b, 'a>,
}

#[derive(Clone, Copy)]
enum SpanField {
    TraceId,
    SpanId,
    Parent,
    Name,
    Start,
    End,
    Attributes,
    Events,
    Status,
    Other,
}

fn span_field(s: &str) -> SpanField {
    match s {
        s if s == ExportField::TraceId.as_token() => SpanField::TraceId,
        s if s == ExportField::SpanId.as_token() => SpanField::SpanId,
        s if s == ExportField::ParentSpanId.as_token() => SpanField::Parent,
        s if s == ExportField::Name.as_token() => SpanField::Name,
        span_record::START_NS => SpanField::Start,
        span_record::END_NS => SpanField::End,
        span_record::ATTRIBUTES => SpanField::Attributes,
        span_record::EVENTS => SpanField::Events,
        span_record::STATUS => SpanField::Status,
        _ => SpanField::Other,
    }
}

impl<'de> DeserializeSeed<'de> for SpanSeed<'_, '_, 'de> {
    type Value = Option<Option<SpanView<'de>>>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> SpanSeed<'_, '_, 'de> {
    fn map<A: MapAccess<'de>>(mut self, map: A) -> Result<Option<Option<SpanView<'de>>>, A::Error> {
        let ctx = self.ctx;
        let at = (self.lists.attrs.len(), self.lists.events.len());
        let (mut trace, mut span, mut parent, mut name, mut start, mut end) =
            (None, None, None, None, None, None);
        let (mut attrs, mut events, mut status) = (at.0..at.0, at.1..at.1, UNSET);
        let mut lists = self.lists.reborrow();
        let object = members(ctx, map, span_field, |field, map| {
            match field {
                SpanField::TraceId => trace = map.next_value_seed(IdSeed(ctx))?,
                SpanField::SpanId => span = map.next_value_seed(IdSeed(ctx))?,
                SpanField::Parent => parent = map.next_value_seed(IdSeed(ctx))?,
                SpanField::Name => name = map.next_value_seed(StrSeed(ctx))?,
                SpanField::Start => start = map.next_value_seed(U64Seed(ctx))?,
                SpanField::End => end = map.next_value_seed(U64Seed(ctx))?,
                SpanField::Attributes => {
                    attrs = map.next_value_seed(AttrsSeed {
                        ctx,
                        attrs: &mut *lists.attrs,
                    })?;
                }
                SpanField::Events => {
                    events = map.next_value_seed(EventsSeed {
                        ctx,
                        lists: lists.reborrow(),
                    })?;
                }
                SpanField::Status => status = map.next_value_seed(StatusSeed(ctx))?,
                SpanField::Other => map.next_value_seed(Skip(ctx))?,
            }
            Ok(())
        })?;
        if !object {
            return Ok(None);
        }
        Ok(Some(match (trace, span) {
            (Some(trace), Some(span)) => Some(SpanView {
                trace,
                span,
                parent,
                name: name.unwrap_or(Text::EMPTY),
                start: start.unwrap_or_default(),
                end: end.unwrap_or_default(),
                attrs,
                events,
                status: Some(status),
            }),
            _ => None,
        }))
    }
    fn ctx(&self) -> &Ctx {
        self.ctx
    }
}

impl<'de> Visitor<'de> for SpanSeed<'_, '_, 'de> {
    type Value = Option<Option<SpanView<'de>>>;
    object_visitor!(Option<Option<SpanView<'de>>>, other: None);
}

/// One `traces` line: the span its `span` member states when that is an object, else the span its
/// projected fields state; `None` when the one that applies has no usable identity (or the line is
/// no object).
struct RecordSeed<'c, 'b, 'a> {
    ctx: &'c Ctx,
    lists: Lists<'b, 'a>,
}

#[derive(Clone, Copy)]
enum RecordField {
    TraceId,
    SpanId,
    Parent,
    Name,
    Start,
    Duration,
    Attribute(usize),
    Span,
    Other,
}

fn record_field(s: &str) -> RecordField {
    if s == SPAN_MEMBER {
        return RecordField::Span;
    }
    if let Some(i) = ATTRIBUTES.iter().position(|a| *a == s) {
        return RecordField::Attribute(i);
    }
    match s {
        s if s == ExportField::TraceId.as_token() => RecordField::TraceId,
        s if s == ExportField::SpanId.as_token() => RecordField::SpanId,
        s if s == ExportField::ParentSpanId.as_token() => RecordField::Parent,
        s if s == ExportField::Name.as_token() => RecordField::Name,
        s if s == ExportField::Start.as_token() => RecordField::Start,
        s if s == ExportField::DurationUs.as_token() => RecordField::Duration,
        _ => RecordField::Other,
    }
}

impl<'de> DeserializeSeed<'de> for RecordSeed<'_, '_, 'de> {
    type Value = Option<SpanView<'de>>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> RecordSeed<'_, '_, 'de> {
    fn map<A: MapAccess<'de>>(mut self, map: A) -> Result<Option<SpanView<'de>>, A::Error> {
        let ctx = self.ctx;
        let (mut trace, mut span, mut parent, mut name, mut start, mut duration) =
            (None, None, None, None, None, None);
        let mut projected: [Option<Any<'de>>; 6] = Default::default();
        let mut full: Option<Option<SpanView<'de>>> = None;
        let mut lists = self.lists.reborrow();
        let object = members(ctx, map, record_field, |field, map| {
            match field {
                // Kept as text: decoded only if the projected fields apply (no `span` object).
                RecordField::TraceId => trace = map.next_value_seed(StrSeed(ctx))?,
                RecordField::SpanId => span = map.next_value_seed(StrSeed(ctx))?,
                RecordField::Parent => parent = map.next_value_seed(StrSeed(ctx))?,
                RecordField::Name => name = map.next_value_seed(StrSeed(ctx))?,
                RecordField::Start => start = map.next_value_seed(U64Seed(ctx))?,
                RecordField::Duration => duration = map.next_value_seed(U64Seed(ctx))?,
                RecordField::Attribute(i) => projected[i] = map.next_value_seed(AnySeed(ctx))?,
                RecordField::Span => {
                    full = map.next_value_seed(SpanSeed {
                        ctx,
                        lists: lists.reborrow(),
                    })?;
                }
                RecordField::Other => map.next_value_seed(Skip(ctx))?,
            }
            Ok(())
        })?;
        if !object {
            return Ok(None);
        }
        if let Some(full) = full {
            return Ok(full);
        }
        let id = |text: Option<Text<'de>>| text.and_then(|text| proto::id_of(&text.to_cow()));
        let parent = id(parent);
        let (Some(trace), Some(span)) = (id(trace), id(span)) else {
            return Ok(None);
        };
        let start_ns = start
            .unwrap_or_default()
            .saturating_mul(NANOS_PER_MICROSECOND);
        let end_ns = start_ns.saturating_add(
            duration
                .unwrap_or_default()
                .saturating_mul(NANOS_PER_MICROSECOND),
        );
        let at = lists.attrs.len();
        for (key, value) in ATTRIBUTES.iter().zip(projected) {
            if let Some(value) = value {
                lists.attrs.push(Attr {
                    key: Cow::Borrowed(key),
                    dotted: key.contains('.'),
                    renamed: None,
                    value,
                });
            }
        }
        Ok(Some(SpanView {
            trace,
            span,
            parent,
            name: name.unwrap_or(Text::EMPTY),
            start: start_ns,
            end: end_ns,
            attrs: at..lists.attrs.len(),
            events: lists.events.len()..lists.events.len(),
            status: None,
        }))
    }
    fn ctx(&self) -> &Ctx {
        self.ctx
    }
}

impl<'de> Visitor<'de> for RecordSeed<'_, '_, 'de> {
    type Value = Option<SpanView<'de>>;
    object_visitor!(Option<SpanView<'de>>, other: None);
}

#[cfg(test)]
#[path = "tests/record_tests.rs"]
mod tests;
