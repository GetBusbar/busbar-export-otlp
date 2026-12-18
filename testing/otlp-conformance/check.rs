// SPDX-License-Identifier: Apache-2.0
//! The 'intact' half of the OTLP conformance suite. Ordinary regression tests run in the
//! library test target; the executable checker shares this independent oracle.
//!
//!   compare  <fixture.jsonl> <traces.json>     every fixture span arrived intact
//!   bites    <fixture.jsonl> <traces.json>     the comparison catches planted damage
//!   tally    <fixture.jsonl> <traces.json>     print "<passed> <total>": the report.json counts
//!   control  <dir> <service> <signal> <min>    telemetrygen data arrived well-formed
//!   count    <traces.json>                     print the number of spans the collector wrote
//!   want     <fixture.jsonl>                   print the number of spans the fixture must deliver
//!   artifact <build.jsonl> <name>              print the executable cargo built for target <name>
//!
//! `<traces.json>` is the collector file exporter's output: one OTLP/JSON request per line. The
//! expected spans are derived here from the fixture, independently of the sink's encoder, from the
//! rules in export-otlp/src/proto.rs's header (the documented mapping); then both sides are reduced
//! to one canonical form and compared exactly.
//!
//! Verdict lines are `FAIL: ...` per problem, or `ok: ...`. A problem or an unreadable
//! collector output fails the check.

use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

/// A canonical OTLP AnyValue.
#[derive(Debug, Clone, PartialEq)]
enum Any {
    Empty,
    Str(String),
    Int(i64),
    Bool(bool),
    Double(f64),
    /// NaN compares equal to another NaN in the oracle.
    NaN,
    Array(Vec<Any>),
    /// A kind the checker does not model: its name and raw value.
    Other(String, Value),
}

type Attrs = Vec<(String, Any)>;
type Received = Vec<(Attrs, String, Span)>;

#[derive(Debug, Clone, PartialEq)]
struct Event {
    time: u64,
    name: String,
    attrs: Attrs,
    dropped_attrs: u64,
}

/// A span in canonical form, on either side of the comparison.
#[derive(Debug, Clone, PartialEq)]
struct Span {
    trace: String,
    span: String,
    parent: String,
    name: String,
    kind: i128,
    start: u64,
    end: u64,
    attrs: Attrs,
    dropped_attrs: u64,
    events: Vec<Event>,
    dropped_events: u64,
    status: (i128, String),
}

type Failure = String;

fn is_integer_text(text: &str) -> bool {
    !text.contains(['.', 'e', 'E'])
}

/// A JSON number as the integer it is written as, or `None` for a float.
fn int_of(n: &serde_json::Number) -> Option<i128> {
    let text = n.to_string();
    if is_integer_text(&text) {
        text.parse().ok()
    } else {
        None
    }
}

/// A fixture JSON value as the canonical OTLP AnyValue.
fn val(v: &Value) -> Any {
    match v {
        Value::Null => Any::Empty,
        Value::Bool(b) => Any::Bool(*b),
        Value::String(s) => Any::Str(s.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Any::Int(i)
            } else if let Some(u) = n.as_u64() {
                Any::Str(u.to_string())
            } else {
                Any::Double(n.as_f64().expect("finite fixture number"))
            }
        }
        Value::Array(a) => Any::Array(a.iter().map(val).collect()),
        Value::Object(m) if m.len() == 1 => match m.get("$busbar_f64").and_then(Value::as_str) {
            Some("NaN") => Any::NaN,
            Some("inf") => Any::Double(f64::INFINITY),
            Some("-inf") => Any::Double(f64::NEG_INFINITY),
            _ => Any::Str(object_json(v)),
        },
        Value::Object(_) => Any::Str(object_json(v)),
    }
}

fn fixture_numbers_are_finite(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_f64().is_some(),
        Value::Array(items) => items.iter().all(fixture_numbers_are_finite),
        Value::Object(fields) => fields.values().all(fixture_numbers_are_finite),
        _ => true,
    }
}

/// Nested numbers preserve the old oracle's float spelling for decimal and exponent
/// lexemes, including integral floats and two-digit negative exponents. Integers
/// outside the i64/u64 range follow the exporter's binary64 fallback.
fn object_json(value: &Value) -> String {
    match value {
        Value::Number(n) if n.as_i64().is_none() && n.as_u64().is_none() => {
            let text = n.to_string();
            if is_integer_text(&text) {
                // Out-of-range integers become binary64. Both JSON serializers use zmij
                // for the decimal spelling of these finite floats.
                let f = n.as_f64().expect("finite fixture number");
                return serde_json::to_string(&f).expect("JSON floating-point number");
            }
            let f: f64 = text.parse().expect("JSON floating-point number");
            if !f.is_finite() {
                return if f.is_sign_negative() {
                    "-Infinity"
                } else {
                    "Infinity"
                }
                .into();
            }
            if f == 0.0 {
                return if f.is_sign_negative() { "-0.0" } else { "0.0" }.into();
            }
            let decimal = f.abs().to_string();
            let point = decimal.find('.').unwrap_or(decimal.len());
            let digits: String = decimal.chars().filter(|&c| c != '.').collect();
            let leading = digits.bytes().take_while(|&b| b == b'0').count();
            let exponent = point as i32 - leading as i32 - 1;
            if !(-4..16).contains(&exponent) {
                let significant = digits[leading..].trim_end_matches('0');
                let mut out = if f.is_sign_negative() { "-" } else { "" }.to_string();
                out.push_str(&significant[..1]);
                if significant.len() > 1 {
                    out.push('.');
                    out.push_str(&significant[1..]);
                }
                let _ = write!(out, "e{exponent:+03}");
                out
            } else {
                let mut out = f.to_string();
                if !out.contains('.') {
                    out.push_str(".0");
                }
                out
            }
        }
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).expect("JSON key"),
                        object_json(v)
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(object_json).collect::<Vec<_>>().join(",")
        ),
        other => other.to_string(),
    }
}

/// A 16-hex-digit, non-zero id, lowercased.
fn sid(x: Option<&Value>) -> Option<String> {
    let s = x?.as_str()?;
    let hex = s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit());
    (hex && s.bytes().any(|b| b != b'0')).then(|| s.to_ascii_lowercase())
}

/// The documented naming rule: qualified keys stay unchanged; bare Busbar fields receive the
/// busbar namespace. A collision preserves both. A repeated qualified key is its last copy.
fn kvs(list: Option<&Value>) -> (Attrs, u64) {
    const MAX_ORIGINAL_SUFFIXES: usize = 16;
    let items = list
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut eligible = Vec::new();
    for kv in items {
        if let (Some(key), Some(value)) = (kv.get("key").and_then(Value::as_str), kv.get("value")) {
            if !value.is_null() {
                eligible.push((key.to_string(), val(value)));
            }
        }
    }
    let mut occupied: HashSet<String> = eligible
        .iter()
        .filter(|(name, _)| name.contains('.'))
        .map(|(name, _)| name.clone())
        .collect();
    let mut out = Vec::new();
    for (at, (key, value)) in eligible.iter().cloned().enumerate() {
        if key.contains('.') && eligible[at + 1..].iter().any(|(later, _)| *later == key) {
            continue;
        }
        let mut name = if key.contains('.') {
            key.clone()
        } else {
            format!("busbar.{key}")
        };
        if !key.contains('.') && occupied.contains(&name) {
            name = format!("busbar.original.{}", hex(key.as_bytes()));
            for _ in 0..MAX_ORIGINAL_SUFFIXES {
                if !occupied.contains(&name) {
                    break;
                }
                name.push_str(".original");
            }
            if occupied.contains(&name) {
                continue;
            }
        }
        occupied.insert(name.clone());
        out.push((name, value));
    }
    let dropped = (items.len() - out.len()) as u64;
    (out, dropped)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A host timestamp or duration, defaulting to zero unless the fixture supplies an unsigned integer.
fn fixture_u64(v: Option<&Value>) -> u64 {
    v.and_then(Value::as_u64).unwrap_or_default()
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}

const OWN: [&str; 7] = [
    "trace_id",
    "span_id",
    "parent_span_id",
    "name",
    "start",
    "duration_us",
    "span",
];

/// The members of a JSON-object line in the order the file writes them (`serde_json`'s map sorts
/// them); `None` for anything that is not one object.
fn ordered(line: &str) -> Option<Vec<(String, Value)>> {
    struct Members(Vec<(String, Value)>);
    impl<'de> serde::Deserialize<'de> for Members {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visit;
            impl<'de> serde::de::Visitor<'de> for Visit {
                type Value = Members;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a JSON object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Members, A::Error> {
                    let mut out = Vec::new();
                    while let Some(entry) = map.next_entry::<String, Value>()? {
                        out.push(entry);
                    }
                    Ok(Members(out))
                }
            }
            d.deserialize_map(Visit)
        }
    }
    serde_json::from_str::<Members>(line).ok().map(|m| m.0)
}

/// serde_json normalizes exponents (1e400 becomes 1e+400). On a validated line with
/// overflow, preserve the original number tokens before building the fixture's values.
fn quote_overflows(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(|c: char| c == '"' || c == '-' || c.is_ascii_digit()) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // Consume a whole token so digits inside strings, including escaped quotes, stay intact.
        let mut tokens =
            serde_json::Deserializer::from_str(rest).into_iter::<serde::de::IgnoredAny>();
        tokens.next().expect("token").expect("validated fixture");
        let (token, tail) = rest.split_at(tokens.byte_offset());
        if token.parse::<f64>().is_ok_and(|f| !f.is_finite()) {
            out.push('"');
            out.push_str(token);
            out.push('"');
        } else {
            out.push_str(token);
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn expected(fixture: &str) -> Result<Vec<Span>, Failure> {
    let mut spans = Vec::new();
    for line in fixture.lines() {
        let Some(mut fields) = ordered(line) else {
            continue;
        };
        if !fields.iter().all(|(_, v)| fixture_numbers_are_finite(v)) {
            fields = ordered(&quote_overflows(line)).ok_or("invalid overflow fixture")?;
        }
        let r: Map<String, Value> = fields.iter().cloned().collect();
        let full = r.get("span").and_then(Value::as_object);
        let src: &Map<String, Value> = full.unwrap_or(&r);
        let (Some(t), Some(s)) = (sid(src.get("trace_id")), sid(src.get("span_id"))) else {
            continue;
        };
        let parent = sid(src.get("parent_span_id")).unwrap_or_default();
        let trace = format!("{}{t}", "0".repeat(16));
        if let Some(full) = full {
            let status = full
                .get("status")
                .filter(|s| truthy(s))
                .map(|s| {
                    s.as_object()
                        .ok_or("TypeError: fixture status must be an object")
                })
                .transpose()?;
            let error = status.and_then(|s| s.get("code")).and_then(Value::as_str) == Some("error");
            let message = text(status.and_then(|s| s.get("message")));
            let (Some(start), Some(end)) = (
                full.get("start_ns").and_then(Value::as_u64),
                full.get("end_ns").and_then(Value::as_u64),
            ) else {
                continue;
            };
            if end < start {
                continue;
            }
            let (attrs, dropped_attrs) = kvs(full.get("attributes"));
            let entries = optional_array(full.get("events"))?;
            let mut events = Vec::new();
            for e in entries {
                let name = text(e.get("name"));
                if name.is_empty() {
                    continue;
                }
                let (attrs, dropped_attrs) = kvs(e.get("attributes"));
                events.push(Event {
                    time: fixture_u64(e.get("time_ns")),
                    name,
                    attrs,
                    dropped_attrs,
                });
            }
            spans.push(Span {
                trace,
                span: s,
                parent,
                name: text(full.get("name")),
                kind: 1,
                start,
                end,
                attrs,
                dropped_attrs,
                dropped_events: (entries.len() - events.len()) as u64,
                events,
                status: if error {
                    (2, message)
                } else {
                    (0, String::new())
                },
            });
        } else {
            let start = fixture_u64(r.get("start")).saturating_mul(1_000);
            let duration = fixture_u64(r.get("duration_us")).saturating_mul(1_000);
            // Walk backwards so the first eligible member for each wire key wins. A null still
            // shadows earlier occurrences of its raw name, but it never claims a wire key.
            let mut seen_raw = BTreeSet::new();
            let mut seen_wire = BTreeSet::new();
            let mut attrs: Attrs = fields
                .iter()
                .rev()
                .filter_map(|(k, v)| {
                    let raw = k.as_str();
                    if !seen_raw.insert(raw) || OWN.contains(&raw) || v.is_null() {
                        return None;
                    }
                    let key = raw.strip_prefix("attr.").unwrap_or(raw);
                    seen_wire
                        .insert(key)
                        .then(|| (format!("busbar.{key}"), val(v)))
                })
                .collect();
            attrs.reverse();
            spans.push(Span {
                trace,
                span: s,
                parent,
                name: text(r.get("name")),
                kind: 1,
                start,
                end: start.saturating_add(duration),
                attrs,
                dropped_attrs: 0,
                events: Vec::new(),
                dropped_events: 0,
                status: (0, String::new()),
            });
        }
    }
    Ok(spans)
}

fn anyval(a: &Value) -> Result<Any, Failure> {
    if a.is_null() || a.as_object().is_some_and(Map::is_empty) {
        return Ok(Any::Empty);
    }
    let fields = a
        .as_object()
        .ok_or("TypeError: AnyValue is not an object")?;
    if fields.len() != 1 {
        return Err("ValueError: AnyValue must contain exactly one field".into());
    }
    let (k, v) = fields.iter().next().expect("one AnyValue field");
    Ok(match k.as_str() {
        "stringValue" => Any::Str(v.as_str().ok_or("TypeError: stringValue")?.to_string()),
        "intValue" => Any::Int(collector_i64(v).ok_or("ValueError: intValue")?),
        "boolValue" => Any::Bool(v.as_bool().ok_or("TypeError: boolValue")?),
        "doubleValue" => {
            let double = collector_double(v).ok_or("ValueError: doubleValue")?;
            if double.is_nan() {
                Any::NaN
            } else {
                Any::Double(double)
            }
        }
        "arrayValue" => Any::Array(
            array(v, "values")?
                .iter()
                .map(anyval)
                .collect::<Result<_, _>>()?,
        ),
        other => Any::Other(other.to_string(), v.clone()),
    })
}

fn akv(list: Option<&Value>) -> Result<Attrs, Failure> {
    optional_array(list)?
        .iter()
        .map(|kv| {
            Ok((
                kv.get("key")
                    .and_then(Value::as_str)
                    .ok_or("KeyError: attribute key")?
                    .to_string(),
                anyval(kv.get("value").ok_or("KeyError: attribute value")?)?,
            ))
        })
        .collect()
}

fn collector_i64(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        _ => v.as_i64(),
    }
}

fn collector_u64(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => s.parse().ok(),
        _ => v.as_u64(),
    }
}

fn collector_double(v: &Value) -> Option<f64> {
    match v.as_str() {
        Some("NaN") => Some(f64::NAN),
        Some("Infinity") => Some(f64::INFINITY),
        Some("-Infinity") => Some(f64::NEG_INFINITY),
        Some(s) => s.parse::<f64>().ok().filter(|n| n.is_finite()),
        None => v.as_f64().filter(|n| n.is_finite()),
    }
}

/// The Collector may omit a default timestamp or write an unsigned decimal string or number.
fn collector_timestamp(v: Option<&Value>) -> Result<u64, Failure> {
    match v {
        None => Ok(0),
        Some(v) => collector_u64(v).ok_or_else(|| format!("bad timestamp {v}")),
    }
}

/// The numeric fields used by the Collector for enums.
fn nano(v: Option<&Value>) -> Result<i128, Failure> {
    match v {
        None => Ok(0),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| format!("bad number {s:?}")),
        Some(Value::Number(n)) => int_of(n).ok_or_else(|| format!("bad number {n}")),
        Some(other) => Err(format!("bad number {other}")),
    }
}

fn drop_count(message: &Value, field: &str) -> Result<u64, Failure> {
    match message.get(field) {
        None => Ok(0),
        Some(value) => value.as_u64().ok_or_else(|| format!("invalid {field}")),
    }
}

/// (resource attrs, scope name, canonical span) for every span in the collector's file.
fn received(traces: &str) -> Result<Received, Failure> {
    let mut out = Vec::new();
    for line in traces.lines().filter(|l| !l.trim().is_empty()) {
        let doc: Value = serde_json::from_str(line).map_err(|e| format!("ValueError: {e}"))?;
        for rs in array(&doc, "resourceSpans")? {
            let res = akv(object_field(rs, "resource", "attributes")?)?;
            for ss in array(rs, "scopeSpans")? {
                let scope = string_field(object_field(ss, "scope", "name")?)?;
                for sp in array(ss, "spans")? {
                    let status = sp.get("status").filter(|s| truthy(s));
                    let st = status
                        .map(|s| s.as_object().ok_or("TypeError: span status"))
                        .transpose()?;
                    let mut events = Vec::new();
                    for e in array(sp, "events")? {
                        events.push(Event {
                            time: collector_timestamp(e.get("timeUnixNano"))?,
                            name: string_field(e.get("name"))?,
                            attrs: akv(e.get("attributes"))?,
                            dropped_attrs: drop_count(e, "droppedAttributesCount")?,
                        });
                    }
                    out.push((
                        res.clone(),
                        scope.clone(),
                        Span {
                            trace: string_field(sp.get("traceId"))?,
                            span: string_field(sp.get("spanId"))?,
                            parent: string_field(sp.get("parentSpanId"))?,
                            name: string_field(sp.get("name"))?,
                            kind: nano(sp.get("kind"))?,
                            start: collector_timestamp(sp.get("startTimeUnixNano"))?,
                            end: collector_timestamp(sp.get("endTimeUnixNano"))?,
                            attrs: akv(sp.get("attributes"))?,
                            dropped_attrs: drop_count(sp, "droppedAttributesCount")?,
                            dropped_events: drop_count(sp, "droppedEventsCount")?,
                            events,
                            status: (
                                nano(st.and_then(|s| s.get("code")))?,
                                string_field(st.and_then(|s| s.get("message")))?,
                            ),
                        },
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn compare(fixture: &str, traces: &str) -> Result<Vec<String>, Failure> {
    let want = expected(fixture)?;
    let got = received(traces)?;
    let mut problems = Vec::new();
    if want.is_empty() {
        return Ok(vec!["the fixture holds no span: nothing to compare".into()]);
    }
    let service = vec![("service.name".to_string(), Any::Str("busbar".into()))];
    if let Some((res, _, _)) = got.iter().find(|(res, _, _)| *res != service) {
        problems.push(format!("resource is {res:?}, not service.name=busbar"));
    }
    if let Some((_, scope, _)) = got.iter().find(|(_, scope, _)| scope != "busbar") {
        problems.push(format!("scope name is {scope:?}, not 'busbar'"));
    }
    let mut by: HashMap<(String, String), &Span> = HashMap::new();
    for (_, _, s) in &got {
        by.insert((s.trace.clone(), s.span.clone()), s);
    }
    if by.len() != got.len() {
        problems.push("a span arrived more than once".into());
    }
    for w in &want {
        let Some(g) = by.remove(&(w.trace.clone(), w.span.clone())) else {
            problems.push(format!("span {} ({}) never arrived", w.span, w.name));
            continue;
        };
        let fields: [(&str, bool, String, String); 12] = [
            (
                "trace",
                w.trace == g.trace,
                format!("{:?}", g.trace),
                format!("{:?}", w.trace),
            ),
            (
                "span",
                w.span == g.span,
                format!("{:?}", g.span),
                format!("{:?}", w.span),
            ),
            (
                "parent",
                w.parent == g.parent,
                format!("{:?}", g.parent),
                format!("{:?}", w.parent),
            ),
            (
                "name",
                w.name == g.name,
                format!("{:?}", g.name),
                format!("{:?}", w.name),
            ),
            (
                "kind",
                w.kind == g.kind,
                format!("{:?}", g.kind),
                format!("{:?}", w.kind),
            ),
            (
                "start",
                w.start == g.start,
                format!("{:?}", g.start),
                format!("{:?}", w.start),
            ),
            (
                "end",
                w.end == g.end,
                format!("{:?}", g.end),
                format!("{:?}", w.end),
            ),
            (
                "attrs",
                w.attrs == g.attrs,
                format!("{:?}", g.attrs),
                format!("{:?}", w.attrs),
            ),
            (
                "droppedAttributesCount",
                w.dropped_attrs == g.dropped_attrs,
                g.dropped_attrs.to_string(),
                w.dropped_attrs.to_string(),
            ),
            (
                "droppedEventsCount",
                w.dropped_events == g.dropped_events,
                g.dropped_events.to_string(),
                w.dropped_events.to_string(),
            ),
            (
                "events",
                w.events == g.events,
                format!("{:?}", g.events),
                format!("{:?}", w.events),
            ),
            (
                "status",
                w.status == g.status,
                format!("{:?}", g.status),
                format!("{:?}", w.status),
            ),
        ];
        for (field, same, arrived, sent) in fields {
            if !same {
                problems.push(format!(
                    "span {}: {field} arrived as {arrived}, sent {sent}",
                    w.name
                ));
            }
        }
    }
    let mut extra: Vec<_> = by.into_iter().collect();
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    for ((_, s), g) in extra {
        problems.push(format!("unexpected span {s} ({}) arrived", g.name));
    }
    Ok(problems)
}

/// The suite's case counts, read from the collector's own output: one case per fixture span (it
/// passes when it arrived exactly once, intact, under resource service.name=busbar and scope
/// `busbar`, the same tests `compare` applies) and one failed case per span that arrived but was
/// never sent. `(passed, total)`.
fn tally(fixture: &str, traces: &str) -> Result<(usize, usize), Failure> {
    let want = expected(fixture)?;
    let got = received(traces)?;
    let service = vec![("service.name".to_string(), Any::Str("busbar".into()))];
    let mut by: HashMap<(String, String), Vec<(bool, &Span)>> = HashMap::new();
    for (res, scope, s) in &got {
        by.entry((s.trace.clone(), s.span.clone()))
            .or_default()
            .push((*res == service && scope == "busbar", s));
    }
    let mut passed = 0;
    for w in &want {
        let arrived = by.remove(&(w.trace.clone(), w.span.clone()));
        if matches!(arrived.as_deref(), Some([(true, g)]) if *g == w) {
            passed += 1;
        }
    }
    let unexpected: usize = by.values().map(Vec::len).sum();
    Ok((passed, want.len() + unexpected))
}

type Spans<'a> = Vec<&'a mut Value>;

/// Every span of one OTLP/JSON request.
fn span_refs(doc: &mut Value) -> Spans<'_> {
    let mut out = Vec::new();
    if let Some(rss) = doc.get_mut("resourceSpans").and_then(Value::as_array_mut) {
        for rs in rss {
            if let Some(sss) = rs.get_mut("scopeSpans").and_then(Value::as_array_mut) {
                for ss in sss {
                    if let Some(sps) = ss.get_mut("spans").and_then(Value::as_array_mut) {
                        out.extend(sps.iter_mut());
                    }
                }
            }
        }
    }
    out
}

fn any_span(doc: &Value, pred: impl Fn(&Value) -> bool) -> bool {
    let mut d = doc.clone();
    span_refs(&mut d).iter().any(|s| pred(s))
}

fn integer_attribute(attr: &Value) -> bool {
    attr.get("value")
        .and_then(Value::as_object)
        .is_some_and(|value| {
            value.len() == 1 && value.get("intValue").and_then(collector_i64).is_some()
        })
}

/// Damage one span of one request the way a lossy exporter would. `None`: no request holds a
/// span the damage applies to (the comparison cannot be tested against it).
fn damage(name: &str, docs: &mut [Value]) -> Option<()> {
    type Pick = fn(&Value) -> bool;
    let has: Pick = match name {
        "a dropped attribute" => |s| s["attributes"].as_array().is_some_and(|a| a.len() > 1),
        "a changed attribute type" => |s| {
            s["attributes"]
                .as_array()
                .is_some_and(|a| a.iter().any(integer_attribute))
        },
        "a lost parent" => |s| {
            s.get("parentSpanId")
                .is_some_and(|p| !p.is_null() && *p != "")
        },
        "a lost event" => |s| s["events"].as_array().is_some_and(|e| !e.is_empty()),
        _ => |_| true,
    };
    // Requests are searched in order; the first holding a matching span is damaged.
    let index = docs.iter().position(|d| any_span(d, has))?;
    let doc = &mut docs[index];
    if name == "a lost resource" {
        let first = doc.get_mut("resourceSpans")?.get_mut(0)?.as_object_mut()?;
        first.remove("resource");
        return Some(());
    }
    if name == "a lost span" {
        let spans = doc
            .get_mut("resourceSpans")?
            .get_mut(0)?
            .get_mut("scopeSpans")?
            .get_mut(0)?
            .get_mut("spans")?
            .as_array_mut()?;
        if spans.is_empty() {
            return None;
        }
        spans.remove(0);
        return Some(());
    }
    let span = span_refs(doc).into_iter().find(|s| has(s))?;
    match name {
        "a dropped attribute" => {
            span["attributes"].as_array_mut()?.remove(0);
        }
        "a changed attribute type" => {
            let attr = span["attributes"]
                .as_array_mut()?
                .iter_mut()
                .find(|a| integer_attribute(a))?;
            let value = attr.get_mut("value")?.as_object_mut()?;
            let integer = value.remove("intValue")?;
            let text = match integer {
                Value::String(text) => text,
                _ => integer.to_string(),
            };
            value.insert("stringValue".into(), Value::String(text));
        }
        "a shifted timestamp" => {
            let start = collector_u64(span.get("startTimeUnixNano")?)?;
            let shifted = start.checked_add(1).unwrap_or(u64::MAX - 1);
            span["startTimeUnixNano"] = json!(shifted.to_string());
        }
        "a changed span id" => {
            span["spanId"] = json!("ffffffffffffffff");
        }
        "a lost parent" => {
            span.as_object_mut()?.remove("parentSpanId");
        }
        "a lost event" => {
            span["events"].as_array_mut()?.pop();
        }
        _ => return None,
    }
    Some(())
}

const DAMAGE: [&str; 8] = [
    "a dropped attribute",
    "a changed attribute type",
    "a shifted timestamp",
    "a changed span id",
    "a lost parent",
    "a lost event",
    "a lost resource",
    "a lost span",
];

/// Damage the received spans in ways a lossy exporter would; every one must be caught.
fn bites(fixture: &str, traces: &str) -> Result<Vec<String>, Failure> {
    if !compare(fixture, traces)?.is_empty() {
        return Ok(vec![
            "the undamaged file does not compare clean; cannot test the comparison".into(),
        ]);
    }
    let lines: Vec<Value> = traces
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| format!("ValueError: {e}")))
        .collect::<Result<_, _>>()?;
    let mut missed = Vec::new();
    for name in DAMAGE {
        let mut docs = lines.clone();
        // A damage with no span to apply to is an error of the run, as the missing `next()` was.
        damage(name, &mut docs)
            .ok_or_else(|| format!("StopIteration: nothing to damage for {name}"))?;
        let damaged: String = docs.iter().map(|d| format!("{d}\n")).collect();
        if compare(fixture, &damaged)?.is_empty() {
            missed.push(name);
        }
    }
    Ok(missed
        .into_iter()
        .map(|m| format!("the comparison did not catch: {m}"))
        .collect())
}

fn well_formed(id: &Value, width: usize) -> bool {
    id.as_str().is_some_and(|s| {
        s.len() == width
            && s.bytes().any(|b| b != b'0')
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value], Failure> {
    let object = v
        .as_object()
        .ok_or_else(|| format!("TypeError: {key} parent must be an object"))?;
    match object.get(key) {
        None => Ok(&[]),
        Some(value) => value
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| format!("TypeError: {key} must be an array")),
    }
}

fn optional_array(value: Option<&Value>) -> Result<&[Value], Failure> {
    match value.filter(|v| truthy(v)) {
        None => Ok(&[]),
        Some(v) => v
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| "TypeError: expected an array".into()),
    }
}

fn object_field<'a>(v: &'a Value, key: &str, field: &str) -> Result<Option<&'a Value>, Failure> {
    let object = v
        .as_object()
        .ok_or_else(|| format!("TypeError: {key} parent must be an object"))?;
    object
        .get(key)
        .map(|value| {
            value
                .as_object()
                .map(|o| o.get(field))
                .ok_or_else(|| format!("TypeError: {key} must be an object"))
        })
        .transpose()
        .map(Option::flatten)
}

fn string_field(value: Option<&Value>) -> Result<String, Failure> {
    match value {
        None => Ok(String::new()),
        Some(v) => v
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("TypeError: expected string, got {v}")),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Count the Collector's gauge, sum or histogram points only after checking their OTLP payloads.
fn metric_points(value: &Value) -> Result<usize, Failure> {
    let metric = value
        .as_object()
        .ok_or("TypeError: metric must be an object")?;
    let mut kinds = ["gauge", "sum", "histogram"]
        .into_iter()
        .filter_map(|kind| metric.get(kind).map(|data| (kind, data)));
    let Some((kind, data)) = kinds.next() else {
        return Ok(0);
    };
    if kinds.next().is_some() {
        return Err("ValueError: metric has multiple data fields".into());
    }
    let points = array(data, "dataPoints")?;
    for point in points {
        let fields = point
            .as_object()
            .ok_or("TypeError: metric point must be an object")?;
        if fields.get("timeUnixNano").and_then(collector_u64).is_none() {
            return Err(format!("ValueError: {kind} point has no valid timestamp"));
        }
        let valid = if kind == "histogram" {
            // The Collector omits an observation count of zero.
            fields
                .get("count")
                .is_none_or(|count| collector_u64(count).is_some())
        } else {
            match (fields.get("asInt"), fields.get("asDouble")) {
                (Some(v), None) => collector_i64(v).is_some(),
                (None, Some(v)) => collector_double(v).is_some(),
                _ => false,
            }
        };
        if !valid {
            return Err(format!("ValueError: {kind} point has no valid value"));
        }
    }
    Ok(points.len())
}

fn control(dir: &str, service: &str, signal: &str, minimum: &str) -> Result<Vec<String>, Failure> {
    control_problems(service, signal, minimum, || {
        std::fs::read_to_string(format!("{dir}/{signal}.json")).map_err(|e| format!("OSError: {e}"))
    })
}

fn control_problems(
    service: &str,
    signal: &str,
    minimum: &str,
    read: impl FnOnce() -> Result<String, Failure>,
) -> Result<Vec<String>, Failure> {
    let mut traces: HashMap<String, HashSet<String>> = HashMap::new();
    let (key, scope_key, item_key) = match signal {
        "traces" => ("resourceSpans", "scopeSpans", "spans"),
        "metrics" => ("resourceMetrics", "scopeMetrics", "metrics"),
        "logs" => ("resourceLogs", "scopeLogs", "logRecords"),
        other => return Err(format!("KeyError: {other}")),
    };
    let content = read()?;
    let (mut n, mut problems) = (0usize, Vec::new());
    for line in content.lines().filter(|l| !l.trim().is_empty()) {
        let doc: Value = serde_json::from_str(line).map_err(|e| format!("ValueError: {e}"))?;
        for r in array(&doc, key)? {
            let svc = akv(object_field(r, "resource", "attributes")?)?
                .into_iter()
                .rev()
                .find(|(k, _)| k == "service.name")
                .map(|(_, v)| v);
            if svc != Some(Any::Str(service.to_string())) {
                continue;
            }
            for sc in array(r, scope_key)? {
                for it in array(sc, item_key)? {
                    if signal == "metrics" {
                        n += metric_points(it)?;
                        continue;
                    }
                    if signal == "traces" {
                        if !well_formed(&it["traceId"], 32) || !well_formed(&it["spanId"], 16) {
                            problems.push("a span without well-formed ids".to_string());
                            continue;
                        }
                        let trace = it["traceId"].as_str().expect("validated trace id");
                        let span = it["spanId"].as_str().expect("validated span id");
                        if !traces.entry(trace.into()).or_default().insert(span.into()) {
                            problems.push(format!("duplicate span {span} in trace {trace}"));
                        }
                        let end = it
                            .get("endTimeUnixNano")
                            .ok_or("KeyError: endTimeUnixNano")?;
                        let start = it
                            .get("startTimeUnixNano")
                            .ok_or("KeyError: startTimeUnixNano")?;
                        if collector_timestamp(Some(end))? < collector_timestamp(Some(start))? {
                            problems.push("a span that ends before it starts".to_string());
                        }
                    } else {
                        n += 1;
                        if collector_timestamp(it.get("timeUnixNano"))? == 0 {
                            problems.push("a log record without a timestamp".to_string());
                        }
                    }
                }
            }
        }
    }
    if signal == "traces" {
        n = traces.len();
    }
    let minimum: usize = minimum
        .parse()
        .map_err(|_| format!("ValueError: {minimum}"))?;
    if n < minimum {
        problems.push(format!(
            "{signal} for service {service}: {n} arrived, at least {minimum} sent"
        ));
    }
    Ok(problems)
}

fn read(path: &str) -> Result<String, Failure> {
    std::fs::read_to_string(path).map_err(|e| format!("OSError: {e}"))
}

/// What a mode reports: problems found (none: clean), or a number the suite reads.
enum Report {
    Problems(Vec<String>),
    Number(usize),
    Text(String),
}

/// Run one mode; the verdict lines, and whether the run is clean.
pub fn run(mode: &str, args: &[String]) -> (String, bool) {
    let arg = |i: usize| {
        args.get(i)
            .map(String::as_str)
            .ok_or("IndexError".to_string())
    };
    let outcome: Result<Report, Failure> = (|| match mode {
        "compare" => compare(&read(arg(0)?)?, &read(arg(1)?)?).map(Report::Problems),
        "bites" => bites(&read(arg(0)?)?, &read(arg(1)?)?).map(Report::Problems),
        "control" => control(arg(0)?, arg(1)?, arg(2)?, arg(3)?).map(Report::Problems),
        "tally" => tally(&read(arg(0)?)?, &read(arg(1)?)?)
            .map(|(passed, total)| Report::Text(format!("{passed} {total}\n"))),
        "count" => Ok(Report::Number(received(&read(arg(0)?)?)?.len())),
        "want" => Ok(Report::Number(expected(&read(arg(0)?)?)?.len())),
        "artifact" => {
            let name = arg(1)?;
            for line in read(arg(0)?)?.lines() {
                let item: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
                if item["reason"] == "compiler-artifact" && item["target"]["name"] == name {
                    if let Some(path) = item["executable"].as_str() {
                        return Ok(Report::Text(format!("{path}\n")));
                    }
                }
            }
            Err(format!("no executable artifact for {name}"))
        }
        other => Err(format!("KeyError: {other}")),
    })();
    match outcome {
        Ok(Report::Number(n)) => (format!("{n}\n"), true),
        Ok(Report::Text(text)) => (text, true),
        Err(message) => (
            format!("FAIL: cannot evaluate OTLP collector output: {message}\n"),
            false,
        ),
        Ok(Report::Problems(problems)) if problems.is_empty() => (
            format!(
                "ok: {mode} {}\n",
                args.get(1..).unwrap_or_default().join(" ")
            ),
            true,
        ),
        Ok(Report::Problems(problems)) => (
            problems.iter().map(|p| format!("FAIL: {p}\n")).collect(),
            false,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = concat!(
        r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b1","name":"one","start":1700000000000000,"duration_us":2500,"zone":"main","lane":7}"#,
        "\n",
        r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b2","parent_span_id":"00000000000000b1","name":"two","start":1700000000000100,"duration_us":2000,"zone":"main","label":true}"#,
        "\n",
        "this line is not json\n",
        r#"{"trace_id":"00000000000000a4","span_id":"0000000000000000","name":"no.span","start":1,"duration_us":1}"#,
        "\n",
        r#"{"trace_id":"00000000000000a5","span_id":"00000000000000b5","span":{"trace_id":"00000000000000a5","span_id":"00000000000000b5","name":"full","start_ns":1700000003000000123,"end_ns":1700000003000004567,"attributes":[{"key":"s","value":"text"},{"key":"x.y","value":0.5}],"events":[{"time_ns":1700000003000001000,"name":"first","attributes":[]}],"status":{"code":"error","message":"boom"}}}"#,
        "\n",
    );

    fn attr(key: &str, value: Value) -> Value {
        json!({"key": key, "value": value})
    }

    /// What the collector writes for FIXTURE: the exact reverse of the documented mapping.
    fn collected() -> String {
        let span = |trace: &str,
                    id: &str,
                    parent: Option<&str>,
                    name: &str,
                    start: u64,
                    end: u64,
                    attrs: Vec<Value>,
                    events: Vec<Value>,
                    status: Value| {
            let mut s = json!({"traceId": format!("{}{trace}", "0".repeat(16)), "spanId": id, "name": name,
                "kind": 1, "startTimeUnixNano": start.to_string(), "endTimeUnixNano": end.to_string(),
                "attributes": attrs, "events": events, "status": status});
            if let Some(p) = parent {
                s["parentSpanId"] = json!(p);
            }
            s
        };
        let spans = vec![
            span(
                "00000000000000a1",
                "00000000000000b1",
                None,
                "one",
                1_700_000_000_000_000_000,
                1_700_000_000_002_500_000,
                vec![
                    attr("busbar.zone", json!({"stringValue": "main"})),
                    attr("busbar.lane", json!({"intValue": "7"})),
                ],
                vec![],
                json!({}),
            ),
            span(
                "00000000000000a1",
                "00000000000000b2",
                Some("00000000000000b1"),
                "two",
                1_700_000_000_000_100_000,
                1_700_000_000_002_100_000,
                vec![
                    attr("busbar.zone", json!({"stringValue": "main"})),
                    attr("busbar.label", json!({"boolValue": true})),
                ],
                vec![],
                json!({}),
            ),
            span(
                "00000000000000a5",
                "00000000000000b5",
                None,
                "full",
                1_700_000_003_000_000_123,
                1_700_000_003_000_004_567,
                vec![
                    attr("busbar.s", json!({"stringValue": "text"})),
                    attr("x.y", json!({"doubleValue": 0.5})),
                ],
                vec![
                    json!({"timeUnixNano": "1700000003000001000", "name": "first", "attributes": []}),
                ],
                json!({"code": 2, "message": "boom"}),
            ),
        ];
        let doc = json!({"resourceSpans": [{"resource": {"attributes": [attr("service.name", json!({"stringValue": "busbar"}))]},
            "scopeSpans": [{"scope": {"name": "busbar"}, "spans": spans}]}]});
        format!("{doc}\n")
    }

    #[test]
    fn the_fixture_yields_exactly_the_spans_the_mapping_documents() {
        let want = expected(FIXTURE).unwrap();
        assert_eq!(want.len(), 3, "non-JSON, zero-id spans are no span");
        assert_eq!(want[1].parent, "00000000000000b1");
        assert_eq!(want[0].end - want[0].start, 2_500_000);
        assert_eq!(want[2].status, (2, "boom".to_string()));
    }

    #[test]
    fn projected_attributes_follow_the_order_of_their_last_raw_members() {
        let fixture = r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b1","attr.zone":"old","gone":true,"lane":7,"attr.attr.name":"nested","attr.zone":"new","gone":null}"#;
        let want = expected(fixture).unwrap();
        assert_eq!(
            want[0].attrs,
            [
                ("busbar.lane".to_string(), Any::Int(7)),
                ("busbar.attr.name".to_string(), Any::Str("nested".into())),
                ("busbar.zone".to_string(), Any::Str("new".into())),
            ]
        );
    }

    #[test]
    fn the_later_projected_alias_wins_at_its_original_position() {
        for members in [
            r#""x":1,"middle":2,"attr.x":3"#,
            r#""attr.x":1,"middle":2,"x":3"#,
        ] {
            let fixture = format!(
                r#"{{"trace_id":"00000000000000a1","span_id":"00000000000000b1","before":0,{members},"after":4}}"#
            );
            let want = expected(&fixture).unwrap();
            assert_eq!(
                want[0].attrs,
                [
                    ("busbar.before".to_string(), Any::Int(0)),
                    ("busbar.middle".to_string(), Any::Int(2)),
                    ("busbar.x".to_string(), Any::Int(3)),
                    ("busbar.after".to_string(), Any::Int(4)),
                ],
                "{members}"
            );
        }
    }

    #[test]
    fn a_last_raw_null_shadows_its_own_name_but_leaves_the_other_alias() {
        for members in [
            r#""x":1,"attr.x":null"#,
            r#""x":1,"attr.x":2,"attr.x":null"#,
            r#""x":2,"x":null,"attr.x":1"#,
        ] {
            let fixture = format!(
                r#"{{"trace_id":"00000000000000a1","span_id":"00000000000000b1",{members}}}"#
            );
            let want = expected(&fixture).unwrap();
            assert_eq!(
                want[0].attrs,
                [("busbar.x".to_string(), Any::Int(1))],
                "{members}"
            );
        }
    }

    #[test]
    fn fixture_numbers_compare_at_their_wire_types_including_inside_arrays() {
        let fixture = FIXTURE.replace(
            r#""zone":"main","lane":7"#,
            concat!(
                r#""zone":"7","lane":[9223372036854775807,9223372036854775808,18446744073709551615,"#,
                r#"18446744073709551616,-9223372036854775809,7.0,"7"]"#,
            ),
        );
        let mut capture: Value = serde_json::from_str(&collected()).unwrap();
        let span = span_refs(&mut capture).into_iter().next().unwrap();
        let attributes = &mut span["attributes"];
        attributes[0]["value"] = json!({"stringValue": "7"});
        attributes[1]["value"] = json!({"arrayValue": {"values": [
            {"intValue": "9223372036854775807"},
            {"stringValue": "9223372036854775808"},
            {"stringValue": "18446744073709551615"},
            {"doubleValue": 18_446_744_073_709_551_616_f64},
            {"doubleValue": -9_223_372_036_854_775_808_f64},
            {"doubleValue": 7.0},
            {"stringValue": "7"},
        ]}});
        let traces = capture.to_string();
        assert!(compare(&fixture, &traces).unwrap().is_empty());
        let wrong = traces.replacen(r#""stringValue":"7""#, r#""intValue":"7""#, 1);
        assert!(compare(&fixture, &wrong)
            .unwrap()
            .iter()
            .any(|p| p.contains("attrs")));

        let overflow =
            r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b1","lane":[1e400]}"#;
        assert_eq!(
            expected(overflow).unwrap()[0].attrs[0].1,
            Any::Array(vec![Any::Str("1e400".into())])
        );
    }

    #[test]
    fn projected_timestamps_default_to_unsigned_zero_and_saturate_in_nanoseconds() {
        let fixture = concat!(
            r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b1","start":18446744073709551615,"duration_us":1}"#,
            "\n",
            r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b2","start":18446744073709551,"duration_us":1}"#,
            "\n",
            r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b3","start":"5","duration_us":1.0}"#,
            "\n",
            r#"{"trace_id":"00000000000000a1","span_id":"00000000000000b4","start":-1,"duration_us":18446744073709551615}"#,
            "\n",
            r#"{"span":{"trace_id":"00000000000000a1","span_id":"00000000000000b5","start_ns":0,"end_ns":18446744073709551615,"events":[{"name":"one","time_ns":"5"},{"name":"two","time_ns":18446744073709551615}]}}"#,
        );
        let want = expected(fixture).unwrap();
        let max = u64::MAX;
        assert_eq!(
            want.iter().map(|s| (s.start, s.end)).collect::<Vec<_>>(),
            [
                (max, max),
                (18_446_744_073_709_551_000, max),
                (0, 0),
                (0, max),
                (0, max)
            ]
        );
        assert_eq!((want[4].events[0].time, want[4].events[1].time), (0, max));
        for invalid in [
            r#""start_ns":true"#,
            r#""start_ns":2,"end_ns":1"#,
            r#""start_ns":2"#,
        ] {
            let line = format!(
                r#"{{"span":{{"trace_id":"00000000000000a1","span_id":"00000000000000b5",{invalid}}}}}"#
            );
            assert!(expected(&line).unwrap().is_empty());
        }
        assert_eq!(
            collector_timestamp(Some(&json!("18446744073709551615"))),
            Ok(max)
        );
        assert!(collector_timestamp(Some(&json!(1.5))).is_err());
        assert!(collector_timestamp(Some(&json!(true))).is_err());
    }

    #[test]
    fn nonfinite_doubles_compare_with_otlp_json_at_leaves_and_in_arrays() {
        let fixture = FIXTURE.replace(
            r#""zone":"main","lane":7"#,
            concat!(
                r#""zone":{"$busbar_f64":"NaN"},"lane":[{"$busbar_f64":"inf"},{"$busbar_f64":"-inf"},"NaN","#,
                r#"{"nested":{"$busbar_f64":"NaN"}},{"$busbar_f64":"NaN","extra":true}]"#,
            ),
        );
        let mut capture: Value = serde_json::from_str(&collected()).unwrap();
        let span = span_refs(&mut capture).into_iter().next().unwrap();
        let attributes = &mut span["attributes"];
        attributes[0]["value"] = json!({"doubleValue": "NaN"});
        attributes[1]["value"] = json!({"arrayValue": {"values": [
            {"doubleValue": "Infinity"},
            {"doubleValue": "-Infinity"},
            {"stringValue": "NaN"},
            {"stringValue": r#"{"nested":{"$busbar_f64":"NaN"}}"#},
            {"stringValue": r#"{"$busbar_f64":"NaN","extra":true}"#},
        ]}});
        let traces = capture.to_string();
        assert!(compare(&fixture, &traces).unwrap().is_empty());
        let wrong_sign = traces.replace(
            r#""doubleValue":"-Infinity""#,
            r#""doubleValue":"Infinity""#,
        );
        assert!(compare(&fixture, &wrong_sign)
            .unwrap()
            .iter()
            .any(|p| p.contains("attrs")));
        let wrong_spelling =
            traces.replace(r#""doubleValue":"Infinity""#, r#""doubleValue":"inf""#);
        assert!(compare(&fixture, &wrong_spelling).is_err());
    }

    #[test]
    fn nested_objects_keep_the_original_checkers_float_text() {
        let value: Value = serde_json::from_str(
            r#"{"z":[1e0,1e-5,1e16,-0.0,1.2300],"a":{"é":1e-4,"tiny":1e-7,"large":1e15}}"#,
        )
        .unwrap();
        assert_eq!(val(&value), Any::Str(
            r#"{"a":{"large":1000000000000000.0,"tiny":1e-07,"é":0.0001},"z":[1.0,1e-05,1e+16,-0.0,1.23]}"#.into()
        ));
    }

    #[test]
    fn nested_object_integers_compare_at_their_wire_types() {
        let fixture = FIXTURE.replace(
            r#""zone":"main","lane":7"#,
            concat!(
                r#""zone":"main","lane":{"z":[18446744073709551617,18446744073709551615],"#,
                r#""a":[-9223372036854775809,-9223372036854775808,9223372036854775808]}"#,
            ),
        );
        let canonical = concat!(
            r#"{"a":[-9.223372036854776e+18,-9223372036854775808,9223372036854775808],"#,
            r#""z":[1.8446744073709552e+19,18446744073709551615]}"#,
        );
        let mut capture: Value = serde_json::from_str(&collected()).unwrap();
        let span = span_refs(&mut capture).into_iter().next().unwrap();
        span["attributes"][1]["value"] = json!({"stringValue": canonical});
        let traces = capture.to_string();
        assert!(compare(&fixture, &traces).unwrap().is_empty());
        let unrounded = traces.replace("1.8446744073709552e+19", "18446744073709551617");
        assert!(compare(&fixture, &unrounded)
            .unwrap()
            .iter()
            .any(|p| p.contains("attrs")));
    }

    #[test]
    fn collector_enums_only_accept_integer_values() {
        let traces = collected();
        assert_eq!(nano(None), Ok(0));
        assert!(compare(FIXTURE, &traces).unwrap().is_empty());
        let quoted = traces
            .replace(r#""kind":1"#, r#""kind":"1""#)
            .replace(r#""code":2"#, r#""code":"2""#);
        assert!(compare(FIXTURE, &quoted).unwrap().is_empty());
        for (valid, malformed) in [
            (r#""kind":1"#, r#""kind":true"#),
            (r#""kind":1"#, r#""kind":1.9"#),
            (r#""code":2"#, r#""code":false"#),
            (r#""code":2"#, r#""code":2.9"#),
        ] {
            let wrong = traces.replacen(valid, malformed, 1);
            let error = compare(FIXTURE, &wrong).unwrap_err();
            assert!(error.starts_with("bad number "), "{error}");
        }
    }

    #[test]
    fn multiple_anyvalue_fields_are_refused_even_when_the_first_matches() {
        let traces = collected().replace(
            r#"{"stringValue":"main"}"#,
            r#"{"stringValue":"main","unknownValue":1}"#,
        );
        assert!(compare(FIXTURE, &traces).is_err());
    }

    #[test]
    fn duplicate_extra_and_absent_spans_never_compare_clean() {
        let traces = collected();
        let duplicated = format!("{traces}{traces}");
        assert!(compare(FIXTURE, &duplicated)
            .unwrap()
            .iter()
            .any(|p| p == "a span arrived more than once"));
        let extra = traces.replace("00000000000000b1", "00000000000000ff");
        assert!(compare(FIXTURE, &extra)
            .unwrap()
            .iter()
            .any(|p| p.starts_with("unexpected span")));
        assert_eq!(
            compare("", &traces).unwrap(),
            ["the fixture holds no span: nothing to compare"]
        );
        assert_eq!(expected(include_str!("fixture.jsonl")).unwrap().len(), 7);
        assert_eq!(received(&duplicated).unwrap().len(), 6);
    }

    #[test]
    fn log_control_requires_positive_unsigned_timestamps_and_the_exact_minimum() {
        let dir = std::env::temp_dir().join(format!("otlp-control-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("logs.json");
        let write_record = |record: Value| {
            let doc = json!({"resourceLogs": [{"resource": {"attributes": [
                {"key":"service.name", "value":{"stringValue":"ctl"}}
            ]}, "scopeLogs":[{"logRecords":[record]}]}]});
            std::fs::write(&path, doc.to_string()).unwrap();
        };
        let dir_str = dir.to_str().unwrap();
        for timestamp in [json!("1"), json!(1)] {
            write_record(json!({"timeUnixNano": timestamp}));
            assert!(control(dir_str, "ctl", "logs", "1").unwrap().is_empty());
        }
        assert_eq!(
            control(dir_str, "ctl", "logs", "2").unwrap(),
            ["logs for service ctl: 1 arrived, at least 2 sent"]
        );
        for record in [
            json!({}),
            json!({"timeUnixNano": "0"}),
            json!({"timeUnixNano": 0}),
        ] {
            write_record(record);
            assert_eq!(
                control(dir_str, "ctl", "logs", "1").unwrap(),
                ["a log record without a timestamp"]
            );
        }
        for timestamp in [
            json!("bad"),
            json!(true),
            json!(-1),
            json!(1.5),
            Value::Null,
        ] {
            write_record(json!({"timeUnixNano": timestamp}));
            let error = control(dir_str, "ctl", "logs", "1").unwrap_err();
            assert!(error.starts_with("bad timestamp "), "{error}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn trace_control_counts_distinct_traces_and_rejects_replayed_spans_across_requests() {
        let request = |trace: u64, span: u64| {
            json!({"resourceSpans": [{
                "resource":{"attributes":[attr("service.name", json!({"stringValue":"ctl"}))]},
                "scopeSpans":[{"spans":[{
                    "traceId":format!("{trace:032x}"), "spanId":format!("{span:016x}"),
                    "startTimeUnixNano":1, "endTimeUnixNano":2
                }]}]
            }]})
            .to_string()
        };
        let check =
            |data: &str| control_problems("ctl", "traces", "5", || Ok(data.into())).unwrap();
        let one = (1..=5)
            .map(|i| request(1, i))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            check(&one),
            ["traces for service ctl: 1 arrived, at least 5 sent"]
        );
        let five = (1..=5)
            .map(|i| request(i, 1))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(check(&five).is_empty());
        let replayed = check(&format!("{five}\n{}", request(1, 1)));
        assert_eq!(replayed.len(), 1);
        assert!(replayed[0].contains("duplicate span"));
    }

    #[test]
    fn empty_anyvalue_requires_null_or_an_empty_object() {
        for empty in [Value::Null, json!({})] {
            assert_eq!(anyval(&empty), Ok(Any::Empty));
        }
        for malformed in [json!(false), json!(0), json!(""), json!([])] {
            assert!(anyval(&malformed).is_err());
        }
        assert_eq!(anyval(&json!({"boolValue": false})), Ok(Any::Bool(false)));
    }

    #[test]
    fn collision_boundary_counts_losses_on_the_span_and_the_event() {
        let attrs = vec![json!({"key":"x","value":"v"}); 19];
        let fixture = json!({"span":{
            "trace_id":"00000000000000a1", "span_id":"00000000000000b1",
            "start_ns":1, "end_ns":2, "attributes":attrs,
            "events":[null, {"name":""}, {"name":"kept","attributes":attrs}]
        }});
        let spans = expected(&fixture.to_string()).unwrap();
        let span = &spans[0];
        assert_eq!(span.attrs.len(), 18);
        assert_eq!(
            span.attrs[17].0,
            format!("busbar.original.78{}", ".original".repeat(16))
        );
        assert_eq!(span.dropped_attrs, 1);
        assert_eq!(span.dropped_events, 2);
        assert_eq!(span.events[0].attrs, span.attrs);
        assert_eq!(span.events[0].dropped_attrs, 1);
    }

    #[test]
    fn trace_control_ids_must_be_nonzero() {
        for width in [16, 32] {
            assert!(!well_formed(&json!("0".repeat(width)), width));
            assert!(well_formed(
                &json!(format!("{}a", "0".repeat(width - 1))),
                width
            ));
        }
    }

    #[test]
    fn metrics_control_counts_valid_points_for_each_supported_kind() {
        for (kind, point) in [
            ("gauge", json!({"timeUnixNano": "1", "asInt": "7"})),
            ("sum", json!({"timeUnixNano": "1", "asDouble": 0.5})),
            ("histogram", json!({"timeUnixNano": "1", "count": "2"})),
            ("histogram", json!({"timeUnixNano": "1"})),
        ] {
            let metric = json!({(kind): {"dataPoints": [&point, &point]}});
            assert_eq!(metric_points(&metric), Ok(2));
            assert!(metric_points(&json!({(kind): {"dataPoints": [null]}})).is_err());
            assert!(metric_points(&json!({(kind): null})).is_err());
        }
        for metric in [
            json!({"gauge": {"dataPoints": [{"timeUnixNano": "1", "asInt": 7.5}]}}),
            json!({"sum": {"dataPoints": [{"timeUnixNano": false, "asDouble": 1.0}]}}),
            json!({"histogram": {"dataPoints": [{"timeUnixNano": "1", "count": "-1"}]}}),
            json!({"histogram": {"dataPoints": [{"timeUnixNano": "1", "count": null}]}}),
        ] {
            assert!(metric_points(&metric).is_err(), "{metric}");
        }
    }

    #[test]
    fn what_the_mapping_documents_compares_clean_and_every_damage_is_caught() {
        let traces = collected();
        assert_eq!(compare(FIXTURE, &traces).unwrap(), Vec::<String>::new());
        assert_eq!(bites(FIXTURE, &traces).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn the_attribute_type_negative_control_keeps_the_same_text() {
        let mut docs = [serde_json::from_str(&collected()).unwrap()];
        damage("a changed attribute type", &mut docs).unwrap();
        let span = span_refs(&mut docs[0]).into_iter().next().unwrap();
        assert_eq!(
            span["attributes"],
            json!([
                attr("busbar.zone", json!({"stringValue": "main"})),
                attr("busbar.lane", json!({"stringValue": "7"})),
            ])
        );
    }

    #[test]
    fn a_shifted_timestamp_a_wrong_resource_and_a_missing_span_are_reported() {
        let shifted = collected().replace("1700000000000100000", "1700000000000100001");
        let problems = compare(FIXTURE, &shifted).unwrap();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("span two: start arrived as")),
            "{problems:?}"
        );
        let wrong =
            collected().replace(r#"{"stringValue":"busbar"}"#, r#"{"stringValue":"other"}"#);
        assert!(compare(FIXTURE, &wrong)
            .unwrap()
            .iter()
            .any(|p| p.contains("not service.name=busbar")));
        assert!(compare(FIXTURE, "")
            .unwrap()
            .iter()
            .any(|p| p.contains("never arrived")));
    }

    #[test]
    fn the_tally_counts_each_fixture_span_that_arrived_intact_and_every_unexpected_one() {
        let traces = collected();
        assert_eq!(tally(FIXTURE, &traces).unwrap(), (3, 3));
        let shifted = traces.replace("1700000000000100000", "1700000000000100001");
        assert_eq!(tally(FIXTURE, &shifted).unwrap(), (2, 3));
        let wrong = traces.replace(r#"{"stringValue":"busbar"}"#, r#"{"stringValue":"other"}"#);
        assert_eq!(tally(FIXTURE, &wrong).unwrap(), (0, 3));
        assert_eq!(tally(FIXTURE, "").unwrap(), (0, 3));
        // a span id the fixture never sent: the sent span is missing and the stranger is counted
        let changed = traces.replace("00000000000000b5", "ffffffffffffffff");
        assert_eq!(tally(FIXTURE, &changed).unwrap(), (2, 4));
        // every span delivered twice: none arrived exactly once
        assert_eq!(
            tally(FIXTURE, &format!("{traces}{traces}")).unwrap(),
            (0, 3)
        );
    }

    #[test]
    fn the_counts_and_an_unreadable_file_are_reported_as_the_suite_reads_them() {
        let dir = std::env::temp_dir().join(format!("otlp-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (traces, fixture) = (dir.join("t.json"), dir.join("f.jsonl"));
        std::fs::write(&traces, collected()).unwrap();
        std::fs::write(&fixture, FIXTURE).unwrap();
        let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
        assert_eq!(run("count", &[path(&traces)]), ("3\n".to_string(), true));
        assert_eq!(run("want", &[path(&fixture)]), ("3\n".to_string(), true));
        assert_eq!(
            run("tally", &[path(&fixture), path(&traces)]),
            ("3 3\n".to_string(), true)
        );
        let (report, clean) = run("compare", &[path(&fixture), path(&dir.join("absent"))]);
        assert!(
            !clean && report.starts_with("FAIL: cannot evaluate OTLP collector output: OSError"),
            "{report}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
