// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink's own suite: the OTLP encoding (checked against the OpenTelemetry project's generated
//! types) and the URL credential helpers. What each delivery answers and logs, and what the settings
//! refuse, is `otlp_tests.rs`; the conformance runner drives the built plugin with
//! `testing/conformance/cases.toml` (and `busbar-export-otlp-plugin`'s `tests/wire_golden.rs`).

use super::*;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{any_value, AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{span::SpanKind, ResourceSpans, ScopeSpans, Span};
use prost::Message as _;
use serde_json::json;

/// The suite's view of the percent-decoder, over text.
fn percent_decode(s: &str) -> Vec<u8> {
    userinfo::percent_decode(s.as_bytes()).to_vec()
}

/// The Basic value of a split, as plain text.
fn authorization(split: (String, Option<SecureVec>)) -> (String, Option<String>) {
    (
        split.0,
        split.1.map(|value| userinfo::text(&value).to_string()),
    )
}

/// Standard base64 (RFC 4648 §4, `=`-padded) through the `base64` crate: the suite's independent
/// check of the Basic credential the SDK encodes.
pub(crate) fn base64(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

/// The parts an endpoint cuts from foreign text for `url`, as `Endpoint::of` asks for them.
fn secret_parts(url: &str) -> Vec<SecureVec> {
    let (clean, authorization) = split_credentials(url);
    super::secret_parts(url, &clean, authorization.as_deref())
}

/// A delivered batch as the host writes it: one generic `TEXT` record per line, the body exactly the line.
pub(crate) fn records<'a>(lines: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut batch = Vec::new();
    for line in lines {
        batch.extend_from_slice(&1u16.to_ne_bytes());
        batch.extend_from_slice(&[0, 0]);
        batch.extend_from_slice(
            &u32::try_from(line.len())
                .expect("a short line")
                .to_ne_bytes(),
        );
        batch.extend_from_slice(line);
        batch.resize(batch.len().next_multiple_of(8), 0);
    }
    batch
}

/// The request the sink's one pipeline ([`otlp::batch_body`]) builds for `records`, each its own
/// record, as the host hands a `traces` batch.
fn export_request<'a>(records: impl IntoIterator<Item = &'a serde_json::Value>) -> Option<Vec<u8>> {
    let lines: Vec<String> = records.into_iter().map(ToString::to_string).collect();
    let batch = self::records(lines.iter().map(String::as_bytes));
    otlp::batch_body(&batch)
        .expect("records")
        .body
        .map(|body| body.to_vec())
}

/// Whether the sink takes `record` as a span (it has a usable span identity).
fn is_span(record: &serde_json::Value) -> bool {
    export_request([record]).is_some()
}

#[test]
fn parseable_url_fragments_stay_out_of_diagnostics_even_when_echoed_separately() {
    let url = "https://collector.example/v1/traces#fragment%2Dcredential";
    assert!(ambiguous_url(url).is_none());
    assert_eq!(log_target(url), "https://collector.example/v1/traces");
    let endpoint = otlp::Endpoint::of(&OtlpSettings { url: url.into() });
    assert!(!format!("{endpoint:?}").contains("fragment"));
    let parts = secret_parts(url);
    assert_eq!(
        scrub("failure fragment%2Dcredential fragment-credential", &parts),
        "failure *** ***"
    );
}

fn kv(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.into())),
        }),
        ..Default::default()
    }
}

/// The request the publisher's types say one span is.
fn expected(span: Span) -> ExportTraceServiceRequest {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "busbar")],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: "busbar".into(),
                    ..Default::default()
                }),
                spans: vec![span],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}

/// Decode `bytes` with the OpenTelemetry project's own types, and require that re-encoding the
/// decoded message reproduces them BYTE FOR BYTE — so the encoding is the proto's canonical one,
/// not merely one a lenient decoder accepts.
fn decoded(bytes: &[u8]) -> ExportTraceServiceRequest {
    let request = ExportTraceServiceRequest::decode(bytes).expect("an OTLP request");
    assert_eq!(request.encode_to_vec(), bytes, "the canonical encoding");
    request
}

/// A child span, every field the `traces` stream produces: each lands in its OTLP field.
#[test]
fn a_traces_record_is_one_otlp_span_every_field_in_its_place() {
    let record = json!({
        "trace_id": "000000000000002a", "span_id": "00000000000000ff",
        "parent_span_id": "000000000000002a", "name": "adhoc",
        "start": 1_700_000_000_123_456u64, "duration_us": 250,
        "zone": "p1", "source": "alpha", "op": "run", "lane": "l0",
        "backend": "mock", "label": "m1",
    });
    let bytes = export_request([&record]).expect("a span");
    let mut trace_id = vec![0u8; 15];
    trace_id.push(0x2a);
    let span = Span {
        trace_id,
        span_id: vec![0, 0, 0, 0, 0, 0, 0, 0xff],
        parent_span_id: vec![0, 0, 0, 0, 0, 0, 0, 0x2a],
        name: "adhoc".into(),
        kind: SpanKind::Internal as i32,
        start_time_unix_nano: 1_700_000_000_123_456_000,
        end_time_unix_nano: 1_700_000_000_123_706_000,
        attributes: vec![
            kv("busbar.backend", "mock"),
            kv("busbar.label", "m1"),
            kv("busbar.lane", "l0"),
            kv("busbar.op", "run"),
            kv("busbar.source", "alpha"),
            kv("busbar.zone", "p1"),
        ],
        ..Default::default()
    };
    assert_eq!(decoded(&bytes), expected(span));
}

/// A root span carries no parent and only the attributes it has; an empty attribute value is
/// still the attribute (its `oneof` member is set).
#[test]
fn a_root_span_has_no_parent_and_only_its_own_attributes() {
    let record = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000007", "name": "forward",
        "start": 5, "duration_us": 0, "pool": "", "op": "chat",
    });
    let bytes = export_request([&record]).expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    assert!(span.parent_span_id.is_empty());
    assert_eq!(
        span.attributes,
        vec![kv("busbar.op", "chat"), kv("busbar.pool", "")]
    );
    assert_eq!(
        (span.start_time_unix_nano, span.end_time_unix_nano),
        (5000, 5000)
    );
}

#[test]
fn custom_attribute_namespaces_preserve_standard_keys_and_colliding_values() {
    let span = span_of(&full(json!({"attributes": [
        {"key": "pool", "value": "bare"},
        {"key": "busbar.pool", "value": "qualified"},
        {"key": "busbar.original.706f6f6c", "value": "reserved"},
        {"key": "http.request.method", "value": "GET"},
        {"key": "target", "value": "kernel"},
    ]})))
    .unwrap();
    assert_eq!(
        span.attributes,
        vec![
            kv("busbar.original.706f6f6c.original", "bare"),
            kv("busbar.pool", "qualified"),
            kv("busbar.original.706f6f6c", "reserved"),
            kv("http.request.method", "GET"),
            kv("busbar.target", "kernel"),
        ]
    );
}

/// A qualified key repeated in a span's or an event's attribute list is sent once, its last value
/// in its last place: OTLP attribute keys MUST be unique.
#[test]
fn a_repeated_qualified_key_is_one_attribute_with_its_last_value() {
    let list = json!([
        {"key": "http.request.method", "value": "GET"},
        {"key": "pool", "value": "p1"},
        {"key": "http.request.method", "value": "POST"},
    ]);
    let span = span_of(&full(json!({
        "attributes": list,
        "events": [{"time_ns": 3, "name": "e", "attributes": list}],
    })))
    .unwrap();
    let want = [kv("busbar.pool", "p1"), kv("http.request.method", "POST")];
    assert_eq!(span.attributes, want);
    assert_eq!(span.events[0].attributes, want);
    assert_eq!(span.dropped_attributes_count, 1);
    assert_eq!(span.events[0].dropped_attributes_count, 1);
}

/// The most `.original` suffixes the documented rule gives one escaped name; a later copy is not
/// sent.
const MAX_ORIGINAL_SUFFIXES: usize = 16;

/// The names the documented rule gives `keys`, written out with no shortcut: every key is compared
/// with every other.
fn named_by_the_rule(keys: &[String]) -> Vec<String> {
    let hex = |key: &str| key.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let mut names = Vec::new();
    for (at, key) in keys.iter().enumerate() {
        if key.contains('.') {
            if !keys[at + 1..].contains(key) {
                names.push(key.clone());
            }
            continue;
        }
        let earlier = keys[..at].iter().filter(|before| *before == key).count();
        let qualified = keys.contains(&format!("busbar.{key}"));
        if !qualified && earlier == 0 {
            names.push(format!("busbar.{key}"));
            continue;
        }
        let mut skip = if qualified { earlier } else { earlier - 1 };
        let mut times = 0;
        let name = loop {
            let name = format!("busbar.original.{}{}", hex(key), ".original".repeat(times));
            if !keys.contains(&name) {
                if skip == 0 {
                    break name;
                }
                skip -= 1;
            }
            times += 1;
        };
        if times <= MAX_ORIGINAL_SUFFIXES {
            names.push(name);
        }
    }
    names
}

/// Every attribute list is named as the rule names it: lists with no namesake and no namespaced
/// key (the usual ones, where nothing is searched), keys that share their one-byte hash without
/// being equal, repeated keys, keys whose `busbar.` and `busbar.original.` names are taken, and
/// lists longer than the 256 hashes there are.
#[test]
fn every_attribute_is_named_as_the_rule_names_it() {
    let hash = |key: &str| {
        key.bytes()
            .fold(0u8, |h, b| h.wrapping_mul(31).wrapping_add(b))
    };
    let plain: Vec<String> = (0..40).map(|n| format!("attribute_{n:02}")).collect();
    let crowd: Vec<String> = (0..600).map(|n| format!("k{n}")).collect();
    let twins: Vec<String> = crowd
        .iter()
        .filter(|key| hash(key) == hash("k0"))
        .take(4)
        .cloned()
        .collect();
    assert!(twins.len() > 1, "keys that share a hash and are not equal");
    let words = |text: &str| -> Vec<String> { text.split(' ').map(str::to_string).collect() };
    let lists = [
        plain,
        crowd,
        twins.clone(),
        [twins.clone(), twins].concat(),
        words("pool pool pool busbar.pool lane"),
        words("pool busbar.pool busbar.original.706f6f6c pool http.request.method pool"),
        words("busbar.original.706f6f6c busbar.original.706f6f6c.original pool pool pool"),
        words("lane pool lane busbar.lane pool lane model"),
        words("a.b a.b pool busbar.x x x"),
        vec!["pool".to_string(); MAX_ORIGINAL_SUFFIXES + 5],
        [
            words("busbar.pool busbar.original.706f6f6c.original"),
            vec!["pool".to_string(); MAX_ORIGINAL_SUFFIXES + 2],
        ]
        .concat(),
    ];
    for keys in lists {
        let attributes: Vec<serde_json::Value> = keys
            .iter()
            .map(|key| json!({"key": key, "value": "v"}))
            .collect();
        let span = span_of(&full(json!({ "attributes": attributes }))).unwrap();
        let got: Vec<String> = span.attributes.into_iter().map(|kv| kv.key).collect();
        assert_eq!(got, named_by_the_rule(&keys), "{keys:?}");
    }
}

#[test]
fn an_attribute_keeps_the_type_the_record_states() {
    let record = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000008", "name": "forward_once",
        "start": 5, "duration_us": 0, "pool": "p", "ingress": true, "op": 0.5, "lane": 3,
        "provider": 0, "model": -2,
    });
    let bytes = export_request([&record]).expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    let typed = |key: &str, value: any_value::Value| KeyValue {
        key: key.into(),
        value: Some(AnyValue { value: Some(value) }),
        ..Default::default()
    };
    assert_eq!(
        span.attributes,
        vec![
            typed("busbar.ingress", any_value::Value::BoolValue(true)),
            typed("busbar.lane", any_value::Value::IntValue(3)),
            typed("busbar.model", any_value::Value::IntValue(-2)),
            typed("busbar.op", any_value::Value::DoubleValue(0.5)),
            kv("busbar.pool", "p"),
            typed("busbar.provider", any_value::Value::IntValue(0)),
        ]
    );
}

#[test]
fn a_full_span_record_is_the_span() {
    use opentelemetry_proto::tonic::common::v1::ArrayValue;
    use opentelemetry_proto::tonic::trace::v1::{span::Event, status::StatusCode, Status};
    let record = json!({
        "trace_id": "0000000000000001", "span_id": "0000000000000002", "name": "projected",
        "start": 1, "duration_us": 1, "pool": "projected",
        "span": {
            "trace_id": "0000000000000007", "span_id": "0000000000000008",
            "parent_span_id": "0000000000000007", "name": "forward",
            "start_ns": 1_000_000_123u64, "end_ns": 1_000_000_456u64,
            "attributes": [
                {"key": "thread.id", "value": 3},
                {"key": "target", "value": "busbar::proxy::engine"},
                {"key": "request_id", "value": "7"},
                {"key": "e.chain", "value": ["a", "b"]},
                {"key": "busy_ns", "value": 0}
            ],
            "events": [
                {"name": "broke", "time_ns": 1_000_000_200u64,
                 "attributes": [{"key": "level", "value": "ERROR"}]}
            ],
            "status": {"code": "error", "message": "boom"}
        }
    });
    let bytes = export_request([&record]).expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    let typed = |key: &str, value: any_value::Value| KeyValue {
        key: key.into(),
        value: Some(AnyValue { value: Some(value) }),
        ..Default::default()
    };
    let text = |s: &str| AnyValue {
        value: Some(any_value::Value::StringValue(s.into())),
    };
    assert_eq!(span.name, "forward");
    assert_eq!(span.span_id, vec![0, 0, 0, 0, 0, 0, 0, 8]);
    assert_eq!(span.parent_span_id, vec![0, 0, 0, 0, 0, 0, 0, 7]);
    assert_eq!(
        (span.start_time_unix_nano, span.end_time_unix_nano),
        (1_000_000_123, 1_000_000_456)
    );
    assert_eq!(
        span.attributes,
        vec![
            typed("thread.id", any_value::Value::IntValue(3)),
            kv("busbar.target", "busbar::proxy::engine"),
            kv("busbar.request_id", "7"),
            typed(
                "e.chain",
                any_value::Value::ArrayValue(ArrayValue {
                    values: vec![text("a"), text("b")],
                }),
            ),
            typed("busbar.busy_ns", any_value::Value::IntValue(0)),
        ]
    );
    assert_eq!(
        span.events,
        vec![Event {
            time_unix_nano: 1_000_000_200,
            name: "broke".into(),
            attributes: vec![kv("busbar.level", "ERROR")],
            ..Default::default()
        }]
    );
    assert_eq!(
        span.status,
        Some(Status {
            message: "boom".into(),
            code: StatusCode::Error as i32,
        })
    );
}

#[test]
fn a_record_without_a_span_identity_encodes_to_nothing() {
    for record in [
        json!({"span_id": "0000000000000001", "name": "x"}),
        json!({"trace_id": "0000000000000001", "name": "x"}),
        json!({"trace_id": "0000000000000000", "span_id": "0000000000000001"}),
        json!({"trace_id": "not-hex", "span_id": "0000000000000001"}),
        json!({"trace_id": "00000000000000001", "span_id": "0000000000000001"}),
        json!({"trace_id": 1, "span_id": "0000000000000001"}),
        json!({"trace_id": "2a", "span_id": "0000000000000001"}),
        json!({"trace_id": "0000000000000001", "span_id": "ff"}),
        json!({"trace_id": "+00000000000002a", "span_id": "0000000000000001"}),
    ] {
        assert_eq!(export_request([&record]), None, "{record}");
    }
}

/// A batch is ONE request: each record that is a span, in batch order; a record that is none adds
/// nothing.
#[test]
fn a_batch_is_one_request_carrying_each_span_in_order() {
    let records = [
        json!({"trace_id": "0000000000000001", "span_id": "0000000000000002", "name": "a"}),
        json!({"name": "no identity"}),
        json!({"trace_id": "0000000000000001", "span_id": "0000000000000003", "name": "b"}),
    ];
    let request = decoded(&export_request(&records).expect("two spans"));
    let spans = &request.resource_spans[0].scope_spans[0].spans;
    let names: Vec<_> = spans.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
    assert!(!is_span(&records[1]));

    assert_eq!(export_request([&records[0]]), export_request(&records[..1]));
}

#[test]
fn a_plus_after_percent_is_not_an_escape() {
    assert_eq!(percent_decode("ab%+41cd"), b"ab%+41cd");
    assert_eq!(
        authorization(split_credentials("https://u:ab%+41cd@collector.example/v1")).1,
        Some(format!("Basic {}", base64(b"u:ab%+41cd")))
    );
}

#[test]
fn the_small_encoders_match_their_standards() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
    assert_eq!(percent_decode("a%20b%zz%4"), b"a b%zz%4");
    assert_eq!(
        authorization(split_credentials("http://localhost:4318/v1/traces")),
        ("http://localhost:4318/v1/traces".into(), None)
    );
    assert_eq!(
        mask_url("https://u:p@collector.example/v1").as_slice(),
        b"https://***@collector.example/v1"
    );
    assert_eq!(mask_url("not a url").as_slice(), b"not a url");
    assert_eq!(
        mask_url("https://tok@collector.example/v1").as_slice(),
        b"https://***@collector.example/v1"
    );
    assert_eq!(
        mask_url("https://:p@collector.example/v1").as_slice(),
        b"https://***@collector.example/v1"
    );
    assert_eq!(
        mask_url("https://collector.example/v1?code=x&key=y").as_slice(),
        b"https://collector.example/v1?code=***&key=***"
    );
}

/// The credential split (moved with the exporter from busbar's composition root, K9e-2): whatever
/// userinfo the endpoint carries — both halves, the password alone, the user alone, percent-encoded
/// — leaves the URL and becomes `Authorization: Basic base64(user:pass)`; an endpoint with none is
/// untouched and authenticates with nothing.
#[test]
fn every_shape_of_userinfo_leaves_the_url_for_a_basic_header() {
    // Obviously synthetic userinfo, and each expected header built at runtime by the independent
    // `base64` crate (itself pinned to RFC 4648 vectors below): no credential-shaped literal.
    let (user, pass) = ("test-only-user", "test-only-pass");
    let basic = |userinfo: String| Some(format!("Basic {}", base64(userinfo.as_bytes())));
    let cases = [
        (
            format!("https://{user}:{pass}@collector.example.com:4318/v1/traces"),
            "https://collector.example.com:4318/v1/traces",
            basic(format!("{user}:{pass}")),
        ),
        (
            format!("https://:{pass}@host:4318/v1/traces"),
            "https://host:4318/v1/traces",
            basic(format!(":{pass}")),
        ),
        (
            format!("https://{user}@host:4318/v1/traces"),
            "https://host:4318/v1/traces",
            basic(format!("{user}:")),
        ),
        (
            format!("https://{user}:{pass}%40with%3Aescapes@host/v1/traces"),
            "https://host/v1/traces",
            basic(format!("{user}:{pass}@with:escapes")),
        ),
        (
            format!(" hTt\tPs:/\n\\{user}%2Fwest:{pass}@[::1]:4318/v1/traces"),
            "https://[::1]:4318/v1/traces",
            basic(format!("{user}/west:{pass}")),
        ),
        (
            "https://collector.example.com:4318/v1/traces".to_string(),
            "https://collector.example.com:4318/v1/traces",
            None,
        ),
        (
            "http://localhost:4318".to_string(),
            "http://localhost:4318",
            None,
        ),
    ];
    for (endpoint, clean, want_auth) in cases {
        assert!(ambiguous_url(&endpoint).is_none(), "{endpoint:?}");
        let (got_clean, got_auth) = authorization(split_credentials(&endpoint));
        assert_eq!(
            (got_clean.as_str(), got_auth.as_deref()),
            (clean, want_auth.as_deref()),
            "{endpoint}"
        );
    }
    for (input, want) in [
        (&b"foob"[..], "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(input), want);
    }
}

#[test]
fn raw_http_authority_keeps_whitespace_after_the_last_separator() {
    for (url, authority, tail) in [
        (
            "https:/\n\\\r[::1]:4318/v1/traces",
            "\r[::1]:4318",
            "/v1/traces",
        ),
        (
            "https:\tcollector.example/v1/%40traces",
            "\tcollector.example",
            "/v1/%40traces",
        ),
    ] {
        let parsed = parsed_url(url).expect("valid collector endpoint");
        assert_eq!(http_authority(url, &parsed), Some((authority, tail)));
        assert!(ambiguous_url(url).is_none(), "{url:?}");
    }
}

/// A password with an unescaped `/`, `?` or `#` makes the url unparsable (the text before it reads as
/// a port) and ends a first-delimiter "authority" inside the password: the userinfo cut must still
/// remove the whole password from the log form, the dial target and the settings Debug.
#[test]
fn an_unescaped_delimiter_in_a_password_does_not_defeat_the_userinfo_cut() {
    for (url, secret) in [
        ("https://user:ab/cd==@collector.example/v1/traces", "ab/cd"),
        ("https://user:ab#cd==@collector.example/v1/traces", "ab#cd"),
        ("https://user:ab?cd==@collector.example/v1/traces", "ab?cd"),
    ] {
        assert!(url::Url::parse(url).is_err(), "{url} must be unparsable");
        let masked = mask_url(url);
        let masked = std::str::from_utf8(masked.as_slice()).expect("masked URL is UTF-8");
        assert!(!masked.contains(secret), "mask_url leaked: {masked}");
        let (clean, auth) = split_credentials(url);
        assert!(!clean.contains(secret), "split_credentials leaked: {clean}");
        assert!(auth.is_none());
        let debug = format!(
            "{:?}",
            config::OtlpSettings {
                url: url.to_string()
            }
        );
        assert!(!debug.contains(secret), "Debug leaked: {debug}");
    }
}

#[test]
fn a_userinfos_escaped_octets_reach_the_collector_as_they_are() {
    let (clean, auth) = authorization(crate::split_credentials(
        "https://u:p%FFw@collector.example/v1/traces",
    ));
    assert_eq!(clean, "https://collector.example/v1/traces");

    assert_eq!(auth.as_deref(), Some("Basic dTpw/3c="));
}

#[test]
fn an_unparsable_url_keeps_its_userinfo_out_of_lines_debug_and_the_target() {
    let url = "https://ops:hunter2@collector.example:99999/v1/traces";
    assert!(url::Url::parse(url).is_err(), "the fixture does not parse");
    assert_eq!(
        mask_url(url).as_slice(),
        b"https://***@collector.example:99999/v1/traces"
    );
    let (collector, auth) = crate::split_credentials(url);
    assert!(!collector.contains("hunter2"), "{collector}");
    assert!(auth.is_none());
    let settings = OtlpSettings { url: url.into() };
    let endpoint = otlp::Endpoint::of(&settings);
    for text in [format!("{endpoint:?}"), format!("{settings:?}")] {
        assert!(!text.contains("hunter2"), "{text}");
    }
}

/// The `Span` the sink encodes `record` as, through the request it builds.
fn span_of(record: &serde_json::Value) -> Option<Span> {
    let bytes = export_request([record])?;
    Some(decoded(&bytes).resource_spans[0].scope_spans[0].spans[0].clone())
}

fn full(extra: serde_json::Value) -> serde_json::Value {
    let mut span = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000008", "name": "n",
        "start_ns": 1, "end_ns": 2,
    });
    for (k, v) in extra.as_object().unwrap() {
        span[k] = v.clone();
    }
    json!({ "span": span })
}

#[test]
fn invalid_full_intervals_are_counted_without_affecting_the_next_span() {
    let mut missing_end = full(json!({}));
    missing_end["span"]
        .as_object_mut()
        .unwrap()
        .remove("end_ns");
    let lines = [
        missing_end,
        full(json!({"start_ns": "1"})),
        full(json!({"end_ns": false})),
        full(json!({"start_ns": 3})),
        full(json!({"start_ns": 2})),
    ]
    .map(|v| v.to_string());
    let batch = otlp::batch_body(&records(lines.iter().map(String::as_bytes))).unwrap();
    assert_eq!(batch.lines, 5);
    assert_eq!(batch.notes().count(), 1);
    let note = batch.notes().next().unwrap();
    assert_eq!(note.error, 7144);
    assert!(note.text.contains("records=4") && note.text.contains("start_ns <= end_ns"));
    let request = decoded(&batch.body.unwrap());
    let spans = &request.resource_spans[0].scope_spans[0].spans;
    assert_eq!(spans.len(), 1);
    assert_eq!(
        (spans[0].start_time_unix_nano, spans[0].end_time_unix_nano),
        (2, 2)
    );
}

#[test]
fn invalid_events_and_excess_event_attributes_have_separate_drop_counts() {
    let attrs = vec![json!({"key": "pool", "value": 1}); MAX_ORIGINAL_SUFFIXES + 3];
    let span = span_of(&full(json!({"events": [
        null, false, [], {}, {"name": ""}, {"name": 1},
        {"name": "kept", "time_ns": 2, "attributes": attrs},
    ]})))
    .unwrap();
    assert_eq!(span.dropped_events_count, 6);
    assert_eq!(span.dropped_attributes_count, 0);
    assert_eq!(span.events.len(), 1);
    assert_eq!(span.events[0].name, "kept");
    assert_eq!(span.events[0].attributes.len(), MAX_ORIGINAL_SUFFIXES + 2);
    assert_eq!(span.events[0].dropped_attributes_count, 1);
}

#[test]
fn projected_member_index_resets_between_lines_and_keeps_last_reserved_values() {
    let first = br#"{"span":{},"trace_id":"bad","trace_id":"0000000000000007","span_id":"0000000000000008","name":"old","start":5,"duration_us":3,"attr.x":"keep","y":"second","x":"gone","x":null,"name":"last","start":2,"span":null}"#;
    let second = br#"{"trace_id":"0000000000000007","span_id":"0000000000000009","x":"next"}"#;
    let batch = otlp::batch_body(&records([first.as_slice(), second.as_slice()])).unwrap();
    let request = decoded(&batch.body.unwrap());
    let spans = &request.resource_spans[0].scope_spans[0].spans;
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].name, "last");
    assert_eq!(
        (spans[0].start_time_unix_nano, spans[0].end_time_unix_nano),
        (2_000, 5_000)
    );
    assert_eq!(
        spans[0].attributes,
        [kv("busbar.x", "keep"), kv("busbar.y", "second")]
    );
    assert_eq!(spans[1].attributes, [kv("busbar.x", "next")]);
}

/// A full span record's status: absent and `unset` are the empty status (code 0, no message); an
/// error with no message is code ERROR with an empty message; an error's message is kept.
#[test]
fn a_full_span_records_status_is_empty_unless_it_is_an_error() {
    let status =
        |extra: serde_json::Value| span_of(&full(extra)).unwrap().status.unwrap_or_default();
    for unset in [json!({}), json!({"status": {"code": "unset"}})] {
        let s = status(unset);
        assert_eq!((s.code, s.message.as_str()), (0, ""), "{s:?}");
    }
    let s = status(json!({"status": {"code": "error"}}));
    assert_eq!((s.code, s.message.as_str()), (2, ""), "{s:?}");
    let s = status(json!({"status": {"code": "error", "message": "boom"}}));
    assert_eq!((s.code, s.message.as_str()), (2, "boom"), "{s:?}");
}

/// Real ids are high-entropy: the 16 hex digits are the exact 8 big-endian bytes (the trace id
/// after 8 zero bytes), on the projected path and the full span's.
#[test]
fn high_entropy_ids_encode_to_their_exact_bytes() {
    let tail = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
    let mut trace = vec![0u8; 8];
    trace.extend_from_slice(&tail);
    let parent = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
    let ids = json!({
        "trace_id": "a1b2c3d4e5f60718", "span_id": "fedcba9876543210",
        "parent_span_id": "fedcba9876543210",
    });
    let mut projected = json!({"name": "n"});
    for (k, v) in ids.as_object().unwrap() {
        projected[k] = v.clone();
    }
    let spanned = json!({"span": {"name": "n", "trace_id": ids["trace_id"], "span_id": ids["span_id"],
        "parent_span_id": ids["parent_span_id"], "start_ns": 1, "end_ns": 2}});
    for record in [projected, spanned] {
        let span = span_of(&record).expect("a span");
        assert_eq!(span.trace_id, trace);
        assert_eq!(span.span_id, parent);
        assert_eq!(span.parent_span_id, parent);
    }
}

/// Projected-attribute edges: a JSON null is no attribute; an integer past `i64::MAX` (which no
/// `int_value` holds) is its decimal digits as a `string_value`, as 1.5.5 wrote a `u64` field,
/// never a wrapped negative `int_value`, on the projected path and the full span's; a `start` near
/// `u64::MAX` saturates instead of overflowing. RED before: `op` was `int_value` -1.
#[test]
fn projected_attribute_and_time_edges() {
    let record = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000008", "name": "n",
        "start": u64::MAX, "duration_us": u64::MAX,
        "pool": null, "ingress": "i", "op": 18446744073709551615u64,
    });
    let span = span_of(&record).expect("a span");
    assert_eq!(
        span.attributes,
        vec![
            kv("busbar.ingress", "i"),
            kv("busbar.op", "18446744073709551615")
        ]
    );
    assert_eq!(span.start_time_unix_nano, u64::MAX);
    assert_eq!(span.end_time_unix_nano, u64::MAX);
    let span = span_of(&full(json!({
        "attributes": [
            {"key": "big", "value": 9223372036854775808u64},
            {"key": "max", "value": i64::MAX},
        ],
    })))
    .expect("a full span");
    assert_eq!(
        span.attributes,
        vec![
            kv("busbar.big", "9223372036854775808"),
            KeyValue {
                key: "busbar.max".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::IntValue(i64::MAX)),
                }),
                ..Default::default()
            },
        ]
    );
}

/// The `span` member wins: malformed ids in it are no span even beside valid projected ids; with
/// both valid, the span member's name is the span's.
#[test]
fn the_span_member_wins_over_projected_fields() {
    let bad = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000008", "name": "projected",
        "span": {"trace_id": "nothex", "span_id": "0000000000000009", "name": "full", "start_ns": 1, "end_ns": 2},
    });
    assert!(span_of(&bad).is_none());
    assert!(!is_span(&bad));
    assert!(export_request([&bad]).is_none());
    let both = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000008", "name": "projected",
        "span": {"trace_id": "0000000000000007", "span_id": "0000000000000009", "name": "full", "start_ns": 1, "end_ns": 2},
    });
    assert_eq!(span_of(&both).unwrap().name, "full");
}

#[test]
fn a_null_attribute_is_omitted_and_a_null_array_item_is_an_empty_any_value() {
    let span = span_of(&full(json!({
        "attributes": [
            {"key": "x", "value": null},
            {"key": "kept", "value": "v"},
            {"key": "arr", "value": [1, null]},
        ],
        "events": [{"name": "e", "time_ns": 1, "attributes": [{"key": "y", "value": null}]}],
    })))
    .unwrap();
    let keys: Vec<&str> = span.attributes.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(keys, ["busbar.kept", "busbar.arr"], "{:?}", span.attributes);
    let Some(any_value::Value::ArrayValue(array)) = span.attributes[1].value.clone().unwrap().value
    else {
        panic!("an array value");
    };
    assert_eq!(array.values.len(), 2);
    assert_eq!(array.values[0].value, Some(any_value::Value::IntValue(1)));
    assert_eq!(array.values[1].value, None);
    assert!(span.events[0].attributes.is_empty(), "{:?}", span.events);
}

#[test]
fn log_target_masks_a_credential_in_its_fall_through_branches() {
    const KEY: &str = "CANARYfall7";

    for text in [KEY.to_string(), format!("//user:{KEY}@host/v1/traces")] {
        let shown = log_target(&text);
        assert!(!shown.contains(KEY), "{text}: {shown}");
        assert_eq!(shown, "***", "{text}");
    }

    for text in [
        format!("data:text/plain,{KEY}"),
        format!("mailto:ops:{KEY}@x"),
    ] {
        assert!(url::Url::parse(&text).is_ok(), "{text} parses");
        let shown = log_target(&text);
        assert!(!shown.contains(KEY), "{text}: {shown}");

        assert_eq!(shown, "***", "{text}");
    }

    let shown = log_target(&format!("https://user:{KEY}/x@host:99999/p/{KEY}"));
    assert!(!shown.contains(KEY), "{shown}");
}

/// A parsed url's nondefault path is `/***` and its query `?***`: a collector key may ride in
/// either. `/` and OTLP's own `/v1/traces` are shown as they are.
#[test]
fn log_target_masks_a_parsed_urls_path_and_query() {
    const KEY: &str = "CANARYpath3";
    for (text, want) in [
        (
            format!("https://c.example/{KEY}/v1/traces"),
            "https://c.example/***",
        ),
        (
            format!("https://c.example:4318/v1/traces?api-key={KEY}"),
            "https://c.example:4318/v1/traces?***",
        ),
        (
            format!("https://c.example/{KEY}?k={KEY}"),
            "https://c.example/***?***",
        ),
        ("https://c.example/".to_string(), "https://c.example"),
        (
            "https://c.example/v1/traces".to_string(),
            "https://c.example/v1/traces",
        ),
    ] {
        let shown = log_target(&text);
        assert!(!shown.contains(KEY), "{text}: {shown}");
        assert_eq!(shown, want, "{text}");
        let endpoint = otlp::Endpoint::of(&OtlpSettings { url: text.clone() });
        assert!(!format!("{endpoint:?}").contains(KEY), "{endpoint:?}");
    }
}

/// A hostless url that parses (`user:secret`, no `@`) names its first word as a scheme, and that
/// word may be the credential's front: a line shows it no more than an unparsed url's.
#[test]
fn a_hostless_urls_scheme_word_stays_out_of_lines() {
    for text in ["admin:CANARYhostless", "admin:CANARYhostless/v1/traces"] {
        assert!(ambiguous_url(text).is_none(), "{text} is accepted");
        let shown = log_target(text);
        assert!(!shown.contains("admin"), "{text}: {shown}");
        assert_eq!(shown, "***", "{text}");
        let endpoint = otlp::Endpoint::of(&OtlpSettings { url: text.into() });
        assert!(!format!("{endpoint:?}").contains("admin"), "{endpoint:?}");
    }
}

#[test]
fn a_percent_encoded_credential_is_scrubbed_in_both_forms() {
    let url = "https://opsuser:CANARY%40pw9@collector.example/v1/traces";
    let parts = secret_parts(url);
    for text in [
        "error sending request for url (https://opsuser:CANARY%40pw9@collector.example/v1/traces)",
        "bad credential CANARY@pw9 for the collector",
        "bad credential CANARY%40pw9 for the collector",
    ] {
        let out = scrub(text, &parts);
        assert!(
            !out.contains("CANARY") && !out.contains("pw9"),
            "{text} -> {out}"
        );
    }
}

#[test]
fn identity_validation_preserves_uppercase_ids_and_omits_invalid_parents() {
    for full in [false, true] {
        for parent in ["0000000000000000", "short", "nothexnothexnotx", ""] {
            let source = json!({
                "trace_id": "00000000000000AB", "span_id": "00000000000000CD",
                "parent_span_id": parent, "name": "identity"
            });
            let record = if full { self::full(source) } else { source };
            let request =
                decoded(&export_request([&record]).expect("span survives invalid parent"));
            let span = &request.resource_spans[0].scope_spans[0].spans[0];
            assert_eq!(span.trace_id, [vec![0; 15], vec![0xab]].concat());
            assert_eq!(span.span_id, [0, 0, 0, 0, 0, 0, 0, 0xcd]);
            assert!(span.parent_span_id.is_empty());
        }
        let zero = json!({"trace_id":"00000000000000ab", "span_id":"0000000000000000"});
        let zero = if full { json!({"span": zero}) } else { zero };
        assert_eq!(export_request([&zero]), None);
    }
}

/// The neutral JSON marker restores non-finite doubles on every typed attribute path.
#[test]
fn nonfinite_markers_decode_as_otlp_doubles() {
    for (marker, expected) in [
        ("NaN", f64::NAN),
        ("inf", f64::INFINITY),
        ("-inf", f64::NEG_INFINITY),
    ] {
        let value = json!({"$busbar_f64": marker});
        let span = span_of(&full(json!({
            "attributes": [{"key": "number", "value": value}],
            "events": [{"name": "event", "attributes": [{"key": "number", "value": value}]}],
        })))
        .expect("a full span");
        let projected = span_of(&json!({
            "trace_id": "0000000000000007", "span_id": "0000000000000008",
            "pool": value,
        }))
        .expect("a projected span");
        let array_span = span_of(&full(json!({
            "attributes": [{"key": "numbers", "value": [value]}],
        })))
        .expect("an array span");
        let Some(any_value::Value::ArrayValue(array)) = array_span.attributes[0]
            .value
            .as_ref()
            .unwrap()
            .value
            .as_ref()
        else {
            panic!("expected an OTLP array");
        };
        assert_eq!(span.attributes.len(), 1);
        assert_eq!(span.events[0].attributes.len(), 1);
        assert_eq!(projected.attributes.len(), 1);
        assert_eq!(array.values.len(), 1);
        for actual in [
            span.attributes[0].value.as_ref().unwrap(),
            span.events[0].attributes[0].value.as_ref().unwrap(),
            projected.attributes[0].value.as_ref().unwrap(),
            &array.values[0],
        ] {
            let Some(any_value::Value::DoubleValue(actual)) = actual.value.as_ref() else {
                panic!("{marker} must be an OTLP double, got {actual:?}");
            };
            if expected.is_nan() {
                assert!(actual.is_nan());
            } else {
                assert_eq!(actual.to_bits(), expected.to_bits());
            }
        }
    }
}

/// Only exact markers are special: strings and marker-like objects keep their old types.
#[test]
fn nonfinite_marker_collisions_remain_text() {
    for value in [
        json!("NaN"),
        json!("inf"),
        json!("-inf"),
        json!("{\"$busbar_f64\":\"NaN\"}"),
        json!({}),
        json!({"other": "NaN"}),
        json!({"$busbar_f64": "nan"}),
        json!({"$busbar_f64": "Infinity"}),
        json!({"$busbar_f64": "+inf"}),
        json!({"$busbar_f64": "-Infinity"}),
        json!({"$busbar_f64": "NaN "}),
        json!({"$busbar_f64": "1.5"}),
        json!({"$busbar_f64": null}),
        json!({"$busbar_f64": 1.5}),
        json!({"$busbar_f64": true}),
        json!({"$busbar_f64": ["NaN"]}),
        json!({"$busbar_f64": {"$busbar_f64": "NaN"}}),
        json!({"$busbar_f64": "NaN", "extra": null}),
        json!({"$busbar_f64": "inf", "extra": 1}),
        json!({"$busbar_f64": "-inf", "extra": false}),
        json!({"nested": {"$busbar_f64": "NaN"}}),
    ] {
        let expected = value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string());
        let span = span_of(&full(json!({
            "attributes": [{"key": "ordinary", "value": value}],
        })))
        .expect("a span");
        assert_eq!(span.attributes, vec![kv("busbar.ordinary", &expected)]);
    }
}

#[test]
fn nonfinite_marker_support_preserves_finite_numbers() {
    for value in [0.0, -0.0, 1.5, -2.5, f64::MIN, f64::MAX] {
        let span = span_of(&full(json!({
            "attributes": [{"key": "finite", "value": value}],
        })))
        .expect("a span");
        let Some(any_value::Value::DoubleValue(actual)) =
            span.attributes[0].value.as_ref().unwrap().value.as_ref()
        else {
            panic!("finite float must stay an OTLP double");
        };
        assert_eq!(actual.to_bits(), value.to_bits());
    }
}

/// The URL standard gives a userinfo no place beside an empty host or under `file:`, so such a url
/// does not parse: its userinfo is cut as an unparsed url's is, and no `Authorization` is made.
#[test]
fn a_userinfo_beside_no_host_or_under_file_is_cut_as_unparsed() {
    for (text, clean) in [
        ("custom://op:CANARYpw@/p?q", "custom:///p?q"),
        ("custom://op:CANARYpw@:9/p", "custom://:9/p"),
        ("file://u:CANARYpw@host/x", "file://host/x"),
    ] {
        assert!(url::Url::parse(text).is_err(), "{text}");
        assert_eq!(
            authorization(split_credentials(text)),
            (clean.to_string(), None),
            "{text}"
        );
        assert!(!carries_userinfo(text), "{text}");
    }
}

#[test]
fn credential_results_keep_the_shared_secure_owner() {
    use busbar_plugin_sdk::secure::SecureVec;

    let _: SecureVec = userinfo::percent_decode(b"owned%FFoctets");
    let _: Option<SecureVec> = userinfo::basic_authorization("owned", Some("credential"));
    let _: (String, Option<SecureVec>) = split_credentials("https://owned:credential@host/");
    let _: Vec<SecureVec> = secret_parts("https://owned:credential@host/");
    type Collected = Result<Option<(i64, prost::bytes::Bytes)>, prost::DecodeError>;
    let _: fn(SecureVec) -> Collected = proto::collector_response;
}

#[test]
fn secure_scrubbing_covers_prefixes_and_lossy_octets() {
    let parts = secret_parts("https://user:token%FFsuffix@collector.example/v1/traces");
    assert_eq!(
        scrub("token%FFsuffix token\u{fffd}suffix", &parts),
        "*** ***"
    );
    let parts = secret_parts("https://prefix:prefix-tail@collector.example/v1/traces");
    assert_eq!(scrub("prefix-tail prefix", &parts), "*** ***");
}

#[test]
fn scrub_merges_overlapping_matches_in_the_original_text() {
    let parts = ["éé", "éà", "sample", "*"].map(|part| SecureVec::from(part.as_bytes()));
    assert_eq!(
        scrub("before éééà sample after", &parts),
        "before *** *** after"
    );
}

#[test]
fn scrub_borrows_text_when_no_part_matches() {
    let parts = [SecureVec::from("sample".as_bytes())];
    assert!(matches!(
        scrub("collector warning", &parts),
        std::borrow::Cow::Borrowed("collector warning")
    ));
}

#[test]
fn path_and_query_candidates_are_split_before_decoding() {
    let parts = secret_parts(
        "https://collector.example/labels%2Fwest/blue+green?label=navy%26white&color=blue+green%2Byellow&label=navy%26white&empty=",
    );
    for expected in [
        "labels%2Fwest",
        "labels/west",
        "blue+green",
        "navy%26white",
        "navy&white",
        "blue+green%2Byellow",
        "blue+green+yellow",
        "blue green+yellow",
    ] {
        assert_eq!(
            parts
                .iter()
                .filter(|part| userinfo::text(part) == expected)
                .count(),
            1,
            "{expected}"
        );
    }
    for excluded in ["", "labels", "west", "navy", "white", "blue green", "color"] {
        assert!(!parts.iter().any(|part| userinfo::text(part) == excluded));
    }
}

#[test]
fn query_inventory_keeps_whole_fields_and_alternate_pair_values() {
    let query = "color=navy+blue;shade=pale%20green?accent=gold%2Bwhite&size=wide";
    assert_eq!(
        query_values(query).collect::<Vec<_>>(),
        [
            "navy+blue;shade=pale%20green?accent=gold%2Bwhite",
            "navy+blue",
            "pale%20green",
            "gold%2Bwhite",
            "wide",
        ]
    );
    let parts = secret_parts(&format!("https://collector.invalid/?{query}"));
    for expected in [
        "navy+blue;shade=pale green?accent=gold+white",
        "navy blue;shade=pale green?accent=gold+white",
        "navy blue",
        "pale green",
        "gold+white",
    ] {
        assert!(parts.iter().any(|part| userinfo::text(part) == expected));
    }
}

#[test]
fn the_authority_tail_decision_reads_the_source_for_https() {
    let parsed = parsed_url("https://parsed.invalid/colors/@blue").expect("parsed fixture");
    assert!(!has_at_after_authority(
        "https://source.invalid/colors/blue",
        &parsed
    ));
}

#[test]
fn basic_credentials_exclude_ascii_control_characters_from_both_fields() {
    for control in ["%00", "%1F", "%7F"] {
        let field = format!("example{control}");
        assert!(userinfo::basic_authorization(&field, Some("example")).is_none());
        assert!(userinfo::basic_authorization("example", Some(&field)).is_none());
    }
}

#[test]
fn guarded_lossy_text_matches_utf8_replacement_boundaries() {
    for bytes in [
        &b"valid"[..],
        &[0xff, b'a', 0xe2, 0x82],
        &[0xc0, 0xaf, b'b', 0xed, 0xa0, 0x80],
        &[0xf0, 0x90, 0x80, b'c', 0xe2, 0x82, 0xac],
    ] {
        assert_eq!(
            userinfo::text(&userinfo::lossy_text(bytes)),
            String::from_utf8_lossy(bytes)
        );
    }
}

#[path = "tests/generic_attrs.rs"]
mod generic_attrs;

#[test]
fn collector_partial_success_keeps_warning_and_rejection_diagnostics_distinct() {
    let endpoint = "https://collector.example/v1/traces";
    for (rejected, code, phrase) in [
        (-1, 7145, "negative rejected span count"),
        (0, 7145, "collector warned about this batch"),
        (2, 7143, "collector rejected part of this batch"),
    ] {
        let note = crate::cold::partial_note(endpoint, rejected, "fixture-detail");
        assert_eq!(note.level, busbar_plugin_sdk::host::level::WARN);
        assert_eq!(note.error, code);
        assert!(note.text.contains(endpoint));
        assert!(note.text.contains(phrase));
        assert!(note.text.contains("fixture-detail"));
    }
}

#[test]
fn otlp_gate_uses_its_staged_tool_directory_without_controller_capabilities() {
    use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

    let scratch = std::env::temp_dir().join(format!("otlp-staged-tools-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let tools = scratch.join("active tools");
    fs::create_dir_all(tools.join("otlp")).unwrap();
    let collector = tools.join("otlp/otelcol-contrib");
    let docker = scratch.join("docker");
    for stub in [collector, docker] {
        fs::write(&stub, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testing/otlp-conformance/run.sh");
    let out = scratch.join("out");
    let output = Command::new("/bin/bash")
        .arg(suite)
        .env_clear()
        .env(
            "PATH",
            std::env::join_paths([scratch.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
                .unwrap(),
        )
        .env("TMPDIR", &scratch)
        .env("CONFORMANCE_OUT", &out)
        .env("BUSBAR_CONFORMANCE_ACTIVE_TOOLS", tools)
        .output()
        .unwrap();
    let verdict = fs::read(out.join("verdict.json"));
    fs::remove_dir_all(scratch).unwrap();

    assert_eq!(output.status.code(), Some(1));
    let verdict: serde_json::Value = serde_json::from_slice(&verdict.unwrap()).unwrap();
    assert_eq!(verdict["status"], "fail");
    assert_eq!(
        verdict["reason"],
        "the controller did not stage the pinned telemetrygen executable"
    );
}

/// export-otlp PRODUCES busbar-semconv: its gate judges its spans against the registry in the commit under
/// test (the exact bytes `publish semconv` publishes from it, held to busbar-semconv.pin), never a published
/// copy. An off-pin or missing file is refused.
#[test]
fn weaver_gating_registry_is_the_in_tree_published_source() {
    use crate::weaver_rig::busbar_registry_from;
    use std::path::Path;
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testing/weaver-conformance/registry");
    let scratch = |label: &str| {
        let dir = std::env::temp_dir().join(format!(
            "busbar-otlp-semconv-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };

    let work = scratch("in-tree");
    let (dir, provenance) = busbar_registry_from(&work, &tree).unwrap();
    for name in ["manifest.yaml", "busbar.yaml"] {
        assert_eq!(
            std::fs::read(dir.join(name)).unwrap(),
            std::fs::read(tree.join(name)).unwrap()
        );
        assert!(provenance["sha256"][name].is_string(), "{provenance}");
    }
    assert_eq!(dir, work.join("gating/busbar-semconv-1.6.0"));
    assert_eq!(provenance["origin"], json!("ours"));
    assert_eq!(provenance["version"], json!("1.6.0"));
    assert!(
        provenance["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("in-tree")),
        "{provenance}"
    );
    let _ = std::fs::remove_dir_all(&work);

    // An edited registry file without a new pinned version is refused.
    let edited = scratch("edited-source");
    std::fs::copy(tree.join("manifest.yaml"), edited.join("manifest.yaml")).unwrap();
    std::fs::write(edited.join("busbar.yaml"), b"groups: []\n").unwrap();
    let work = scratch("edited");
    let error = busbar_registry_from(&work, &edited).unwrap_err();
    assert!(error.contains("checksum"), "{error}");
    let _ = std::fs::remove_dir_all(&work);

    // A missing file is refused, never filled from elsewhere.
    std::fs::remove_file(edited.join("busbar.yaml")).unwrap();
    let work = scratch("missing");
    let error = busbar_registry_from(&work, &edited).unwrap_err();
    assert!(error.contains("busbar.yaml"), "{error}");
    let _ = std::fs::remove_dir_all(&work);
    let _ = std::fs::remove_dir_all(&edited);
}

#[test]
fn split_credentials_canonicalizes_non_canonical_urls_without_userinfo() {
    for endpoint in [
        " https://collector.example/v1/traces",
        "ht\ttps://collector.example/v1/traces",
        "https://collector.example\\v1\\traces",
        "https:collector.example/v1/traces",
        "https:///collector.example/v1/traces",
    ] {
        let (clean, auth) = split_credentials(endpoint);
        assert_eq!(clean, "https://collector.example/v1/traces", "{endpoint:?}");
        assert!(auth.is_none(), "{endpoint:?}");
    }
    let (clean, auth) = split_credentials("http://localhost:4318");
    assert_eq!(clean, "http://localhost:4318");
    assert!(auth.is_none());
}

#[test]
fn literal_tab_cr_lf_in_userinfo_is_masked_cut_and_refused() {
    for url in [
        "https://u\t:p@collector.example/v1/traces",
        "https://u:p\r@collector.example/v1/traces",
        "https://\n:p@collector.example/v1/traces",
        "https://\t@collector.example/v1/traces",
    ] {
        assert_eq!(
            log_target(url),
            "https://***@collector.example/v1/traces",
            "{url:?}"
        );
        let (clean, auth) = split_credentials(url);
        assert_eq!(clean, "https://collector.example/v1/traces", "{url:?}");
        assert!(auth.is_none(), "{url:?}");
        let bag = serde_json::json!({ "url": url }).to_string();
        let fail = otlp::parsed(bag.as_bytes()).expect_err("control in userinfo refused");
        assert_eq!(fail.code(), busbar_plugin_sdk::typed::refused::R_CONFIG);
        assert!(fail.text().contains("url"), "{}", fail.text());
        assert!(
            !fail.text().contains("collector.example"),
            "{}",
            fail.text()
        );
    }
}

#[test]
fn mask_url_handles_post_at_open_queries_continuations_fragments_and_mixed_case() {
    assert_eq!(
        mask_url("https://host/?a=1@2&token=SECRET").as_slice(),
        b"https://***@2&token=***"
    );
    assert_eq!(
        mask_url("https://collector.example/v1?token=abc;tail?more&k=1").as_slice(),
        b"https://collector.example/v1?token=***;?&k=1"
    );
    assert_eq!(
        mask_url("https://collector.example/v1#token=SECRET").as_slice(),
        b"https://collector.example/v1#token=***"
    );
    assert_eq!(
        mask_url(
            "https://collector.example/v1?ToKeN=s1&Api_Key=s2&SeCrEt=s3&MyPaSs=s4&PWD=s5&xAuth=s6&Sig=s7&Credential=s8&SessionId=s9&authCode=s10&safe=ok"
        )
        .as_slice(),
        b"https://collector.example/v1?ToKeN=***&Api_Key=***&SeCrEt=***&MyPaSs=***&PWD=***&xAuth=***&Sig=***&Credential=***&SessionId=***&authCode=***&safe=ok"
    );
}

#[test]
fn canon_and_raw_json_handle_unsorted_duplicates_big_float_array_escapes_and_edge_numbers() {
    let mut d = doc::Doc::default();
    assert!(d.parse(br#"{"z":1,"a":2,"m":3,"a":4}"#));
    let mut out = Vec::new();
    assert!(d.root().unwrap().canonical(&mut out));
    assert_eq!(out, br#"{"a":4,"m":3,"z":1}"#);

    assert!(d.parse(
        br#"{"arr":[1,18446744073709551615,1.5,null,true],"obj":{"b":18446744073709551615,"a":2.5}}"#
    ));
    out.clear();
    assert!(d.root().unwrap().canonical(&mut out));
    assert_eq!(
        out,
        br#"{"arr":[1,18446744073709551615,1.5,null,true],"obj":{"a":2.5,"b":18446744073709551615}}"#
    );

    assert!(d.parse(br#"{"f":1,"\u0065":2,"a":3,"\u0065":4}"#));
    out.clear();
    assert!(d.root().unwrap().canonical(&mut out));
    assert_eq!(out, br#"{"a":3,"e":4,"f":1}"#);

    assert!(d.parse(br#"{"n":-0}"#));
    out.clear();
    assert!(d.root().unwrap().canonical(&mut out));
    assert_eq!(out, br#"{"n":0.0}"#);

    let line = br#"{"trace_id":"0000000000000007","span_id":"0000000000000008","n":-0}"#;
    let bytes = otlp::batch_body(&records([line.as_slice()]))
        .expect("records")
        .body
        .expect("span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(
        span.attributes[0].value.as_ref().unwrap().value,
        Some(any_value::Value::DoubleValue(0.0))
    );

    let repeated_marker = br#"{"span":{"trace_id":"0000000000000007","span_id":"0000000000000008","start_ns":1,"end_ns":2,"attributes":[{"key":"x","value":{"$busbar_f64":"NaN","$busbar_f64":"inf"}}]}}"#;
    let bytes = otlp::batch_body(&records([repeated_marker.as_slice()]))
        .expect("records")
        .body
        .expect("span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    let Some(any_value::Value::DoubleValue(actual)) =
        span.attributes[0].value.as_ref().unwrap().value
    else {
        panic!("expected infinity double");
    };
    assert_eq!(actual.to_bits(), f64::INFINITY.to_bits());

    let mixed_marker = br#"{"span":{"trace_id":"0000000000000007","span_id":"0000000000000008","start_ns":1,"end_ns":2,"attributes":[{"key":"x","value":{"$busbar_f64":"NaN","z":1,"$busbar_f64":"inf"}}]}}"#;
    let bytes = otlp::batch_body(&records([mixed_marker.as_slice()]))
        .expect("records")
        .body
        .expect("span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(
        span.attributes,
        [kv("busbar.x", r#"{"$busbar_f64":"inf","z":1}"#)]
    );

    assert!(d.parse(br#"{"n":-1E+400}"#));
    out.clear();
    assert!(d.root().unwrap().canonical(&mut out));
    assert_eq!(out, br#"{"n":"-1E+400"}"#);
    assert!(!d.parse(br#"{"n":1e}"#));
    let overflow_line =
        br#"{"trace_id":"0000000000000007","span_id":"0000000000000008","n":1e400}"#;
    let batched = otlp::batch_body(&records([overflow_line.as_slice()])).expect("records");
    assert_eq!(batched.notes().count(), 0);
    let request = decoded(&batched.body.expect("overflow keeps its span"));
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(span.attributes, [kv("busbar.n", "1e400")]);
}

#[test]
fn cut_userinfo_and_split_credentials_strip_non_scheme_prefixes() {
    for url in [
        "bad_scheme://secret@collector.example/v1",
        "1bad://secret@collector.example/v1",
    ] {
        assert!(url::Url::parse(url).is_err(), "{url}");
        assert_eq!(
            userinfo::cut_userinfo(url, "***"),
            "***collector.example/v1"
        );
        assert_eq!(
            authorization(split_credentials(url)),
            ("collector.example/v1".to_string(), None),
            "{url}"
        );
    }
}

#[test]
fn malformed_key_value_entries_and_null_qualified_collision_are_handled() {
    let line = br#"{"span":{"trace_id":"0000000000000007","span_id":"0000000000000008","start_ns":1,"end_ns":2,"attributes":["not-an-object",123,null,{"value":"missing-key"},{"key":123,"value":"non-string-key"},{"key":"missing-value"},{"key":"null-value","value":null},{"key":"old","key":"repeated","value":"first","value":"last"},{"key":"busbar.pool","value":null},{"key":"pool","value":"bare"}]}}"#;
    let bytes = otlp::batch_body(&records([line.as_slice()]))
        .expect("records")
        .body
        .expect("span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(
        span.attributes,
        [kv("busbar.repeated", "last"), kv("busbar.pool", "bare")]
    );
}

/// A bare key repeated thousands of times in one list sends its first copies only: the escaped
/// names stop at the suffix cap, so the request grows linearly with the record, not with the
/// square of the repeat count.
#[test]
fn a_bare_key_repeated_many_times_does_not_grow_the_request_quadratically() {
    let attrs: Vec<serde_json::Value> = (0..2_000)
        .map(|i| json!({"key": "pool", "value": i}))
        .collect();
    let bytes = export_request([&full(json!({ "attributes": attrs }))]).expect("a span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    // `busbar.pool`, then the escaped name with no suffix up to the capped number of suffixes.
    assert_eq!(span.attributes.len(), 2 + MAX_ORIGINAL_SUFFIXES);
    assert_eq!(span.dropped_attributes_count, 1_982);
    assert_eq!(span.attributes[0].key, "busbar.pool");
    assert_eq!(span.attributes[1].key, "busbar.original.706f6f6c");
    let last = format!(
        "busbar.original.706f6f6c{}",
        ".original".repeat(MAX_ORIGINAL_SUFFIXES)
    );
    assert_eq!(span.attributes[MAX_ORIGINAL_SUFFIXES + 1].key, last);
    assert!(bytes.len() < 4096, "request of {} bytes", bytes.len());
}

#[test]
fn many_duplicate_bare_keys_and_repeated_projected_keys_encode_deterministically() {
    let mut attrs = Vec::with_capacity(202);
    attrs.extend([
        json!({"key": "busbar.pool", "value": "qualified"}),
        json!({"key": "busbar.original.706f6f6c", "value": "reserved"}),
    ]);
    for i in 0..200 {
        attrs.push(json!({"key": "pool", "value": i}));
    }
    let span = span_of(&full(json!({ "attributes": attrs }))).expect("span");
    assert_eq!(span.attributes.len(), 2 + MAX_ORIGINAL_SUFFIXES);
    assert_eq!(span.attributes[0].key, "busbar.pool");
    assert_eq!(span.attributes[1].key, "busbar.original.706f6f6c");
    for i in 0..MAX_ORIGINAL_SUFFIXES {
        let want_key = format!("busbar.original.706f6f6c{}", ".original".repeat(i + 1));
        assert_eq!(span.attributes[i + 2].key, want_key);
        assert_eq!(
            span.attributes[i + 2].value.as_ref().unwrap().value,
            Some(any_value::Value::IntValue(i as i64))
        );
    }

    let mut line = String::from(
        r#"{"trace_id":"0000000000000007","span_id":"0000000000000008","name":"p","a":1,"gone":"yes""#,
    );
    for i in 0..100 {
        use std::fmt::Write as _;
        let _ = write!(line, r#","k{i:03}":{i}"#);
    }
    line.push_str(r#","a":99,"gone":null}"#);
    let bytes = otlp::batch_body(&records([line.as_bytes()]))
        .expect("records")
        .body
        .expect("span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(span.attributes.len(), 101);
    assert!(span.attributes.iter().all(|kv| kv.key != "busbar.gone"));
    assert_eq!(span.attributes[100].key, "busbar.a");
    assert_eq!(
        span.attributes[100].value.as_ref().unwrap().value,
        Some(any_value::Value::IntValue(99))
    );
}
