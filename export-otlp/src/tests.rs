// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink's own suite: the OTLP encoding (checked against the OpenTelemetry project's generated
//! types), the settings refusals, and the request each delivery sends. The same crate through both
//! doors is proven by `busbar-export-otlp-plugin`'s conformance test.

use super::*;
use busbar_contract::abi::sdk::exchange::Request;
use busbar_contract::abi::sdk::life::{settings_as, Life};
use door::{Endpoint, Otlp};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{any_value, AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{span::SpanKind, ResourceSpans, ScopeSpans, Span};
use prost::Message as _;
use serde_json::json;

/// The suite's view of the SDK's percent-decoder (`sdk::url::percent_decode`), over text.
fn percent_decode(s: &str) -> Vec<u8> {
    sdk_url::percent_decode(s.as_bytes())
}

/// Standard base64 (RFC 4648 §4, `=`-padded) through the `base64` crate: the suite's independent
/// check of the Basic credential the SDK encodes.
pub(crate) fn base64(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

/// The request the sink's one pipeline ([`door::batch_body`]) builds for `records`, each its own
/// JSON line, as the host hands a `traces` batch.
fn export_request<'a>(records: impl IntoIterator<Item = &'a serde_json::Value>) -> Option<Vec<u8>> {
    let batch: String = records.into_iter().map(|r| format!("{r}\n")).collect();
    door::batch_body(batch.as_bytes())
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
    let endpoint = Endpoint::of(&OtlpSettings { url: url.into() });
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
        "pool": "p1", "ingress": "openai", "op": "chat", "lane": "l0",
        "provider": "mock", "model": "m1",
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
            kv("busbar.pool", "p1"),
            kv("busbar.ingress", "openai"),
            kv("busbar.op", "chat"),
            kv("busbar.lane", "l0"),
            kv("busbar.provider", "mock"),
            kv("busbar.model", "m1"),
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
        vec![kv("busbar.pool", ""), kv("busbar.op", "chat")]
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
            kv("busbar.pool", "p"),
            typed("busbar.ingress", any_value::Value::BoolValue(true)),
            typed("busbar.op", any_value::Value::DoubleValue(0.5)),
            typed("busbar.lane", any_value::Value::IntValue(3)),
            typed("busbar.provider", any_value::Value::IntValue(0)),
            typed("busbar.model", any_value::Value::IntValue(-2)),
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

/// The settings' shape refuses in the configuration grammar's words.
#[test]
fn settings_refuse_in_the_grammars_words() {
    let refusal = |s: &str| {
        Otlp::validate(s.as_bytes())
            .err()
            .map(|r| r.text().map(String::from))
    };
    assert_eq!(
        refusal(r#"{"url": "http://localhost:4318/v1/traces"}"#),
        None
    );
    assert_eq!(
        refusal(r#"{"url": "http://x/", "otlp_endpoint": "y"}"#),
        Some(Some(
            "settings: unknown field `otlp_endpoint`, expected `url`".to_string()
        ))
    );
    assert_eq!(
        refusal("{}"),
        Some(Some("settings: missing field `url`".to_string()))
    );
}

/// A delivery POSTs the batch's OTLP request — binary, to the endpoint's path, the userinfo riding
/// as `Authorization: Basic` instead; every line names the endpoint masked.
#[test]
fn a_delivery_posts_the_request_with_the_credential_moved_to_a_header() {
    let endpoint = Endpoint::of(
        &settings_as::<OtlpSettings>(
            br#"{"url":"https://us%40r:p%3Ass@collector.example:4318/v1/traces"}"#,
        )
        .expect("parses"),
    );
    assert_eq!(
        endpoint.shown,
        "https://***@collector.example:4318/v1/traces"
    );

    assert_eq!(
        endpoint.collector,
        "https://collector.example:4318/v1/traces"
    );
    let body = export_request([&json!({"trace_id": "0000000000000001",
        "span_id": "0000000000000002", "name": "n", "start": 1, "duration_us": 1})])
    .expect("a span");
    let (request, sealed) = endpoint.parts(body.clone());
    assert_eq!(
        request,
        Request {
            method: b"POST".to_vec(),
            target: b"/v1/traces".to_vec(),
            // The `Authorization` rides sealed, after `content-type`.
            fields: vec![(b"content-type".to_vec(), b"application/x-protobuf".to_vec())],
            body,
            timeout_ms: 10_000,
        }
    );
    assert_eq!(sealed.len(), 1);
    assert_eq!(
        (sealed[0].0, sealed[0].1.as_slice()),
        (1, &b"authorization"[..])
    );

    assert!(endpoint
        .target
        .authorization
        .as_ref()
        .expect("held")
        .verify_eq(b"Basic dXNAcjpwOnNz"));
}

/// The request target is the endpoint's path and query.
#[test]
fn the_request_target_is_the_path_and_query() {
    for (endpoint, target) in [
        ("http://127.0.0.1:4318/v1/traces", "/v1/traces"),
        ("https://h/v1/traces?tenant=a", "/v1/traces?tenant=a"),
        ("http://localhost:4318", "/"),
        ("not a url", "/"),
    ] {
        assert_eq!(request_target(endpoint), target, "{endpoint}");
    }
}

#[test]
fn a_plus_after_percent_is_not_an_escape() {
    assert_eq!(percent_decode("ab%+41cd"), b"ab%+41cd");
    assert_eq!(
        split_credentials("https://u:ab%+41cd@collector.example/v1").1,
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
        split_credentials("http://localhost:4318/v1/traces"),
        ("http://localhost:4318/v1/traces".into(), None)
    );
    assert_eq!(
        mask_url("https://u:p@collector.example/v1"),
        "https://***@collector.example/v1"
    );
    assert_eq!(mask_url("not a url"), "not a url");
    assert_eq!(
        mask_url("https://tok@collector.example/v1"),
        "https://***@collector.example/v1"
    );
    assert_eq!(
        mask_url("https://:p@collector.example/v1"),
        "https://***@collector.example/v1"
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
    for (endpoint, clean, authorization) in cases {
        let (got_clean, got_auth) = split_credentials(&endpoint);
        assert_eq!(
            (got_clean.as_str(), got_auth.as_deref()),
            (clean, authorization.as_deref()),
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
        assert!(!masked.contains(secret), "mask_url leaked: {masked}");
        let (clean, auth) = split_credentials(url);
        assert!(!clean.contains(secret), "split_credentials leaked: {clean}");
        assert_eq!(auth, None);
        let debug = format!(
            "{:?}",
            config::OtlpSettings {
                url: url.to_string()
            }
        );
        assert!(!debug.contains(secret), "Debug leaked: {debug}");
    }
}

/// The host owns one trace producer and fans out to independently configured sinks.
#[test]
fn the_statement_allows_multiple_collector_instances() {
    use busbar_contract::abi::mechanism::door::MARK_ONE_INSTANCE;
    assert_eq!(door::STATEMENT.marks & MARK_ONE_INSTANCE, 0);
}

#[test]
fn the_need_is_pinned_to_the_url_setting() {
    assert_eq!(door::NEEDS.len(), 1);

    let target = door::NEEDS[0].target_from;
    assert_eq!(door::TARGET_FROM, "settings.url");
    assert_eq!(target.len, door::TARGET_FROM.len());
    assert!(!target.ptr.is_null());
}

#[test]
fn no_collector_credential_renders_through_debug() {
    let raw = br#"{"url":"https://ops:hunter2@collector.example/v1/traces"}"#;
    let settings = settings_as::<OtlpSettings>(raw).expect("parses");
    let endpoint = crate::door::Endpoint::of(&settings);
    assert!(
        endpoint.target.authorization.is_some(),
        "the userinfo became an Authorization"
    );
    for text in [
        format!("{settings:?}"),
        format!("{settings:#?}"),
        format!("{endpoint:?}"),
        format!("{endpoint:#?}"),
    ] {
        assert!(!text.contains("hunter2"), "the password leaked: {text}");
        assert!(
            !text.contains("b3BzOmh1bnRlcjI"),
            "the Basic token leaked: {text}"
        );
        assert!(
            text.contains("collector.example"),
            "the host is kept: {text}"
        );
    }
}

#[test]
fn a_userinfos_escaped_octets_reach_the_collector_as_they_are() {
    let (clean, auth) = crate::split_credentials("https://u:p%FFw@collector.example/v1/traces");
    assert_eq!(clean, "https://collector.example/v1/traces");

    assert_eq!(auth.as_deref(), Some("Basic dTpw/3c="));
}

#[test]
fn an_unparsable_url_keeps_its_userinfo_out_of_lines_debug_and_the_target() {
    let url = "https://ops:hunter2@collector.example:99999/v1/traces";
    assert!(url::Url::parse(url).is_err(), "the fixture does not parse");
    assert_eq!(
        mask_url(url),
        "https://***@collector.example:99999/v1/traces"
    );
    let (collector, auth) = crate::split_credentials(url);
    assert!(!collector.contains("hunter2"), "{collector}");
    assert_eq!(auth, None);
    let raw = format!(r#"{{"url":"{url}"}}"#);
    let settings = settings_as::<OtlpSettings>(raw.as_bytes()).expect("parses");
    let endpoint = crate::door::Endpoint::of(&settings);
    for text in [format!("{endpoint:?}"), format!("{settings:?}")] {
        assert!(!text.contains("hunter2"), "{text}");
    }
}

/// A refresh that lands while a delivery is parked on the host must not let that delivery's answer
/// settle the NEW run (design A). The connector double pends the first ESTABLISH and refuses the
/// resume of it; after a refresh to another collector, a fresh delivery must still reach the
/// connector. RED before the fix: the stale refusal disabled the refreshed run, so no ESTABLISH.
#[test]
fn a_parked_deliveries_answer_does_not_settle_a_refreshed_run() {
    use crate::abi_tests_support::{connector, host, OtlpDoor};
    use busbar_contract::abi::host::service::ServiceOut;
    use busbar_contract::abi::mechanism::call::{AbiStr, Outcome, RawOutcome, FLAG_RESUME};
    use busbar_contract::abi::mechanism::ticket::HostCtx;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ESTABLISHES: AtomicUsize = AtomicUsize::new(0);
    #[allow(unsafe_code)]
    extern "C" fn establish(
        _: HostCtx,
        _: *const std::ffi::c_void,
        out: *mut ServiceOut,
    ) -> RawOutcome {
        let outcome = if ESTABLISHES.fetch_add(1, Ordering::SeqCst) == 0 {
            Outcome::Pending
        } else {
            Outcome::Refused
        };
        // SAFETY: the SDK lends the exclusively writable host service answer for this crossing.
        let out = unsafe { &mut *out };
        let error = "the test connector refuses this target";
        if outcome == Outcome::Refused {
            out.error = AbiStr {
                ptr: error.as_ptr(),
                len: error.len(),
            };
        }
        out.outcome = RawOutcome::of(outcome);
        out.outcome
    }
    let batch=br#"{"trace_id":"0000000000000001","span_id":"0000000000000002","name":"n","start":1,"duration_us":1}"#;
    let conns = connector(establish);
    let host = host(&conns);
    let instance = OtlpDoor::open(br#"{"url":"https://a.example/v1/traces"}"#, Some(&host));
    assert_eq!(instance.deliver(batch, 1, 0), Outcome::Pending);
    assert_eq!(
        instance
            .refresh(br#"{"url":"https://b.example/v1/traces"}"#)
            .outcome,
        Outcome::Ready
    );
    assert_eq!(instance.deliver(batch, 1, FLAG_RESUME), Outcome::Ready);
    assert_eq!(ESTABLISHES.load(Ordering::SeqCst), 2);
    let _ = instance.deliver(batch, 2, 0);
    assert_eq!(ESTABLISHES.load(Ordering::SeqCst),3,"a fresh delivery after the refresh reached the connector (the stale answer left the refreshed run open)");
}

/// Bad refresh settings leave the previous run active, proven by its next actual connector call.
#[test]
fn a_refresh_over_unparsable_settings_is_refused_and_changes_nothing() {
    use crate::abi_tests_support::{connector, host, OtlpDoor};
    use busbar_contract::abi::host::service::ServiceOut;
    use busbar_contract::abi::mechanism::call::{AbiStr, Outcome, RawOutcome};
    use busbar_contract::abi::mechanism::ticket::HostCtx;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ESTABLISHES: AtomicUsize = AtomicUsize::new(0);
    #[allow(unsafe_code)]
    extern "C" fn establish(
        _: HostCtx,
        _: *const std::ffi::c_void,
        out: *mut ServiceOut,
    ) -> RawOutcome {
        ESTABLISHES.fetch_add(1, Ordering::SeqCst);
        // SAFETY: the SDK lends this exclusively writable host service answer.
        let out = unsafe { &mut *out };
        let error = "the test connector refuses this target";
        out.error = AbiStr {
            ptr: error.as_ptr(),
            len: error.len(),
        };
        out.outcome = RawOutcome::of(Outcome::Refused);
        out.outcome
    }
    let batch=br#"{"trace_id":"0000000000000001","span_id":"0000000000000002","name":"n","start":1,"duration_us":1}"#;
    let conns = connector(establish);
    let host = host(&conns);
    let instance = OtlpDoor::open(br#"{"url":"https://a.example/v1/traces"}"#, Some(&host));
    let refreshed = instance.refresh(b"{}");
    assert_eq!(
        refreshed.outcome,
        Outcome::Failed,
        "a refresh of bad settings"
    );
    assert_eq!(
        refreshed.error.as_deref(),
        Some("settings: missing field `url`")
    );
    assert_eq!(instance.deliver(batch, 1, 0), Outcome::Ready);
    assert_eq!(
        ESTABLISHES.load(Ordering::SeqCst),
        1,
        "the delivery after a refused refresh reached the connector"
    );
}

/// BUSBAR-7140, the run disabled until reload: once the connector refused the run's first export,
/// no later delivery reaches the connector again (each answers READY without dialling).
#[test]
fn a_run_the_connector_refused_sends_no_later_batch() {
    use crate::abi_tests_support::{connector, host, OtlpDoor};
    use busbar_contract::abi::host::service::ServiceOut;
    use busbar_contract::abi::mechanism::call::{AbiStr, Outcome, RawOutcome};
    use busbar_contract::abi::mechanism::ticket::HostCtx;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ESTABLISHES: AtomicUsize = AtomicUsize::new(0);
    #[allow(unsafe_code)]
    extern "C" fn establish(
        _: HostCtx,
        _: *const std::ffi::c_void,
        out: *mut ServiceOut,
    ) -> RawOutcome {
        ESTABLISHES.fetch_add(1, Ordering::SeqCst);
        // SAFETY: the SDK lends this exclusively writable host service answer.
        let out = unsafe { &mut *out };
        let error = "the test connector refuses this target";
        out.error = AbiStr {
            ptr: error.as_ptr(),
            len: error.len(),
        };
        out.outcome = RawOutcome::of(Outcome::Refused);
        out.outcome
    }
    let batch = br#"{"trace_id":"0000000000000001","span_id":"0000000000000002","name":"n","start":1,"duration_us":1}"#;
    let conns = connector(establish);
    let host = host(&conns);
    let instance = OtlpDoor::open(br#"{"url":"https://a.example/v1/traces"}"#, Some(&host));
    assert_eq!(instance.deliver(batch, 1, 0), Outcome::Ready);
    assert_eq!(
        ESTABLISHES.load(Ordering::SeqCst),
        1,
        "the first export dialled"
    );
    for ticket in 2..5 {
        assert_eq!(instance.deliver(batch, ticket, 0), Outcome::Ready);
    }
    assert_eq!(
        ESTABLISHES.load(Ordering::SeqCst),
        1,
        "a delivery on the disabled run reached the connector"
    );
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
        "parent_span_id": ids["parent_span_id"]}});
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
        "span": {"trace_id": "nothex", "span_id": "0000000000000009", "name": "full"},
    });
    assert!(span_of(&bad).is_none());
    assert!(!is_span(&bad));
    assert!(export_request([&bad]).is_none());
    let both = json!({
        "trace_id": "0000000000000007", "span_id": "0000000000000008", "name": "projected",
        "span": {"trace_id": "0000000000000007", "span_id": "0000000000000009", "name": "full"},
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

/// A hostless url that parses (`user:secret`, no `@`) names its first word as a scheme, and that
/// word may be the credential's front: a line shows it no more than an unparsed url's.
#[test]
fn a_hostless_urls_scheme_word_stays_out_of_lines() {
    for text in ["admin:CANARYhostless", "admin:CANARYhostless/v1/traces"] {
        assert!(ambiguous_url(text).is_none(), "{text} is accepted");
        let shown = log_target(text);
        assert!(!shown.contains("admin"), "{text}: {shown}");
        assert_eq!(shown, "***", "{text}");
        let endpoint = Endpoint::of(&OtlpSettings { url: text.into() });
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
            let record = if full {
                json!({"span": source})
            } else {
                source
            };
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

/// Schema consumers and the lifecycle agree on literal settings and the host's declared
/// reference shapes. URL admission remains the need's host policy, rather than a schema format.
#[test]
#[allow(unsafe_code)]
fn settings_schema_matches_lifecycle() {
    use busbar_contract::abi::mechanism::{call::BLOB_JSON, door::Door};
    // SAFETY: the linked door and its Statement/schema are static program data.
    let statement = unsafe { &*Door::read_parts(crate::door::door()).statement };
    let blob = &statement.settings_schema;
    assert_eq!(blob.fmt, BLOB_JSON);
    assert_eq!(blob.flags, 0);
    assert!(!blob.ptr.is_null());
    // SAFETY: this is the immutable schema published by the linked door above.
    let bytes = unsafe { std::slice::from_raw_parts(blob.ptr, blob.len) };
    assert_eq!(bytes, include_bytes!("../settings.schema.json"));
    let schema: serde_json::Value = serde_json::from_slice(bytes).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("valid JSON Schema");

    assert_eq!(schema["required"], json!(["url"]));
    for (settings, accepted) in [
        (json!({"url":"http://localhost:4318/v1/traces"}), true),
        (
            json!({"url":"https://user:pass@collector.example/v1/traces"}),
            true,
        ),
        (json!({"url":""}), true),
        (json!({}), false),
        (json!({"url":null}), false),
        (json!({"url":2}), false),
        (
            json!({"url":"https://collector.example/", "extra":true}),
            false,
        ),
    ] {
        assert_eq!(
            validator.is_valid(&settings),
            accepted,
            "schema: {settings}"
        );
        assert_eq!(
            Otlp::validate(settings.to_string().as_bytes()).is_ok(),
            accepted,
            "lifecycle: {settings}"
        );
    }
    for (reference, accepted) in [
        (json!({"env":"OTLP_URL"}), false),
        (json!({"file":"/run/secrets/otlp-url"}), false),
        (
            json!({"module":"fixture-source", "settings":{"key":"collector"}}),
            true,
        ),
        (json!({"module":"fixture-source"}), true),
        (json!({"env":" "}), false),
        (json!({"module":""}), false),
        (json!({"env":"X", "extra":true}), false),
        (json!({"env":"X", "file":"Y"}), false),
    ] {
        let mut settings = json!({"url":reference});
        assert_eq!(
            validator.is_valid(&settings),
            accepted,
            "reference schema: {settings}"
        );
        busbar_contract::secret_fields::resolve_references(
            &mut settings,
            &[],
            &["url".to_string()],
            |_, _| Ok("http://localhost:4318/v1/traces".to_string()),
        )
        .expect("host resolves declared references");
        assert_eq!(
            Otlp::validate(settings.to_string().as_bytes()).is_ok(),
            accepted,
            "resolved lifecycle: {settings}"
        );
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
        assert_eq!(split_credentials(text), (clean.to_string(), None), "{text}");
        assert!(!carries_userinfo(text), "{text}");
    }
}

#[cfg(test)]
#[path = "loader_ownership_tests.rs"]
mod loader_ownership_tests;

/// A ticketless `deliver` cannot pend, so it can never reach the collector: it answers REFUSED with
/// the SDK's `NoTicket` text, so the host drops the batch audibly, rather than READY (delivered)
/// over a batch that was silently dropped.
#[test]
fn a_ticketless_delivery_is_refused_not_dropped_as_delivered() {
    use crate::abi_tests_support::{connector, host, OtlpDoor};
    use busbar_contract::abi::host::service::ServiceOut;
    use busbar_contract::abi::mechanism::call::{Outcome, RawOutcome};
    use busbar_contract::abi::mechanism::ticket::HostCtx;
    use busbar_contract::abi::sdk::conn::ConnFailure;
    #[allow(unsafe_code)]
    extern "C" fn establish(
        _: HostCtx,
        _: *const std::ffi::c_void,
        out: *mut ServiceOut,
    ) -> RawOutcome {
        // SAFETY: the SDK lends this exclusively writable host service answer.
        let out = unsafe { &mut *out };
        out.outcome = RawOutcome::of(Outcome::Ready);
        out.outcome
    }
    let span = br#"{"trace_id":"0000000000000001","span_id":"0000000000000002","name":"n","start":1,"duration_us":1}"#;
    let conns = connector(establish);
    let host = host(&conns);
    let instance = OtlpDoor::open(br#"{"url":"https://a.example/v1/traces"}"#, Some(&host));
    let answer = instance.deliver_ticketless(span, 0);
    assert_eq!(answer.outcome, Outcome::Refused);
    assert_eq!(answer.error, Some(ConnFailure::NoTicket.to_string()));
}
