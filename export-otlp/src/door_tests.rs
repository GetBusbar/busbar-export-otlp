// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door's private pieces, tested where they are private.

use super::{batch_body, ConnFailure, Endpoint, Otlp};
use std::sync::{PoisonError, RwLock};

/// The messages logged while `f` runs on this thread.
fn logged(f: impl FnOnce()) -> Vec<String> {
    captured(f)
        .into_iter()
        .map(|(_, message, _)| message)
        .collect()
}

/// The (level, message, ` key=value` fields) of every event logged while `f` runs on this thread.
fn captured(f: impl FnOnce()) -> Vec<(tracing::Level, String, String)> {
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    struct Capture(Arc<Mutex<Vec<(tracing::Level, String, String)>>>);
    struct Message(String, String);
    impl Visit for Message {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            } else {
                self.1.push_str(&format!(" {}={value:?}", field.name()));
            }
        }
    }
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut message = Message(String::new(), String::new());
            event.record(&mut message);
            let level = *event.metadata().level();
            self.0
                .lock()
                .expect("lock")
                .push((level, message.0, message.1));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Capture(Arc::clone(&lines)), f);
    let lines = lines.lock().expect("lock").clone();
    lines
}

/// A line that is not JSON is logged as such, not as a record with no span identity; JSON without
/// ids keeps the identity line. RED before the fix: both lines said "no span identity".
#[test]
fn a_line_that_is_not_json_is_logged_as_not_json() {
    let batch = b"this is not json\n{\"name\":\"json without ids\"}\n";
    let lines = logged(|| {
        assert_eq!(batch_body(batch), None);
    });
    assert_eq!(
        lines,
        [
            "OTLP span export skipped a line that is not JSON",
            "OTLP span export skipped a record with no span identity",
        ]
    );
}

/// A answer for a run a refresh replaced settles nothing and speaks only of that old run: the
/// connector's refusal of a parked delivery writes neither the "disabling OTLP trace export" line
/// nor the "OTLP tracing enabled" line, and the dropped-export line names the OLD endpoint.
#[test]
fn a_stale_refusal_writes_no_settling_line_and_names_the_old_endpoint() {
    let at = |url: &str| Endpoint::of(&crate::OtlpSettings { url: url.into() });
    let otlp = Otlp {
        run: RwLock::new(Otlp::start(at("https://a.example/v1/traces"))),
    };
    let parked = otlp.run();
    *otlp.run.write().unwrap_or_else(PoisonError::into_inner) =
        Otlp::start(at("https://b.example/v1/traces"));

    let refusal = Err(ConnFailure::Refused("the egress class says no".into()));
    let lines = captured(|| otlp.settle(&parked, &refusal));
    assert_eq!(
        lines,
        [(
            tracing::Level::WARN,
            "OTLP span export was refused; this batch was dropped".to_string(),
            " diag=BUSBAR-7142 endpoint=https://a.example/v1/traces error=\"the egress class says no\""
                .to_string()
        )],
        "a stale refusal is one line naming the old endpoint, with no settling line"
    );
    assert!(
        !lines
            .iter()
            .any(|(_, m, _)| m.contains("disabling OTLP trace export")
                || m.contains("OTLP tracing enabled")),
        "a stale answer must not write a settling line"
    );

    assert_eq!(*parked.admitted.lock().expect("lock"), None);
    assert!(!otlp.run().refused());
}

/// A stale 2xx or non-2xx answer settles nothing, yet still reports what the collector said, naming
/// the OLD endpoint: a partial rejection, and a non-2xx drop.
#[test]
fn a_stale_reply_settles_nothing_but_reports_the_old_endpoints_collector() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    use opentelemetry_proto::tonic::collector::trace::v1::{
        ExportTracePartialSuccess, ExportTraceServiceResponse,
    };
    use prost::Message as _;

    let at = |url: &str| Endpoint::of(&crate::OtlpSettings { url: url.into() });
    let otlp = Otlp {
        run: RwLock::new(Otlp::start(at("https://a.example/v1/traces"))),
    };
    let parked = otlp.run();
    *otlp.run.write().unwrap_or_else(PoisonError::into_inner) =
        Otlp::start(at("https://b.example/v1/traces"));

    let rejected = ExportTraceServiceResponse {
        partial_success: Some(ExportTracePartialSuccess {
            rejected_spans: 3,
            error_message: "too old".to_owned(),
        }),
    }
    .encode_to_vec();
    let partial = Ok(ExchangeResponse {
        status: 200,
        body: rejected,
        ..ExchangeResponse::default()
    });
    assert_eq!(
        captured(|| otlp.settle(&parked, &partial)),
        [(
            tracing::Level::WARN,
            "OTLP collector rejected part of this batch: \"too old\"".to_string(),
            " diag=BUSBAR-7143 endpoint=https://a.example/v1/traces rejected_spans=3".to_string()
        )],
        "a stale 2xx reports its rejection for the old endpoint, with no settling line"
    );

    let non_2xx = Ok(ExchangeResponse {
        status: 503,
        ..ExchangeResponse::default()
    });
    assert_eq!(
        captured(|| otlp.settle(&parked, &non_2xx)),
        [(
            tracing::Level::WARN,
            "OTLP span export returned a non-2xx status; this batch was dropped".to_string(),
            " diag=BUSBAR-7141 endpoint=https://a.example/v1/traces status=503".to_string()
        )]
    );

    assert_eq!(*parked.admitted.lock().expect("lock"), None);
    assert_eq!(*otlp.run().admitted.lock().expect("lock"), None);
}

const CANARY: &str = "CANARY5e81bc";

/// Every line logged while one instance's exports are carried, refused and dropped, for a target
/// whose query and path carry a key, with the host's text quoting the target back.
fn lines_for(url: &str) -> String {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let settings = crate::OtlpSettings {
        url: url.to_string(),
    };
    let reply = |status| {
        Ok(ExchangeResponse {
            status,
            ..ExchangeResponse::default()
        })
    };
    let echo = format!("error sending request for url ({url}): connection reset");
    let mut all = Vec::new();

    let otlp = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&settings))),
    };
    let run = otlp.run();
    all.extend(captured(|| {
        otlp.settle(&run, &reply(200));
        otlp.settle(&run, &reply(503));
        otlp.settle(&run, &Err(ConnFailure::Failed(echo.clone())));
    }));

    let otlp = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&settings))),
    };
    let run = otlp.run();
    all.extend(captured(|| {
        otlp.settle(&run, &Err(ConnFailure::Refused(echo.clone())));
    }));
    let mut text: String = all.iter().map(|(_, m, f)| format!("{m}{f}\n")).collect();
    text.push_str(&format!("{:?}\n{:?}\n", Endpoint::of(&settings), settings));
    text
}

#[test]
fn no_log_line_or_debug_carries_a_key_in_the_targets_query_or_path() {
    for url in [
        format!("https://collector.example/v1/traces?api-key={CANARY}"),
        format!("https://collector.example/{CANARY}/v1/traces"),
        format!("https://u:{CANARY}@collector.example/v1/traces"),
    ] {
        let text = lines_for(&url);
        assert!(
            !text.contains(CANARY),
            "{url}: a line carried the key:\n{text}"
        );
        assert!(
            text.contains("collector.example"),
            "{url}: the host is kept:\n{text}"
        );
    }
}

#[test]
fn a_dropped_export_is_a_warn_line() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let otlp = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&crate::OtlpSettings {
            url: "https://c.example/v1/traces".into(),
        }))),
    };
    let run = otlp.run();

    let ok = Ok(ExchangeResponse {
        status: 200,
        ..ExchangeResponse::default()
    });
    otlp.settle(&run, &ok);
    let non_2xx = Ok(ExchangeResponse {
        status: 503,
        ..ExchangeResponse::default()
    });
    let failed = Err(ConnFailure::Failed("connection reset".into()));
    let lines = captured(|| {
        otlp.settle(&run, &non_2xx);
        otlp.settle(&run, &failed);
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|(level, _, _)| *level == tracing::Level::WARN),
        "{lines:?}"
    );
}

#[test]
fn empty_settings_are_refused_for_the_missing_url() {
    use busbar_contract::abi::sdk::life::Life;
    let refusal = Otlp::validate(b"").expect_err("refused");
    assert_eq!(refusal.text(), Some("settings: missing field `url`"));
    assert!(Otlp::open(b"", &[], 1).is_err());
}

#[test]
fn an_ambiguous_url_is_refused_without_its_credential() {
    use busbar_contract::abi::sdk::life::Life;
    for (url, secret) in [
        ("https://tok/en@collector.example/v1/traces", "tok/en"),
        ("https://u:123/x@collector.example/v1/traces", "u:123/x"),
        ("https://collector.example/v1/traces?k=a@b", "k=a"),
    ] {
        let settings = serde_json::json!({ "url": url }).to_string();
        let refusal = Otlp::validate(settings.as_bytes()).expect_err(url);
        let text = refusal.text().expect("a refusal says why");
        assert!(text.contains("is ambiguous"), "{text}");
        assert!(text.contains("%2F"), "{text}");
        assert!(!text.contains(secret), "{url}: {text}");
        assert!(Otlp::open(settings.as_bytes(), &[], 1).is_err(), "{url}");

        let otlp = Otlp::open(br#"{"url":"https://ok.example/v1/traces"}"#, &[], 1).expect("opens");
        assert!(otlp.refresh(settings.as_bytes(), &[], 2).is_err(), "{url}");
        assert_eq!(otlp.endpoint().shown, "https://ok.example/v1/traces");
    }

    for url in [
        "https://u:p@collector.example/v1/traces",
        "https://tok%2Fen@collector.example/v1/traces",
        "http://127.0.0.1:4318/v1/traces",
        "https://collector.example/v1/%40traces",
    ] {
        let settings = serde_json::json!({ "url": url }).to_string();
        assert!(Otlp::validate(settings.as_bytes()).is_ok(), "{url}");
    }
}

#[test]
fn every_refusal_names_its_cause_through_the_door() {
    use crate::abi_tests_support::OtlpDoor;
    use busbar_contract::abi::mechanism::call::Outcome;
    let instance = OtlpDoor::open(br#"{"url":"https://c.example/v1/traces"}"#, None);
    let answer = instance.serve();
    assert_eq!(answer.outcome, Outcome::Refused);
    assert_eq!(answer.error.as_deref(), Some(super::NO_ROUTE));
    // Dropping the concrete instance crosses its actual CLOSE and asserts Ready.
    drop(instance);
}

#[test]
fn an_unparseable_ambiguous_url_is_refused_without_its_credential() {
    use busbar_contract::abi::sdk::life::Life;
    let settings = br#"{"url":"https://svc:pa/ss@collector.example/v1/traces"}"#;
    let refusal = Otlp::validate(settings).expect_err("refused");
    let text = refusal.text().expect("a refusal says why");
    assert!(text.contains("is ambiguous"), "{text}");
    assert!(!text.contains("pa/ss") && !text.contains("svc:"), "{text}");
}

/// An `ExportTraceServiceResponse` body carrying `partial_success`, encoded by the OpenTelemetry
/// project's own types.
fn partial_success_body(rejected_spans: i64, error_message: &str) -> Vec<u8> {
    use opentelemetry_proto::tonic::collector::trace::v1::{
        ExportTracePartialSuccess, ExportTraceServiceResponse,
    };
    use prost::Message as _;
    ExportTraceServiceResponse {
        partial_success: Some(ExportTracePartialSuccess {
            rejected_spans,
            error_message: error_message.to_string(),
        }),
    }
    .encode_to_vec()
}

/// An admitted run at `url`, for the answers a 2xx carries.
fn admitted_run(url: &str) -> (Otlp, std::sync::Arc<super::Run>) {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let settings = crate::OtlpSettings { url: url.into() };
    let otlp = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&settings))),
    };
    let run = otlp.run();
    otlp.settle(
        &run,
        &Ok(ExchangeResponse {
            status: 200,
            ..ExchangeResponse::default()
        }),
    );
    (otlp, run)
}

#[test]
fn a_partial_success_reply_is_a_warn_line_and_an_empty_one_is_silent() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://u:SECRETpw@c.example/v1/traces");
    let reply = |body: Vec<u8>| {
        Ok(ExchangeResponse {
            status: 200,
            body,
            ..ExchangeResponse::default()
        })
    };
    let lines = captured(|| {
        otlp.settle(&run, &reply(partial_success_body(3, "too old SECRETpw")));
    });
    assert_eq!(
        lines,
        [(
            tracing::Level::WARN,
            "OTLP collector rejected part of this batch: \"too old ***\"".to_string(),
            " diag=BUSBAR-7143 endpoint=https://***@c.example/v1/traces rejected_spans=3"
                .to_string()
        )]
    );

    let lines = captured(|| otlp.settle(&run, &reply(partial_success_body(2, ""))));
    assert_eq!(lines.len(), 1, "{lines:?}");

    for body in [partial_success_body(0, ""), Vec::new()] {
        let lines = captured(|| otlp.settle(&run, &reply(body.clone())));
        assert!(lines.is_empty(), "{body:?}: {lines:?}");
    }
}

/// A reply whose body passes the bound fails the exchange after its head; the batch reached the
/// collector, so a 2xx is delivered and any other status is the usual non-2xx drop with its status.
/// A failure with no head, or any other failure, stays a failure.
#[test]
fn a_reply_past_the_bound_keeps_its_head_status() {
    use super::{delivered_past_bound, REPLY_OVER_BOUND};
    let over = || Err(ConnFailure::Failed(REPLY_OVER_BOUND.to_string()));
    let (ok, unread) = delivered_past_bound(over(), Some(200));
    let ok = ok.expect("delivered");
    assert_eq!(
        (ok.status, ok.body.is_empty(), unread),
        (200, true, Some(200))
    );
    let (otlp, run) = admitted_run("https://c.example/v1/traces");
    let (refused, unread) = delivered_past_bound(over(), Some(503));
    let refused = refused.expect("a status, not a failure");
    assert_eq!(
        unread, None,
        "a non-2xx past the bound is the usual drop, not an unread reply"
    );
    let lines = captured(|| otlp.settle(&run, &Ok(refused)));
    assert_eq!(
        lines,
        [(
            tracing::Level::WARN,
            "OTLP span export returned a non-2xx status; this batch was dropped".to_string(),
            " diag=BUSBAR-7141 endpoint=https://c.example/v1/traces status=503".to_string()
        )]
    );
    assert!(matches!(delivered_past_bound(over(), None), (Err(_), None)));
    let reset = Err(ConnFailure::Failed("connection reset".into()));
    assert!(matches!(
        delivered_past_bound(reset, Some(200)),
        (Err(_), None)
    ));
}

#[test]
fn a_malformed_collector_response_warns_without_echoing_its_body() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://c.example/v1/traces");
    for body in [b"<html>SECRETpw</html>".to_vec(), vec![0x0a, 0x80]] {
        let lines = captured(|| {
            otlp.settle(
                &run,
                &Ok(ExchangeResponse {
                    status: 200,
                    body,
                    ..ExchangeResponse::default()
                }),
            );
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, tracing::Level::WARN);
        assert_eq!(lines[0].1,
            "OTLP collector reply is not a valid protobuf response; partial-success details are unavailable");
        assert!(
            lines[0].2.starts_with(
                " diag=BUSBAR-7145 endpoint=https://c.example/v1/traces status=200 error="
            ),
            "expected decode error in the fields: {:?}",
            lines[0].2
        );
        assert!(!format!("{lines:?}").contains("SECRETpw"));
    }
}

/// An oversized 2xx is delivered with its `partial_success` unread; the line saying so names the
/// endpoint like every other line of the sink, and is written once the answer is settled (after a
/// first answer's `OTLP tracing enabled`), not while the reply is unwrapped.
#[test]
fn an_oversized_success_warns_that_rejection_details_were_not_read() {
    let otlp = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&crate::OtlpSettings {
            url: "https://u:SECRETpw@c.example/v1/traces".into(),
        }))),
    };
    let run = otlp.run();
    let lines = captured(|| {
        let (reply, unread) = super::delivered_past_bound(
            Err(ConnFailure::Failed(super::REPLY_OVER_BOUND.into())),
            Some(200),
        );
        let reply = reply.expect("preserve the collector status");
        assert_eq!(reply.status, 200);
        assert!(reply.body.is_empty());
        otlp.settle(&run, &Ok(reply));
        run.unread_reply(unread.expect("a 2xx past the bound is an unread reply"));
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0].1, "OTLP tracing enabled");
    assert_eq!(lines[1].0, tracing::Level::WARN);
    assert_eq!(
        lines[1].1,
        "OTLP collector reply exceeded the body limit; partial-success details are unavailable"
    );
    assert_eq!(
        lines[1].2,
        " diag=BUSBAR-7145 endpoint=https://***@c.example/v1/traces status=200 reply_limit=65536"
    );
}

/// A `partial_success` stating a negative rejected count is no reply a collector should send: it
/// does not establish how many spans were accepted, so it warns that the details are unavailable
/// (7145) instead of passing as a fully accepted batch, with or without a message.
#[test]
fn a_negative_rejected_count_warns_that_partial_success_details_are_unavailable() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://u:SECRETpw@c.example/v1/traces");
    for (message, quoted) in [("", "\"\""), ("odd SECRETpw", "\"odd ***\"")] {
        let reply = Ok(ExchangeResponse {
            status: 200,
            body: partial_success_body(-3, message),
            ..ExchangeResponse::default()
        });
        let lines = captured(|| otlp.settle(&run, &reply));
        assert_eq!(
            lines,
            [(
                tracing::Level::WARN,
                format!(
                    "OTLP collector reply carries a negative rejected span count; \
                     partial-success details are unavailable: {quoted}"
                ),
                " diag=BUSBAR-7145 endpoint=https://***@c.example/v1/traces rejected_spans=-3"
                    .to_string()
            )],
            "{message:?}"
        );
    }
}

/// A username holding a `:` (`%3A`) cannot be a Basic credential (RFC 7617): its userinfo is still
/// cut from the collector the host dials, so the credential never rides the dial target, and a
/// warn line (with the userinfo masked) says the exports go without it.
#[test]
fn a_userinfo_no_basic_credential_can_carry_is_cut_and_said() {
    let url = "https://us%3Aer:s3cret@collector.example:4318/v1/traces";
    let mut endpoint = None;
    let lines = captured(|| {
        endpoint = Some(Endpoint::of(&crate::OtlpSettings { url: url.into() }));
    });
    let endpoint = endpoint.expect("an endpoint");
    assert_eq!(
        endpoint.collector,
        "https://collector.example:4318/v1/traces"
    );
    assert_eq!(endpoint.target.path, "/v1/traces");
    assert!(endpoint.target.authorization.is_none());
    assert_eq!(
        lines,
        [(
            tracing::Level::WARN,
            "OTLP url's userinfo cannot be an Authorization: Basic credential (its username \
             holds a `:`); exports go without it"
                .to_string(),
            " endpoint=https://***@collector.example:4318/v1/traces".to_string()
        )]
    );
    let text = format!("{lines:?} {endpoint:?}");
    assert!(
        !text.contains("s3cret") && !text.contains("us%3Aer"),
        "{text}"
    );

    let lines = captured(|| {
        let _ = Endpoint::of(&crate::OtlpSettings {
            url: "https://user:pass@collector.example/v1/traces".into(),
        });
        let _ = Endpoint::of(&crate::OtlpSettings {
            url: "https://collector.example/v1/traces".into(),
        });
    });
    assert!(
        lines.is_empty(),
        "a usable or absent userinfo says nothing: {lines:?}"
    );
}

#[test]
fn normalized_https_credentials_always_require_a_secured_connection() {
    for url in [
        "https://user:pass@collector.example/v1/traces",
        "https:user:pass@collector.example/v1/traces",
        " https://user:pass@collector.example/v1/traces",
        "ht\ttps://user:pass@collector.example/v1/traces",
    ] {
        let endpoint = Endpoint::of(&crate::OtlpSettings { url: url.into() });
        assert_eq!(endpoint.collector, "https://collector.example/v1/traces");
        let cred = endpoint
            .target
            .authorization
            .as_ref()
            .expect("Basic credential");
        assert!(cred.verify_eq(b"Basic dXNlcjpwYXNz"));
        assert!(cred.secure_required(), "{url:?}");
    }
    let endpoint = Endpoint::of(&crate::OtlpSettings {
        url: "http://user:pass@127.0.0.1:4318/v1/traces".into(),
    });
    assert!(!endpoint
        .target
        .authorization
        .as_ref()
        .expect("Basic")
        .secure_required());
}

#[test]
fn collector_message_cap_counts_characters_and_scrubs_before_truncating() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://opsuser:SECRETpassword@c.example/v1/traces");
    for length in [255, 256, 257] {
        let message = "é".repeat(length);
        let lines = captured(|| {
            otlp.settle(
                &run,
                &Ok(ExchangeResponse {
                    status: 200,
                    body: partial_success_body(1, &message),
                    ..ExchangeResponse::default()
                }),
            )
        });
        let shown = if length > 256 {
            format!("{}…", "é".repeat(256))
        } else {
            message
        };
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0].1,
            format!("OTLP collector rejected part of this batch: {shown:?}")
        );
    }
    let message = format!("{}SECRETpassword tail", "é".repeat(250));
    let lines = captured(|| {
        otlp.settle(
            &run,
            &Ok(ExchangeResponse {
                status: 200,
                body: partial_success_body(1, &message),
                ..ExchangeResponse::default()
            }),
        )
    });
    let shown = format!("{}*** ta…", "é".repeat(250));
    assert_eq!(
        lines[0].1,
        format!("OTLP collector rejected part of this batch: {shown:?}")
    );
}

#[test]
fn a_late_refusal_preserves_the_settled_admission_verdict() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    for admitted in [true, false] {
        let (otlp, run) = admitted_run("https://c.example/v1/traces");
        *run.admitted.lock().expect("lock") = Some(admitted);
        for failure in [
            ConnFailure::Refused("policy changed".into()),
            ConnFailure::Unarmed,
        ] {
            let lines = captured(|| otlp.settle(&run, &Err(failure)));
            assert_eq!(*run.admitted.lock().expect("lock"), Some(admitted));
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, tracing::Level::WARN);
            assert!(!lines[0].1.contains("disabling"));
            assert!(lines[0].1.contains("refused"), "{lines:?}");
        }

        captured(|| {
            otlp.settle(
                &run,
                &Ok(ExchangeResponse {
                    status: 200,
                    ..ExchangeResponse::default()
                }),
            )
        });
        assert_eq!(*run.admitted.lock().expect("lock"), Some(admitted));
    }
}

#[test]
fn host_errors_are_quoted_and_scrubbed() {
    let url = "https://opsuser:SECRETpassword@c.example/v1/traces";
    for first_refusal in [false, true] {
        let otlp = Otlp {
            run: RwLock::new(Otlp::start(Endpoint::of(&crate::OtlpSettings {
                url: url.into(),
            }))),
        };
        let run = otlp.run();
        let message = format!("a\nFORGED {}SECRETpassword tail", "é".repeat(241));
        let failure = if first_refusal {
            ConnFailure::Refused(message)
        } else {
            ConnFailure::Failed(message)
        };
        let lines = captured(|| otlp.settle(&run, &Err(failure)));
        assert_eq!(lines.len(), 1);
        let rendered = format!("{}{}", lines[0].1, lines[0].2);
        assert!(!rendered.contains('\n'), "{rendered:?}");
        assert!(rendered.contains("a\\nFORGED"), "{rendered:?}");
        assert!(!rendered.contains("SECRET"), "{rendered:?}");
        let clean = format!("a\nFORGED {}*** tail", "é".repeat(241));
        let expected = clean;
        assert!(rendered.contains(&format!("{expected:?}")), "{rendered:?}");
    }
}

#[test]
fn admission_logs_allow_a_subscriber_to_inspect_the_same_run() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};
    struct Inspect {
        run: Arc<super::Run>,
        unlocked: Arc<AtomicBool>,
    }
    impl Subscriber for Inspect {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {
            self.unlocked
                .store(self.run.admitted.try_lock().is_ok(), Ordering::SeqCst);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    for result in [
        Ok(ExchangeResponse {
            status: 200,
            ..ExchangeResponse::default()
        }),
        Err(ConnFailure::Unarmed),
    ] {
        let otlp = Otlp {
            run: RwLock::new(Otlp::start(Endpoint::of(&crate::OtlpSettings {
                url: "https://c.example/v1/traces".into(),
            }))),
        };
        let run = otlp.run();
        let unlocked = Arc::new(AtomicBool::new(false));
        tracing::subscriber::with_default(
            Inspect {
                run: Arc::clone(&run),
                unlocked: Arc::clone(&unlocked),
            },
            || {
                otlp.settle(&run, &result);
            },
        );
        assert!(
            unlocked.load(Ordering::SeqCst),
            "subscriber cannot inspect admission during its announcement"
        );
    }
}

#[test]
fn a_skipped_line_is_a_warn_line() {
    let lines = captured(|| {
        assert_eq!(batch_body(b"not json\n{\"name\":\"no ids\"}\n"), None);
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|(level, _, _)| *level == tracing::Level::WARN),
        "{lines:?}"
    );
}

/// A `traces` line for the span with id `n`.
fn line(n: u64) -> String {
    format!(
        r#"{{"trace_id":"{n:016x}","span_id":"{n:016x}","name":"s{n}","start":1,"duration_us":1}}"#
    )
}

/// The span ids (as numbers) the request `body` carries, in order.
fn span_ids(body: &[u8]) -> Vec<u64> {
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use prost::Message as _;
    let request = ExportTraceServiceRequest::decode(body).expect("a request");
    request.resource_spans[0].scope_spans[0]
        .spans
        .iter()
        .map(|s| u64::from_be_bytes(s.span_id.clone().try_into().expect("8 bytes")))
        .collect()
}

/// Two valid lines are two spans, in order; a valid line after a non-JSON one is still exported;
/// CRLF line endings, blank lines and a missing trailing newline change nothing.
#[test]
fn a_batch_is_split_into_its_span_lines() {
    let (a, b, c) = (line(1), line(2), line(3));
    let batches = [
        (format!("{a}\n{b}\n"), vec![1, 2]),
        (format!("{a}\n{b}"), vec![1, 2]),
        (format!("{a}\r\n{b}\r\n"), vec![1, 2]),
        (format!("{a}\r\n{b}"), vec![1, 2]),
        (format!("\n\n{a}\n\n   \n{b}\n\n"), vec![1, 2]),
        (format!("not json\n{a}\n"), vec![1]),
        (
            format!("{a}\n{{\"name\":\"no ids\"}}\nnot json\n{b}\n{c}"),
            vec![1, 2, 3],
        ),
    ];
    for (batch, want) in batches {
        let body = batch_body(batch.as_bytes()).unwrap_or_else(|| panic!("{batch:?}: no body"));
        assert_eq!(span_ids(&body), want, "{batch:?}");
    }
    assert_eq!(batch_body(b""), None);
    assert_eq!(batch_body(b"\n\r\n  \n"), None);
}

#[test]
fn a_partial_success_message_echoing_the_authorization_logs_no_token() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://opsuser:hunter2@c.example/v1/traces");
    assert!(run.endpoint.target.authorization.is_some());
    let token = crate::tests::base64(b"opsuser:hunter2");
    for echo in [format!("Basic {token}"), token.clone()] {
        let reply = Ok(ExchangeResponse {
            status: 200,
            body: partial_success_body(1, &format!("bad header authorization: {echo}")),
            ..ExchangeResponse::default()
        });
        let lines = captured(|| otlp.settle(&run, &reply));
        assert_eq!(lines.len(), 1, "{lines:?}");
        let text = format!("{lines:?}");
        assert!(!text.contains(&token), "the token was logged: {text}");
    }
}

#[test]
fn a_partial_success_message_is_quoted_capped_and_need_not_be_utf8() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://c.example/v1/traces");
    let reply = |body: Vec<u8>| {
        Ok(ExchangeResponse {
            status: 200,
            body,
            ..ExchangeResponse::default()
        })
    };
    let long = format!("a\nINJECTED{}", "x".repeat(400));
    let lines = captured(|| otlp.settle(&run, &reply(partial_success_body(1, &long))));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let message = &lines[0].1;
    assert!(!message.contains('\n'), "{message:?}");
    assert!(message.contains("a\\nINJECTED"), "{message:?}");
    assert!(message.ends_with("…\""), "{message:?}");
    assert!(message.chars().count() < 256 + 80, "{message:?}");

    let inner = [0x08, 0x04, 0x12, 0x02, 0xff, b'a'];
    let mut body = vec![0x0a, inner.len() as u8];
    body.extend_from_slice(&inner);
    let lines = captured(|| otlp.settle(&run, &reply(body)));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].2.contains("rejected_spans=4"), "{lines:?}");
}

/// The disabling line and the two skipped-record lines carry their catalogue codes (7140, 7144);
/// the disabling line names the collector. RED before: they carried no `diag` (nor the endpoint).
#[test]
fn the_disabling_and_skipped_record_lines_carry_their_codes() {
    let settings = crate::OtlpSettings {
        url: "https://u:SECRETpw@c.example/v1/traces".into(),
    };
    let otlp = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&settings))),
    };
    let run = otlp.run();
    let refusal = Err(ConnFailure::Refused("the egress class says no".into()));
    let lines = captured(|| otlp.settle(&run, &refusal));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, tracing::Level::ERROR);
    assert_eq!(
        lines[0].2,
        " diag=BUSBAR-7140 endpoint=https://***@c.example/v1/traces"
    );
    let lines = captured(|| {
        assert_eq!(batch_body(b"not json\n{\"name\":\"no ids\"}\n"), None);
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    for (_, _, fields) in &lines {
        assert_eq!(fields, " diag=BUSBAR-7144 records=1");
    }
}

/// A batch of many bad lines writes one skipped-record line per kind of skip, counting the lines it
/// skipped, not one line per record: a bad batch cannot flood the log.
#[test]
fn skipped_records_are_one_counted_line_per_kind_and_batch() {
    let batch = format!(
        "x\n{a}\n{{}}\ny\n{{\"name\":\"no ids\"}}\nz\n{b}\n",
        a = line(1),
        b = line(2)
    );
    let lines = captured(|| {
        let body = batch_body(batch.as_bytes()).expect("the two spans");
        assert_eq!(span_ids(&body), [1, 2]);
    });
    assert_eq!(
        lines,
        [
            (
                tracing::Level::WARN,
                "OTLP span export skipped a line that is not JSON".to_string(),
                " diag=BUSBAR-7144 records=3".to_string()
            ),
            (
                tracing::Level::WARN,
                "OTLP span export skipped a record with no span identity".to_string(),
                " diag=BUSBAR-7144 records=2".to_string()
            ),
        ]
    );
}

/// Every code the declaration states is raised on a line, and the declaration states exactly the
/// six codes the sink raises.
#[test]
fn every_declared_code_is_on_a_line() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let d: serde_json::Value = serde_json::from_str(crate::DECLARES).unwrap();
    let declared: Vec<u64> = d["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .map(|c| c["code"].as_u64().unwrap())
        .collect();
    assert_eq!(declared, vec![7140, 7141, 7142, 7143, 7144, 7145]);
    let (otlp, run) = admitted_run("https://c.example/v1/traces");
    let mut fields = String::new();
    let mut take = |lines: Vec<(tracing::Level, String, String)>| {
        for (_, _, f) in lines {
            fields.push_str(&f);
        }
    };
    take(captured(|| {
        otlp.settle(&run, &Err(ConnFailure::Failed("reset".into())))
    }));
    take(captured(|| {
        otlp.settle(
            &run,
            &Ok(ExchangeResponse {
                status: 500,
                ..ExchangeResponse::default()
            }),
        )
    }));
    take(captured(|| {
        otlp.settle(
            &run,
            &Ok(ExchangeResponse {
                status: 200,
                body: partial_success_body(1, ""),
                ..ExchangeResponse::default()
            }),
        )
    }));
    take(captured(|| {
        otlp.settle(
            &run,
            &Ok(ExchangeResponse {
                status: 200,
                body: partial_success_body(0, "slow down"),
                ..ExchangeResponse::default()
            }),
        )
    }));
    let fresh = Otlp {
        run: RwLock::new(Otlp::start(Endpoint::of(&crate::OtlpSettings {
            url: "https://c.example/v1/traces".into(),
        }))),
    };
    let fresh_run = fresh.run();
    take(captured(|| {
        fresh.settle(&fresh_run, &Err(ConnFailure::Unarmed))
    }));
    take(captured(|| {
        batch_body(b"not json\n{}\n");
    }));
    for code in declared {
        assert!(
            fields.contains(&format!("diag=BUSBAR-{code}")),
            "BUSBAR-{code} is declared but no line carries it: {fields}"
        );
    }
}

/// The Basic `Authorization` rides sealed: the framed head shows `<sealed>` for it (the SDK frames
/// and wipes the value), in the same field order as before, and the instance holds the credential
/// as a `Cred` that verifies against the Basic value. RED before: the value rode as plain bytes.
#[test]
fn the_basic_authorization_rides_sealed() {
    let endpoint = Endpoint::of(&crate::OtlpSettings {
        url: "https://us%40r:p%3Ass@collector.example:4318/v1/traces".into(),
    });
    let ex = endpoint.exchange(b"body".to_vec()).expect("frames");
    let framed = ex.framed_fields();
    assert_eq!(
        framed,
        [
            (&b"content-type"[..], &b"application/x-protobuf"[..]),
            (&b"authorization"[..], &b"<sealed>"[..]),
        ]
    );

    assert!(endpoint
        .target
        .authorization
        .as_ref()
        .expect("held")
        .verify_eq(b"Basic dXNAcjpwOnNz"));

    let plain = Endpoint::of(&crate::OtlpSettings {
        url: "http://127.0.0.1:4318/v1/traces".into(),
    });
    let ex = plain.exchange(Vec::new()).expect("frames");
    assert_eq!(ex.framed_fields().len(), 1);
    assert!(plain.target.authorization.is_none());
}

#[test]
fn the_statement_states_its_alias_rewrite() {
    assert_eq!(super::STATEMENT.rewrites_len, 1);
}

#[test]
fn the_ambiguous_url_refusal_cuts_the_path_and_query_it_echoes() {
    use busbar_contract::abi::sdk::life::Life;
    for (url, shown) in [
        (
            "https://tok/en@collector.example:4318/CANARYpath/x?key=CANARYquery",
            "https:***",
        ),
        (
            "https://tok/en@collector.example/v1/traces?key=CANARYquery#CANARYfrag",
            "https:***",
        ),
        (
            "https://svc:pa/ss@collector.example/CANARYpath",
            "https:***",
        ),
        (
            "https://collector.example/v1/traces?k=CANARYq@b",
            "https:***",
        ),
    ] {
        let settings = serde_json::json!({ "url": url }).to_string();
        let refusal = Otlp::validate(settings.as_bytes()).expect_err(url);
        let text = refusal.text().expect("a refusal says why");
        assert!(text.contains("is ambiguous"), "{text}");
        assert!(!text.contains("CANARY"), "{url}: {text}");
        assert!(
            text.contains(&format!("url `{shown}` is ambiguous")),
            "{url}: {text}"
        );
    }
}

#[test]
fn a_slashless_or_unparsed_url_never_echoes_a_credential() {
    use busbar_contract::abi::sdk::life::Life;
    for (url, secrets) in [
        (
            "https:user:pass@host/x?k=SECRET",
            &["user", "pass", "SECRET"][..],
        ),
        ("https:svc-token/abc@host/x", &["svc-token", "abc"][..]),
        ("https:svc:pa/ss@host/x", &["svc:", "pa/ss"][..]),
        (
            "https://h/hook?to=ops@example.com&key=SECRET",
            &["ops", "corp", "SECRET"][..],
        ),
        ("https://svc:pa/ss@host/x", &["svc:", "pa/ss"][..]),
        (
            "https://bad host:99999/x@y?k=SECRET",
            &["SECRET", "bad host"][..],
        ),
    ] {
        let settings = serde_json::json!({ "url": url }).to_string();
        let parses = url::Url::parse(url).is_ok();
        let verdict = Otlp::validate(settings.as_bytes());
        if let Err(refusal) = &verdict {
            let text = refusal.text().expect("a refusal says why");
            for s in secrets {
                assert!(!text.contains(s), "{url}: `{s}` in {text}");
            }
        }
        if !parses {
            let refusal = verdict.expect_err(url);
            let text = refusal.text().expect("a refusal says why");
            assert!(text.contains("is ambiguous"), "{url}: {text}");
            assert!(
                text.contains("url `https:***` is ambiguous"),
                "{url}: {text}"
            );
        }
        let shown = Endpoint::of(&crate::OtlpSettings { url: url.into() })
            .shown
            .clone();
        for s in secrets {
            assert!(!shown.contains(s), "{url}: `{s}` in shown {shown}");
        }
    }
}

#[test]
fn a_partial_success_warning_with_no_rejection_is_a_7145_line() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    let (otlp, run) = admitted_run("https://u:SECRETpw@c.example/v1/traces");
    let lines = captured(|| {
        otlp.settle(
            &run,
            &Ok(ExchangeResponse {
                status: 200,
                body: partial_success_body(0, "slow down SECRETpw"),
                ..ExchangeResponse::default()
            }),
        )
    });
    assert_eq!(
        lines,
        [(
            tracing::Level::WARN,
            "OTLP collector warned about this batch: \"slow down ***\"".to_string(),
            " diag=BUSBAR-7145 endpoint=https://***@c.example/v1/traces".to_string()
        )]
    );
}

#[test]
fn an_ambiguous_echo_shows_only_an_http_or_https_scheme() {
    use busbar_contract::abi::sdk::life::Life;
    for url in [
        "admin:secret@collector/x",
        "ftp:svc/tok@collector/x?k=SECRET",
    ] {
        let settings = serde_json::json!({ "url": url }).to_string();
        let text = Otlp::validate(settings.as_bytes())
            .expect_err(url)
            .text()
            .expect("a refusal says why")
            .to_string();
        assert!(text.contains("url `***` is ambiguous"), "{url}: {text}");
        assert!(!text.contains("admin") && !text.contains("ftp"), "{text}");
        assert_eq!(crate::log_target(url), "***", "{url}");
    }
}

#[test]
fn capped_cuts_at_the_exact_cap_on_a_char_boundary() {
    use super::capped;
    assert_eq!(capped(&"é".repeat(300)), format!("{}…", "é".repeat(256)));
    assert_eq!(capped(&"é".repeat(256)), "é".repeat(256));
    let long = "é".repeat(257);
    let over = capped(&long);
    assert!(over.ends_with('…'), "{over:?}");
    assert_eq!(over.chars().count(), 257);
}

#[test]
fn guarded_settings_keep_duplicate_and_escaped_url_semantics() {
    let settings = super::parsed(
        br#"{"url":"https://discarded.example/","url":"https://collector.example/v1/\u0074races"}"#,
    )
    .unwrap();
    assert_eq!(settings.url, "https://collector.example/v1/traces");
}
