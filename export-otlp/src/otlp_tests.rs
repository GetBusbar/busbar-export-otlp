// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's private pieces, tested where they are private: what each delivery answers and logs
//! (`Otlp::settle_with_clock`), what a batch makes (`batch_body`), what a request carries
//! (`Endpoint`) and what the settings refuse (`parsed`). The calls themselves (describe, check,
//! open, deliver over a FETCH Need) run through the conformance runner with
//! `testing/conformance/cases.toml`.

use super::*;
use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::host::level;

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

fn fetched(status: u16, body: Vec<u8>) -> Result<Fetched, NeedErr> {
    Ok(Fetched {
        status,
        headers: Vec::new(),
        body: SecureVec::from(body),
    })
}

fn endpoint(url: &str) -> Endpoint {
    Endpoint::of(&OtlpSettings { url: url.into() })
}

/// An instance at `url` whose host has already carried one export, for the answers a 2xx carries.
fn admitted(url: &str) -> Otlp {
    let otlp = Otlp::new(endpoint(url));
    let first = otlp.settle(fetched(200, Vec::new()));
    assert!(first.answer.is_ok());
    assert_eq!(first.notes().count(), 1);
    assert!(first
        .notes()
        .next()
        .unwrap()
        .text
        .ends_with("OTLP tracing enabled"));
    otlp
}

/// The one line `settle` wrote for `result`.
fn one_note(otlp: &Otlp, result: Result<Fetched, NeedErr>) -> Note {
    let settled = otlp.settle(result);
    assert_eq!(settled.notes().count(), 1, "{settled:?}");
    settled
        .transition_note
        .or(settled.response_note)
        .expect("one note")
}

#[test]
fn a_partial_success_reply_is_a_warn_line_and_an_empty_one_is_silent() {
    let otlp = admitted("https://u:SECRETpw@c.example/v1/traces");
    let note = one_note(
        &otlp,
        fetched(200, partial_success_body(3, "too old SECRETpw")),
    );
    assert_eq!(note.level, level::WARN);
    assert_eq!(note.error, 7143);
    assert_eq!(
        note.text,
        "endpoint=https://***@c.example/v1/traces rejected_spans=3 OTLP collector rejected part \
         of this batch: \"too old ***\""
    );
    // A rejection is the collector's verdict on those spans, not a failure: the batch is answered.
    assert!(otlp
        .settle(fetched(200, partial_success_body(2, "")))
        .answer
        .is_ok());

    for body in [partial_success_body(0, ""), Vec::new()] {
        let settled = otlp.settle(fetched(200, body.clone()));
        assert!(settled.notes().next().is_none(), "{body:?}: {settled:?}");
    }
}

#[test]
fn a_partial_success_warning_with_no_rejection_is_a_7145_line() {
    let otlp = admitted("https://u:SECRETpw@c.example/v1/traces");
    let note = one_note(
        &otlp,
        fetched(200, partial_success_body(0, "slow down SECRETpw")),
    );
    assert_eq!((note.level, note.error), (level::WARN, 7145));
    assert_eq!(
        note.text,
        "endpoint=https://***@c.example/v1/traces OTLP collector warned about this batch: \
         \"slow down ***\""
    );
}

#[test]
fn a_negative_rejected_count_warns_that_partial_success_details_are_unavailable() {
    let otlp = admitted("https://u:SECRETpw@c.example/v1/traces");
    for (message, quoted) in [("", "\"\""), ("odd SECRETpw", "\"odd ***\"")] {
        let note = one_note(&otlp, fetched(200, partial_success_body(-3, message)));
        assert_eq!((note.level, note.error), (level::WARN, 7145), "{message:?}");
        assert_eq!(
            note.text,
            format!(
                "endpoint=https://***@c.example/v1/traces rejected_spans=-3 OTLP collector reply \
                 carries a negative rejected span count; partial-success details are \
                 unavailable: {quoted}"
            )
        );
    }
}

#[test]
fn a_malformed_collector_response_warns_without_echoing_its_body() {
    let otlp = admitted("https://c.example/v1/traces");
    for body in [b"<html>SECRETpw</html>".to_vec(), vec![0x0a, 0x80]] {
        let settled = otlp.settle(fetched(200, body));
        assert!(settled.answer.is_ok(), "{settled:?}");
        assert_eq!(settled.notes().count(), 1, "{settled:?}");
        let note = settled.notes().next().unwrap();
        assert_eq!((note.level, note.error), (level::WARN, 7145));
        assert!(
            note.text
                .starts_with("endpoint=https://c.example/v1/traces status=200 error="),
            "{}",
            note.text
        );
        assert!(
            note.text.ends_with(
                "OTLP collector reply is not a valid protobuf response; partial-success details \
                 are unavailable"
            ),
            "{}",
            note.text
        );
        assert!(!note.text.contains("SECRETpw"));
    }
}

#[test]
fn collector_message_cap_counts_characters_and_scrubs_before_truncating() {
    let otlp = admitted("https://opsuser:SECRETpassword@c.example/v1/traces");
    for length in [255, 256, 257] {
        let message = "é".repeat(length);
        let note = one_note(&otlp, fetched(200, partial_success_body(1, &message)));
        let shown = if length > 256 {
            format!("{}…", "é".repeat(256))
        } else {
            message
        };
        assert!(
            note.text
                .ends_with(&format!("rejected part of this batch: {shown:?}")),
            "{length}"
        );
    }
    let message = format!("{}SECRETpassword tail", "é".repeat(250));
    let note = one_note(&otlp, fetched(200, partial_success_body(1, &message)));
    let shown = format!("{}*** ta…", "é".repeat(250));
    assert!(note
        .text
        .ends_with(&format!("rejected part of this batch: {shown:?}")));
}

#[test]
fn capped_cuts_at_the_exact_cap_on_a_char_boundary() {
    assert_eq!(capped(&"é".repeat(300)), format!("{}…", "é".repeat(256)));
    assert_eq!(capped(&"é".repeat(256)), "é".repeat(256));
    let long = "é".repeat(257);
    let over = capped(&long);
    assert!(over.ends_with('…'), "{over:?}");
    assert_eq!(over.chars().count(), 257);
}

#[test]
fn a_partial_success_message_echoing_the_authorization_logs_no_token() {
    let otlp = admitted("https://opsuser:hunter2@c.example/v1/traces");
    let token = crate::tests::base64(b"opsuser:hunter2");
    for echo in [format!("Basic {token}"), token.clone()] {
        let note = one_note(
            &otlp,
            fetched(
                200,
                partial_success_body(1, &format!("bad header authorization: {echo}")),
            ),
        );
        assert!(
            !note.text.contains(&token),
            "the token was logged: {}",
            note.text
        );
    }
}

#[test]
fn a_partial_success_message_is_quoted_capped_and_need_not_be_utf8() {
    let otlp = admitted("https://c.example/v1/traces");
    let long = format!("a\nINJECTED{}", "x".repeat(400));
    let note = one_note(&otlp, fetched(200, partial_success_body(1, &long)));
    assert!(!note.text.contains('\n'), "{:?}", note.text);
    assert!(note.text.contains("a\\nINJECTED"), "{:?}", note.text);
    assert!(note.text.ends_with("…\""), "{:?}", note.text);
    assert!(note.text.chars().count() < 256 + 120, "{:?}", note.text);

    // A message that is not UTF-8 (0xff) is read lossily, never refused.
    let inner = [0x08, 0x04, 0x12, 0x02, 0xff, b'a'];
    let mut body = vec![0x0a, inner.len() as u8];
    body.extend_from_slice(&inner);
    let note = one_note(&otlp, fetched(200, body));
    assert!(note.text.contains("rejected_spans=4"), "{:?}", note.text);
    assert!(note.text.contains("\"\u{fffd}a\""), "{:?}", note.text);
}

#[test]
fn a_first_non_2xx_answer_enables_tracing_and_fails_delivery() {
    let otlp = Otlp::new(endpoint("https://c.example/v1/traces"));
    let settled = otlp.settle(fetched(503, Vec::new()));
    let fail = settled.answer.as_ref().expect_err("a non-2xx is a failure");
    assert_eq!((fail.code(), fail.error()), (failed::F_UPSTREAM, 7141));
    assert_eq!(
        fail.facts().collect::<Vec<_>>(),
        [(busbar_plugin_sdk::fail::fact::FACT_BACKEND_STATUS, 503)]
    );
    assert!(settled.notes().eq([
        Note {
            level: level::INFO,
            error: 0,
            text: "endpoint=https://c.example/v1/traces OTLP tracing enabled".to_string(),
        },
        Note {
            level: level::WARN,
            error: 7141,
            text: "endpoint=https://c.example/v1/traces status=503 OTLP span export returned a \
                       non-2xx status"
                .to_string(),
        },
    ]
    .iter()));
    assert!(otlp
        .settle(fetched(200, Vec::new()))
        .notes()
        .next()
        .is_none());
}

#[test]
fn a_failed_fetch_maps_to_its_failure_and_names_no_credential() {
    let otlp = admitted("https://opsuser:SECRETpassword@c.example/v1/traces");
    for (error, code) in [
        (NeedErr::Unavailable, failed::F_UNAVAILABLE),
        (NeedErr::Timeout, failed::F_TIMEOUT),
        (NeedErr::Tls, failed::F_UNAVAILABLE),
        (NeedErr::Limit, failed::F_LIMIT),
    ] {
        let settled = otlp.settle(Err(error));
        let fail = settled
            .answer
            .as_ref()
            .expect_err("a failed fetch fails the delivery");
        assert_eq!((fail.code(), fail.error()), (code, 7142), "{error:?}");
        assert_eq!(settled.notes().count(), 1);
        assert_eq!(settled.notes().next().unwrap().error, 7142);
        assert!(
            !format!("{settled:?}").contains("SECRET"),
            "{error:?}: {settled:?}"
        );
    }
}

#[test]
fn the_first_refusal_disables_the_run_and_a_late_one_changes_nothing() {
    let otlp = Otlp::new(endpoint("https://u:SECRETpw@c.example/v1/traces"));
    assert!(!otlp.refused());
    let settled = otlp.settle(Err(NeedErr::Denied));
    assert_eq!(settled.notes().count(), 1);
    assert_eq!(settled.notes().next().unwrap().level, level::ERROR);
    assert_eq!(settled.notes().next().unwrap().error, 7140);
    assert_eq!(
        settled.notes().next().unwrap().text,
        "endpoint=https://***@c.example/v1/traces \"the host refused the collector\"; disabling \
         OTLP trace export"
    );
    let fail = settled.answer.as_ref().expect_err("disabled");
    assert_eq!((fail.code(), fail.error()), (refused::R_DENIED, 7140));
    assert!(otlp.refused());
    assert_eq!(fail.code(), Otlp::disabled().code());

    // A refusal after an admitting answer is a failed export, not a verdict: the run stays enabled.
    let admitted = admitted("https://c.example/v1/traces");
    let note = one_note(&admitted, Err(NeedErr::Denied));
    assert_eq!((note.level, note.error), (level::WARN, 7142));
    assert!(
        note.text.ends_with("OTLP span export was refused"),
        "{}",
        note.text
    );
    assert!(!note.text.contains("disabling"));
    assert!(!admitted.refused());
    // And a 2xx after a verdict does not lift it.
    assert!(otlp
        .settle(fetched(200, Vec::new()))
        .notes()
        .next()
        .is_none());
    assert!(otlp.refused());
}

#[test]
fn a_first_transport_error_closes_admission_and_an_http_response_announces_tracing() {
    let otlp = Otlp::new(endpoint("https://c.example/v1/traces"));
    let tls = otlp.settle(Err(NeedErr::Tls));
    let fail = tls
        .answer
        .as_ref()
        .expect_err("the TLS error fails delivery");
    assert_eq!((fail.code(), fail.error()), (failed::F_UNAVAILABLE, 7142));
    assert_eq!(tls.notes().count(), 1);
    assert_eq!(tls.notes().next().unwrap().error, 7142);

    let denied = otlp.settle(Err(NeedErr::Denied));
    assert_eq!(
        denied
            .answer
            .as_ref()
            .expect_err("delivery refused")
            .error(),
        7142
    );
    assert_eq!(denied.notes().count(), 1);
    assert_eq!(denied.notes().next().unwrap().error, 7142);
    assert!(!otlp.refused());

    let response = otlp.settle(fetched(200, Vec::new()));
    assert!(response.answer.is_ok());
    assert_eq!(response.notes().count(), 1);
    assert_eq!(
        (
            response.notes().next().unwrap().level,
            response.notes().next().unwrap().error
        ),
        (level::INFO, 0)
    );
    assert!(response
        .notes()
        .next()
        .unwrap()
        .text
        .ends_with("OTLP tracing enabled"));
    assert!(otlp
        .settle(fetched(200, Vec::new()))
        .notes()
        .next()
        .is_none());
}

#[test]
fn a_userinfo_no_basic_credential_can_carry_is_refused() {
    // Was: cut, one WARN line, exports without it. Flipped by the doctor's ruling: the settings are refused.
    for (username, password) in [
        ("us%3Aer", "sample-pass"),
        ("display%1Fname", "sample-pass"),
        ("display-name", "sample%7Fpass"),
        ("display-name", "sample%0Apass"),
        ("display%FFname", "sample-pass"),
        ("display-name", "sample%FFpass"),
    ] {
        let bag = format!(
            r#"{{"url":"https://{username}:{password}@collector.example:4318/v1/traces"}}"#
        );
        let fail = parsed(bag.as_bytes()).expect_err(&bag);
        assert_eq!(fail.code(), refused::R_CONFIG);
        let text = fail.text();
        assert!(text.contains("url"), "{text}");
        assert!(
            !text.contains(username) && !text.contains(password) && !text.contains("collector"),
            "{text}"
        );
    }

    for url in [
        "https://user:pass@collector.example/v1/traces",
        "https://user:p%40ss@collector.example/v1/traces",
        "https://collector.example/v1/traces",
    ] {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        assert!(parsed(bag.as_bytes()).is_ok(), "{url}");
        let _ = Endpoint::of(&OtlpSettings { url: url.into() });
    }
}

#[test]
fn the_request_carries_the_credential_as_a_header_and_never_in_the_url() {
    for url in [
        "https://user:pass@collector.example/v1/traces",
        "https:user:pass@collector.example/v1/traces",
        " https://user:pass@collector.example/v1/traces",
        "ht\ttps://user:pass@collector.example/v1/traces",
    ] {
        let endpoint = endpoint(url);
        assert_eq!(
            endpoint.collector, "https://collector.example/v1/traces",
            "{url:?}"
        );
        assert_eq!(
            endpoint.headers()[..],
            [
                ("content-type", &b"application/x-protobuf"[..]),
                ("authorization", &b"Basic dXNlcjpwYXNz"[..]),
            ]
        );
    }
    let plain = endpoint("https://collector.example/v1/traces");
    assert_eq!(plain.headers().len(), 1);
}

#[test]
fn a_batch_is_split_into_its_span_lines() {
    let (a, b, c) = (line(1), line(2), line(3));
    let batches = [
        (format!("{a}\n{b}\n"), vec![1, 2], 2),
        (format!("{a}\n{b}"), vec![1, 2], 2),
        (format!("{a}\r\n{b}\r\n"), vec![1, 2], 2),
        (format!("\n\n{a}\n\n   \n{b}\n\n"), vec![1, 2], 2),
        (format!("not json\n{a}\n"), vec![1], 2),
        (
            format!("{a}\n{{\"name\":\"no ids\"}}\nnot json\n{b}\n{c}"),
            vec![1, 2, 3],
            5,
        ),
    ];
    for (batch, want, lines) in batches {
        let made = batch_of(batch.as_bytes());
        let body = made.body.unwrap_or_else(|| panic!("{batch:?}: no body"));
        assert_eq!(span_ids(&body), want, "{batch:?}");
        // Every non-blank line is answered: the ACK covers skipped records too (they are never retried).
        assert_eq!(made.lines, lines, "{batch:?}");
    }
    for empty in [&b""[..], b"\n\r\n  \n"] {
        let made = batch_of(empty);
        assert!(made.body.is_none() && made.lines == 0 && made.notes().next().is_none());
    }
}

/// What `batch_body` makes of the non-blank lines of `text`, each one record as the host writes them.
fn batch_of(text: &[u8]) -> Batched {
    let lines = text
        .split(|b| *b == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace));
    batch_body(&crate::tests::records(lines)).expect("records")
}

/// A newline byte inside a record is part of that one record: a span spread over lines is one line of the
/// batch and one span, and a blank record is a line of the batch that is nothing to skip and logs nothing.
#[test]
fn a_newline_inside_a_record_does_not_split_it() {
    let spread = "{\"trace_id\":\"0000000000000001\",\n\"span_id\":\"0000000000000001\",\n\"name\":\"s1\",\n\"start\":1,\n\"duration_us\":1}";
    let batch = crate::tests::records([spread.as_bytes(), b"", b"  ", line(2).as_bytes()]);
    let made = batch_body(&batch).expect("records");
    assert_eq!(span_ids(made.body.as_ref().expect("two spans")), [1, 2]);
    assert_eq!(made.lines, 4);
    assert!(made.notes().next().is_none());
}

/// A record that is not generic TEXT, or a batch that does not frame, is refused whole.
#[test]
fn a_record_that_is_not_text_or_does_not_frame_is_refused() {
    let mut other = crate::tests::records([line(1).as_bytes()]);
    other[0] = 2; // generic FAIL, not TEXT
    assert_eq!(batch_body(&other).err(), Some(Unreadable::Tag(2)));
    let mut cut = crate::tests::records([line(1).as_bytes(), line(2).as_bytes()]);
    cut.truncate(cut.len() - 1);
    assert_eq!(batch_body(&cut).err(), Some(Unreadable::Framing));
}

/// PIN, written before the batch is read as records: the request body three span lines make, as hex (also
/// exercised through a whole delivery in `testing/conformance/cases.toml`).
const PINNED_REQUEST_HEX: &str = "0acb010a1a0a180a0c736572766963652e6e616d6512080a0662757362617212ac010a080a0662757362617212340a1000000000000000000000000000000001120800000000000000012a027331300139e80300000000000041d00700000000000012340a1000000000000000000000000000000002120800000000000000022a027332300139e80300000000000041d00700000000000012340a1000000000000000000000000000000003120800000000000000032a027333300139e80300000000000041d007000000000000";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn pinned_request_bytes_of_a_clean_batch() {
    let batch: String = (1..=3).map(|n| format!("{}\n", line(n))).collect();
    let made = batch_of(batch.as_bytes());
    assert_eq!(made.lines, 3);
    assert_eq!(hex(made.body.as_ref().expect("a body")), PINNED_REQUEST_HEX);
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

/// A batch of many bad lines writes one skipped-record line per kind of skip, counting the lines it
/// skipped, not one line per record: a bad batch cannot flood the log. A line that is not JSON is
/// logged as such, not as a record with no span identity.
#[test]
fn skipped_records_are_one_counted_line_per_kind_and_batch() {
    let batch = format!(
        "x\n{a}\n{{}}\ny\n{{\"name\":\"no ids\"}}\nz\n{b}\n",
        a = line(1),
        b = line(2)
    );
    let made = batch_of(batch.as_bytes());
    assert_eq!(span_ids(made.body.as_ref().expect("the two spans")), [1, 2]);
    assert!(made.notes().eq([
        Note {
            level: level::WARN,
            error: 7144,
            text: "records=3 OTLP span export skipped a line that is not JSON".to_string()
        },
        Note {
            level: level::WARN,
            error: 7144,
            text: "records=2 OTLP span export skipped a record with no span identity".to_string()
        },
    ]
    .iter()));
    let none = batch_of(b"not json\n{\"name\":\"no ids\"}\n");
    assert!(none.body.is_none());
    assert_eq!((none.lines, none.notes().count()), (2, 2));
}

/// The declaration is exactly the six numbers the sink raises, ascending (`d.errors` needs that), and
/// every one is carried by a line or a `Fail` some answer gives.
#[test]
fn every_declared_error_number_is_raised() {
    assert_eq!(ERRORS, &[7140, 7141, 7142, 7143, 7144, 7145]);
    assert!(ERRORS.windows(2).all(|w| w[0] < w[1]));

    let mut raised: Vec<u16> = Vec::new();
    let mut take = |settled: Settled| {
        raised.extend(settled.notes().map(|n| n.error));
        raised.extend(settled.answer.err().map(|f| f.error()));
    };
    let otlp = admitted("https://c.example/v1/traces");
    take(otlp.settle(Err(NeedErr::Unavailable)));
    take(otlp.settle(fetched(500, Vec::new())));
    take(otlp.settle(fetched(200, partial_success_body(1, ""))));
    take(otlp.settle(fetched(200, partial_success_body(0, "slow down"))));
    take(Otlp::new(endpoint("https://c.example/v1/traces")).settle(Err(NeedErr::Denied)));
    raised.extend(batch_of(b"not json\n{}\n").notes().map(|n| n.error));
    for number in ERRORS {
        assert!(
            raised.contains(number),
            "{number} is declared but nothing raises it"
        );
    }
    assert!(
        raised.iter().all(|n| ERRORS.contains(n) || *n == 0),
        "{raised:?}"
    );
}

#[test]
fn the_settings_refuse_in_the_grammars_words_and_say_why() {
    let refused_text = |bag: &[u8]| {
        let fail = parsed(bag).expect_err("refused");
        assert_eq!(fail.code(), refused::R_CONFIG);
        fail.text().to_string()
    };
    let empty = refused_text(b"");
    assert!(
        empty.starts_with("settings: ") && empty.contains("missing field `url`"),
        "{empty}"
    );
    assert!(refused_text(b"{}").contains("missing field `url`"));
    // Every array is refused with the one refusal: the schema requires an object.
    let arrays: [&[u8]; 5] = [
        b"[]",
        b" \n [\"https://collector.invalid/v1/traces\"]",
        b"[7]",
        b"[\"https://a.invalid/\",\"https://b.invalid/\"]",
        b"[{\"url\":\"https://collector.invalid/v1/traces\"}]",
    ];
    for array in arrays {
        assert_eq!(
            refused_text(array),
            "settings: expected a JSON object",
            "{}",
            String::from_utf8_lossy(array)
        );
    }
    assert_eq!(
        refused_text(b"null"),
        "settings: invalid type, expected struct OtlpSettings"
    );
    assert!(refused_text(br#"{"url":"https://c.example/","extra":1}"#)
        .contains("unknown field `extra`"));
    assert_eq!(
        refused_text(br#"{"url":7}"#),
        "settings: invalid type, expected a string"
    );
    let scheme = refused_text(br#"{"url":"ftp://c.example/v1/traces"}"#);
    assert!(
        scheme.contains("must be an http:// or https:// URL"),
        "{scheme}"
    );
    let bad = refused_text(br#"{"url":"not a url"}"#);
    assert!(bad.contains("must be an http:// or https:// URL"), "{bad}");
    let port = refused_text(br#"{"url":"https://c.example:65536/SECRET?token=SECRET"}"#);
    assert!(port.contains("invalid port number"), "{port}");
    assert!(
        !port.contains("SECRET") && !port.contains("c.example"),
        "{port}"
    );

    let ok = parsed(br#"{"url":"https://collector.example/v1/traces"}"#).expect("parses");
    assert_eq!(ok.url, "https://collector.example/v1/traces");
}

#[test]
fn an_invalid_port_with_an_at_sign_has_a_masked_parse_diagnostic() {
    let bag = br#"{"url":"https://@collector.invalid:65536/v1/traces"}"#;
    let fail = parsed(bag).expect_err("invalid port");
    assert_eq!(fail.code(), refused::R_CONFIG);
    let text = fail.text();
    assert!(text.contains("url `https:***` is ambiguous"), "{text}");
    assert!(text.contains("invalid port number"), "{text}");
    assert!(text.contains("%2F"), "{text}");
    assert!(!text.contains("after its host"), "{text}");
    assert!(!text.contains("collector.invalid"), "{text}");
}

#[test]
fn an_empty_userinfo_label_is_removed_without_a_basic_warning() {
    let settings = OtlpSettings {
        url: "https://@collector.invalid/v1/traces".into(),
    };
    let endpoint = Endpoint::of(&settings);
    assert_eq!(endpoint.collector, "https://collector.invalid/v1/traces");
    assert!(endpoint.authorization.is_none());
}

#[test]
fn missing_endpoint_authorization_refuses_configured_userinfo_without_echoing_the_url() {
    let settings = parsed(
        br#"{"url":"https://sample-user:p%40ss@collector.invalid/v1/traces?token=sample-token"}"#,
    )
    .expect("valid settings");
    assert!(crate::carries_userinfo(&settings.url));
    let mut endpoint = Endpoint::of(&settings);
    assert!(endpoint.authorization.is_some());
    check_endpoint_authorization(&settings.url, &endpoint).expect("configured header is present");

    // Simulate a failed credential allocation in Endpoint::of after settings validation.
    endpoint.authorization = None;
    let fail = check_endpoint_authorization(&settings.url, &endpoint)
        .expect_err("configured header is missing");
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert_eq!(fail.text(), USERINFO_REFUSED);
    for secret in ["sample-user", "p%40ss", "p@ss", "sample-token"] {
        assert!(!fail.text().contains(secret));
    }
}

#[test]
fn absent_and_empty_userinfo_need_no_endpoint_authorization() {
    for url in [
        "http://collector.invalid/v1/traces",
        "http://@collector.invalid/v1/traces",
        "http://:@collector.invalid/v1/traces",
    ] {
        assert!(!crate::carries_userinfo(url), "{url}");
        let endpoint = endpoint(url);
        assert!(endpoint.authorization.is_none(), "{url}");
        assert_eq!(endpoint.collector, "http://collector.invalid/v1/traces");
        check_endpoint_authorization(url, &endpoint).expect("no credential was configured");
    }
}

#[test]
fn an_ambiguous_url_is_refused_without_its_credential() {
    for (url, secret) in [
        ("https://tok/en@collector.example/v1/traces", "tok/en"),
        ("https://u:123/x@collector.example/v1/traces", "u:123/x"),
        ("https://collector.example/v1/traces?k=a@b", "k=a"),
    ] {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        let fail = parsed(bag.as_bytes()).expect_err(url);
        assert_eq!(fail.code(), refused::R_CONFIG);
        let text = fail.text();
        assert!(text.contains("is ambiguous"), "{text}");
        assert!(text.contains("%2F"), "{text}");
        assert!(!text.contains(secret), "{url}: {text}");
    }
    for url in [
        "https://u:p@collector.example/v1/traces",
        "https://tok%2Fen@collector.example/v1/traces",
        "http://127.0.0.1:4318/v1/traces",
        "https://collector.example/v1/%40traces",
    ] {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        assert!(parsed(bag.as_bytes()).is_ok(), "{url}");
    }
}

#[test]
fn the_ambiguous_url_refusal_cuts_the_path_and_query_it_echoes() {
    for url in [
        "https://tok/en@collector.example:4318/CANARYpath/x?key=CANARYquery",
        "https://tok/en@collector.example/v1/traces?key=CANARYquery#CANARYfrag",
        "https://svc:pa/ss@collector.example/CANARYpath",
        "https://collector.example/v1/traces?k=CANARYq@b",
    ] {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        let fail = parsed(bag.as_bytes()).expect_err(url);
        let text = fail.text();
        assert!(text.contains("is ambiguous"), "{text}");
        assert!(!text.contains("CANARY"), "{url}: {text}");
        assert!(
            text.contains("url `https:***` is ambiguous"),
            "{url}: {text}"
        );
    }
}

#[test]
fn a_slashless_or_unparsed_url_never_echoes_a_credential() {
    // Every row states its verdict, so an accepted ambiguous URL cannot pass vacuously.
    for (url, ambiguous, secrets) in [
        (
            "https:user:pass@host/x?k=SECRET",
            false,
            &["user", "pass", "SECRET"][..],
        ),
        (
            "https:svc-token/abc@host/x",
            true,
            &["svc-token", "abc"][..],
        ),
        ("https:svc:pa/ss@host/x", true, &["svc:", "pa/ss"][..]),
        ("https://svc:pa/ss@host/x", true, &["svc:", "pa/ss"][..]),
        (
            "https://bad host:99999/x@y?k=SECRET",
            true,
            &["SECRET", "bad host"][..],
        ),
    ] {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        let parses = url::Url::parse(url).is_ok();
        let verdict = parsed(bag.as_bytes());
        if !ambiguous {
            assert!(verdict.is_ok(), "{url} must be accepted");
        } else {
            let fail = verdict.expect_err(url);
            assert_eq!(fail.code(), refused::R_CONFIG, "{url}");
            assert!(
                fail.text().contains("is ambiguous"),
                "{url}: {}",
                fail.text()
            );
            for s in secrets {
                assert!(!fail.text().contains(s), "{url}: `{s}` in {}", fail.text());
            }
            if !parses {
                assert!(
                    fail.text().contains("url `https:***` is ambiguous"),
                    "{url}: {}",
                    fail.text()
                );
            }
        }
        let shown = endpoint(url).shown.clone();
        for s in secrets {
            assert!(!shown.contains(s), "{url}: `{s}` in shown {shown}");
        }
    }
}

#[test]
fn an_ambiguous_echo_shows_only_an_http_or_https_scheme() {
    for url in [
        "admin:secret@collector/x",
        "ftp:svc/tok@collector/x?k=SECRET",
    ] {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        let fail = parsed(bag.as_bytes()).expect_err(url);
        let text = fail.text();
        assert!(text.contains("url `***` is ambiguous"), "{url}: {text}");
        assert!(!text.contains("admin") && !text.contains("ftp"), "{text}");
        assert_eq!(crate::log_target(url), "***", "{url}");
    }
}

#[test]
fn a_collector_credential_never_renders_through_debug() {
    let url = "https://opsuser:hunter2@c.example/v1/traces?api-key=KEY";
    let otlp = Otlp::new(endpoint(url));
    let token = crate::tests::base64(b"opsuser:hunter2");
    let text = format!("{:?}", otlp.endpoint);
    for secret in ["opsuser", "hunter2", "KEY", token.as_str()] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert!(text.contains("<redacted>"), "{text}");
    let settings = OtlpSettings { url: url.into() };
    let text = format!("{settings:?}");
    assert!(!text.contains("hunter2") && !text.contains("KEY"), "{text}");
}

/// The describe's schema is the file the repo publishes, with `url` a plain string (core resolves a
/// module reference at the declared `D_REF_PATH` before the plugin reads the bag).
#[test]
fn the_settings_schema_states_url_as_a_plain_required_string() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema is JSON");
    assert_eq!(schema["required"], serde_json::json!(["url"]));
    assert_eq!(schema["additionalProperties"], serde_json::json!(false));
    assert_eq!(
        schema["properties"]["url"]["type"],
        serde_json::json!("string")
    );
    let validator = jsonschema::validator_for(&schema).expect("a valid schema");
    for ok in [
        serde_json::json!({"url": "https://collector.example/v1/traces"}),
        serde_json::json!({"url": "http://localhost:4318/v1/traces"}),
    ] {
        assert!(validator.is_valid(&ok), "{ok}");
        assert!(parsed(ok.to_string().as_bytes()).is_ok(), "{ok}");
    }
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"url": 7}),
        serde_json::json!({"url": "https://c.example/", "extra": true}),
    ] {
        assert!(!validator.is_valid(&bad), "{bad}");
        assert!(parsed(bad.to_string().as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn a_settings_refusal_never_echoes_the_bag() {
    for bag in [
        &br#"{"url":"https://u:S3CR@h/"x"#[..],
        br#"{"url":"https://u:S3CR@h/","x":1}"#,
        br#"{"url":"https://u:S3CR@h/","url":2}"#,
    ] {
        let fail = parsed(bag).expect_err("refused");
        assert_eq!(fail.code(), refused::R_CONFIG);
        let text = fail.text();
        assert!(text.starts_with("settings: "), "{text}");
        assert!(!text.contains("S3CR"), "the refusal echoes the bag: {text}");
        assert!(!text.contains('\n'), "the refusal is one line: {text}");
        assert!(!text.contains(" at line "), "{text}");
    }
}

/// export 4.0: `deliver` states its line count. The count and the batch are one fact said twice, so a batch
/// that holds another number of lines is refused whole (R_INVALID), naming both numbers, before anything is sent.
#[test]
fn a_stated_line_count_the_batch_does_not_hold_is_refused_naming_both() {
    let batch = crate::tests::records([&b""[..], b" ", b"{}"]);
    let Err(error) = batch_body(&batch).expect("records").validate_count(2) else {
        panic!("expected a line count mismatch");
    };
    let fail = error.fail();
    assert_eq!(fail.code(), refused::R_INVALID);
    assert_eq!(
        fail.text(),
        "core stated 2 lines for a delivered batch that holds 3"
    );
    // Every record is a line of the batch, including blank records.
    assert!(batch_body(&batch)
        .expect("records")
        .validate_count(3)
        .is_ok());
}

impl Otlp {
    fn settle(&self, result: Result<Fetched, NeedErr>) -> Settled {
        self.settle_with_clock(result, || panic!("unexpected host clock read"))
    }
}

fn response_with_headers(status: u16, headers: &[(&str, &[u8])]) -> Result<Fetched, NeedErr> {
    Ok(Fetched {
        status,
        headers: headers
            .iter()
            .map(|&(name, value)| (name.to_string(), SecureVec::from(value)))
            .collect(),
        body: SecureVec::default(),
    })
}

#[test]
fn throttling_responses_forward_a_single_decimal_retry_after() {
    let otlp = admitted("https://c.example/v1/traces");
    for (status, value, seconds) in [
        (429, &b" \t012\t "[..], 12),
        (503, b"0", 0),
        (503, b"18446744073709551615", u64::MAX),
    ] {
        let result = response_with_headers(status, &[("ReTrY-AfTeR", value)]);
        let settled = otlp.settle(result);
        let fail = settled.answer.as_ref().expect_err("non-2xx");
        assert_eq!((fail.code(), fail.error()), (failed::F_UPSTREAM, 7141));
        assert!(fail.facts().eq([
            (fact::FACT_RETRY_AFTER_S, seconds),
            (fact::FACT_BACKEND_STATUS, u64::from(status)),
        ]));
    }
}

#[test]
fn ambiguous_malformed_or_unsupported_retry_after_supplies_no_hint() {
    let otlp = admitted("https://c.example/v1/traces");
    let cases: &[&[(&str, &[u8])]] = &[
        &[],
        &[("retry-after", b"\t ")],
        &[("retry-after", b"+12")],
        &[("retry-after", b"12 34")],
        &[("retry-after", b"12, 34")],
        &[("retry-after", b"18446744073709551616")],
        &[("retry-after", b"\xff")],
        &[("retry-after", b"15"), ("Retry-After", b"15")],
        &[("retry-after", b"15"), ("Retry-After", b"unknown")],
        &[("retry-after", b"Sun, 06 Nov 1994 08:49:37 GMT\r")],
        &[("retry-after", b"Sunday, 06-Nov-94X08:49:37 GMT")],
        &[("retry-after", b"Sun, 06 Nov 1994 08:49:37 GMT, 12")],
        &[("retry-after", b"Wed, 31 Dec 1969 00:00:00 GMT")],
        // Wednesday matches 1969. The obsolete year 69 maps to 2069, whose weekday differs.
        &[("retry-after", b"Wednesday, 31-Dec-69 00:00:00 GMT")],
    ];
    for status in [429, 503] {
        for headers in cases {
            let fail = otlp
                .settle(response_with_headers(status, headers))
                .answer
                .expect_err("non-2xx");
            assert_eq!((fail.code(), fail.error()), (failed::F_UPSTREAM, 7141));
            assert!(
                fail.facts()
                    .eq([(fact::FACT_BACKEND_STATUS, u64::from(status))]),
                "{headers:?}"
            );
        }
    }

    let fail = otlp
        .settle(response_with_headers(500, &[("retry-after", b"15")]))
        .answer
        .expect_err("non-2xx");
    assert!(fail.facts().eq([(fact::FACT_BACKEND_STATUS, 500)]));
}

#[test]
fn retry_after_dates_use_the_host_clock_and_saturate_at_zero() {
    const DATE_S: u64 = 784_111_777;
    let otlp = admitted("https://c.example/v1/traces");
    for (value, now_s, seconds) in [
        (
            &b" \tSun, 06 Nov 1994 08:49:37 GMT "[..],
            DATE_S - 30,
            Some(30),
        ),
        (b"Sunday, 06-Nov-94 08:49:37 GMT", DATE_S + 1, Some(0)),
        (b"Sun Nov  6 08:49:37 1994", DATE_S, Some(0)),
        (b"Wednesday, 09-Nov-94 08:49:37 GMT", DATE_S, Some(259_200)),
        (b"Sun, 06 Nov 1994 08:49:37 GMT", 0, None),
    ] {
        let result = response_with_headers(503, &[("retry-after", value)]);
        let fail = otlp
            .settle_with_clock(result, || now_s)
            .answer
            .expect_err("non-2xx");
        assert_eq!((fail.code(), fail.error()), (failed::F_UPSTREAM, 7141));
        assert!(fail.facts().eq(seconds
            .map(|seconds| (fact::FACT_RETRY_AFTER_S, seconds))
            .into_iter()
            .chain([(fact::FACT_BACKEND_STATUS, 503)])));
    }
}

// ---- the deliveries and credential refusals the harness tests (records.rs, url_credential.rs, suite.rs) made ----

/// The operator's URL: userinfo (it leaves the URL as `Authorization: Basic`).
const OPERATOR_URL: &str = "https://user:pass@collector.example:4318/v1/traces";
/// What the sink POSTs to.
const POSTED_URL: &str = "https://collector.example:4318/v1/traces";

/// A `traces` line for the span with id `n`, on one line.
fn span(n: u64) -> String {
    format!(
        r#"{{"trace_id":"{n:016x}","span_id":"{n:016x}","name":"s{n}","start":1,"duration_us":1}}"#
    )
}

/// The same span with a newline byte between its members: still one JSON value, so still one record.
fn spread(n: u64) -> String {
    format!(
        "{{\"trace_id\":\"{n:016x}\",\n\"span_id\":\"{n:016x}\",\n\"name\":\"s{n}\",\n\"start\":1,\n\"duration_us\":1}}"
    )
}

fn batch_of_spans(spans: &[String]) -> Batched {
    let batch = crate::tests::records(spans.iter().map(String::as_bytes));
    batch_body(&batch).expect("a readable batch")
}

/// The request the sink makes for a batch: this URL, these headers, this body, this reply bound.
fn pinned(spans: &[String]) {
    let endpoint = Endpoint::of(&OtlpSettings {
        url: OPERATOR_URL.into(),
    });
    assert_eq!(METHOD, "POST");
    assert_eq!(endpoint.collector, POSTED_URL);
    let headers: Vec<(&str, &[u8])> = endpoint.headers().to_vec();
    assert_eq!(
        headers,
        [
            ("content-type", b"application/x-protobuf".as_slice()),
            ("authorization", b"Basic dXNlcjpwYXNz".as_slice()),
        ]
    );
    let batched = batch_of_spans(spans);
    assert_eq!(hex(&batched.body.expect("a request")), PINNED_REQUEST_HEX);
    assert_eq!(REPLY_LIMIT, 64 * 1024);
}

/// PIN: a batch of several records with no newline in a value makes exactly this one request.
#[test]
fn records_without_a_newline_make_this_exact_request() {
    let spans: Vec<String> = (1..=3).map(span).collect();
    pinned(&spans);
}

/// A newline byte inside a record is part of that one record: the same three spans, each spread over lines, make
/// the same request.
#[test]
fn spread_records_make_the_pinned_request() {
    let spans: Vec<String> = (1..=3).map(spread).collect();
    pinned(&spans);
}

/// Three records are three lines, accepted as three (one request for the batch).
#[test]
fn records_with_newlines_are_counted_as_that_many_lines() {
    let spans: Vec<String> = (1..=3).map(spread).collect();
    let batched = batch_of_spans(&spans);
    assert_eq!(batched.lines, 3);
    assert!(batched.body.is_some());
}

/// A batch on any stream but `traces` is refused as invalid (and so nothing is fetched).
#[test]
fn a_batch_on_another_stream_is_refused() {
    assert!(carried(Stream::TRACES).is_ok());
    let fail = carried(Stream::COSTS).expect_err("another stream");
    assert_eq!(fail.code(), refused::R_INVALID);
}

/// A batch with no span in it is accepted whole, with no request to send.
#[test]
fn a_batch_with_no_span_makes_no_request() {
    let lines: [&[u8]; 3] = [b"not json", b"{}", b" "];
    let batched = batch_body(&crate::tests::records(lines)).expect("readable");
    assert!(batched.body.is_none());
    assert_eq!(batched.lines, 3);
}

/// Userinfo no Basic credential can carry (RFC 7617), and why each is refused; every one carries the canary in
/// both halves so a refusal that echoed it would show.
const MALFORMED: [(&str, &str); 6] = [
    (
        "https://canary%3Auser:canarypw@collector.example:4318/v1/traces",
        "username holds ':'",
    ),
    (
        "https://canary%1Fuser:canarypw@collector.example:4318/v1/traces",
        "username holds a control character",
    ),
    (
        "https://canaryuser:canary%7Fpw@collector.example:4318/v1/traces",
        "password holds a control character",
    ),
    (
        "https://canaryuser:canary%0Apw@collector.example:4318/v1/traces",
        "password holds a line feed",
    ),
    (
        "https://canary%FFuser:canarypw@collector.example:4318/v1/traces",
        "username is not UTF-8",
    ),
    (
        "https://canaryuser:canarypw%FF@collector.example:4318/v1/traces",
        "password is not UTF-8",
    ),
];

/// A credential written in the `url` setting is sent exactly as configured or the settings are refused (R_CONFIG,
/// words that name `url` and carry nothing of the credential). `check` and `open` both read the bag through
/// `parsed`, and `check` states its FETCH endpoint only after `parsed` accepts, so a refusal makes no FETCH.
#[test]
fn a_url_credential_basic_cannot_carry_is_refused_not_dropped() {
    for (url, why) in MALFORMED {
        let bag = format!(r#"{{"url":"{url}"}}"#);
        let fail = parsed(bag.as_bytes()).err().unwrap_or_else(|| {
            panic!("accepted a url whose {why}: {url}");
        });
        assert_eq!(fail.code(), refused::R_CONFIG, "{why}");
        assert!(fail.text().contains("url"), "{why}: {}", fail.text());
        assert!(!fail.text().contains("canary"), "{why}: {}", fail.text());
    }
}

/// The control: a credential Basic can carry is accepted, so the refusals above are about the credential.
#[test]
fn a_url_credential_basic_can_carry_is_accepted() {
    let bag = r#"{"url":"https://user:p%40ss@collector.example:4318/v1/traces"}"#;
    assert!(parsed(bag.as_bytes()).is_ok());
}

/// A bag without a url and an ambiguous credential url are refused R_CONFIG (were the migrate-suite refusals).
#[test]
fn a_bag_without_a_url_and_an_ambiguous_credential_url_are_refused() {
    for bag in [
        r"{}".to_string(),
        r#"{"url":"https://tok/en@collector.example/v1/traces"}"#.to_string(),
    ] {
        let fail = parsed(bag.as_bytes()).expect_err("refused");
        assert_eq!(fail.code(), refused::R_CONFIG, "{bag}");
    }
}

/// The error numbers the sink declares are the diagnostics file's rows (C-ERRORS' otlp arm).
#[test]
fn the_diagnostics_file_matches_the_declared_error_numbers() {
    const FILE: &str = include_str!("../../docs/diagnostics.json");
    let numbers: Vec<u16> = FILE
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"number\": "))
        .map(|n| n.trim_end_matches(',').parse().expect("a number"))
        .collect();
    assert_eq!(numbers, ERRORS);
    for code in FILE
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"code\": "))
    {
        assert!(code.starts_with("\"BUSBAR-busbar-export-otlp-"), "{code}");
    }
}

#[test]
fn parsed_refuses_collector_url_exceeding_2048_bytes() {
    let prefix = "https://collector.example/";
    let exact_len = 2048 - prefix.len();
    let exact_bag = format!(r#"{{"url":"{prefix}{}"}}"#, "a".repeat(exact_len));
    assert!(parsed(exact_bag.as_bytes()).is_ok());

    let over_bag = format!(r#"{{"url":"{prefix}{}"}}"#, "a".repeat(2048));
    let fail = parsed(over_bag.as_bytes()).expect_err("over-limit url must be refused");
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("2,048"), "{}", fail.text());
    assert!(
        !fail.text().contains("collector.example"),
        "{}",
        fail.text()
    );
}

#[test]
fn a_second_denied_need_after_refused_returns_disabled_with_no_notes() {
    let otlp = Otlp::new(endpoint("https://c.example/v1/traces"));
    let first = otlp.settle(Err(NeedErr::Denied));
    let first_fail = first.answer.as_ref().expect_err("first refusal disables");
    assert_eq!(
        (first_fail.code(), first_fail.error()),
        (refused::R_DENIED, 7140)
    );
    assert!(otlp.refused());

    let second = otlp.settle(Err(NeedErr::Denied));
    assert!(second.notes().next().is_none(), "{second:?}");
    let fail = second.answer.as_ref().expect_err("already disabled");
    assert_eq!((fail.code(), fail.error()), (refused::R_DENIED, 7140));
}

#[test]
fn unknown_field_redaction_fallback_and_words_control_escaping() {
    let key_64 = "a".repeat(64);
    let key_65 = "a".repeat(65);
    for (bag, want_redacted) in [
        (
            r#"{"url":"https://collector.example/","https://u:SECRET@h":1}"#.to_string(),
            true,
        ),
        (
            r#"{"url":"https://collector.example/","1bad":1}"#.to_string(),
            true,
        ),
        (
            format!(r#"{{"url":"https://collector.example/","{key_65}":1}}"#),
            true,
        ),
        (
            format!(r#"{{"url":"https://collector.example/","{key_64}":1}}"#),
            false,
        ),
    ] {
        let fail = parsed(bag.as_bytes()).expect_err("unknown field refused");
        assert_eq!(fail.code(), refused::R_CONFIG);
        if want_redacted {
            assert_eq!(fail.text(), "settings: unknown field, expected `url`");
            assert!(!fail.text().contains("SECRET"), "{}", fail.text());
            assert!(!fail.text().contains("1bad"), "{}", fail.text());
            assert!(!fail.text().contains(&key_65), "{}", fail.text());
        } else {
            assert_eq!(
                fail.text(),
                format!("settings: unknown field `{key_64}`, expected `url`")
            );
        }
    }

    for raw in [
        b"{\"url\":\"a\x01b\"}".as_slice(),
        b"{\"url\":\x01}".as_slice(),
        b"{\"url\":\xe2\x80\xa8}".as_slice(),
        b"{\"url\":\xe2\x80\xa9}".as_slice(),
    ] {
        let err = OtlpSettings::parse(raw).expect_err("malformed json");
        let words = crate::config::words(&err);
        assert!(
            !words
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
            "{words:?}"
        );
        let fail = parsed(raw).expect_err("refused");
        assert_eq!(fail.code(), refused::R_CONFIG);
        assert!(fail.text().starts_with("settings: "), "{}", fail.text());
    }
}

#[test]
fn retry_after_enforces_33_byte_http_date_boundary() {
    const DATE_S: u64 = 784_370_977;
    let otlp = admitted("https://c.example/v1/traces");

    let valid_33 = b"Wednesday, 09-Nov-94 08:49:37 GMT";
    assert_eq!(valid_33.len(), 33);
    let ok = otlp
        .settle_with_clock(
            response_with_headers(503, &[("retry-after", valid_33)]),
            || DATE_S - 10,
        )
        .answer
        .expect_err("non-2xx");
    assert!(ok.facts().eq([
        (fact::FACT_RETRY_AFTER_S, 10),
        (fact::FACT_BACKEND_STATUS, 503),
    ]));

    for over in [
        &b"Wednesday, 09-Nov-94  08:49:37 GMT"[..],
        &b"Wednesday, 09 Nov 1994 08:49:37 GMT"[..],
    ] {
        assert!(over.len() > 33);
        let fail = otlp
            .settle_with_clock(response_with_headers(503, &[("retry-after", over)]), || {
                DATE_S - 10
            })
            .answer
            .expect_err("non-2xx");
        assert!(fail.facts().eq([(fact::FACT_BACKEND_STATUS, 503)]));
    }
}

#[test]
fn settings_parse_decodes_escaped_url_and_refuses_duplicate_or_number_bag() {
    let ok = parsed(br#"{"url":"https://u:p\u0061ss@collector.example/v1/traces"}"#)
        .expect("escaped url parses");
    assert_eq!(ok.url, "https://u:pass@collector.example/v1/traces");

    let dup = parsed(br#"{"url":"https://a.example/","url":"https://b.example/"}"#)
        .expect_err("duplicate url");
    assert_eq!(dup.text(), "settings: duplicate field `url`");

    let num = parsed(b"42").expect_err("number bag");
    assert_eq!(
        num.text(),
        "settings: invalid type, expected struct OtlpSettings"
    );
}
