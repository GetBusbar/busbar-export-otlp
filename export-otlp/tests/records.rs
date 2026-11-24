// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the sink POSTs for a delivered `traces` batch, through the SDK's safe test host. The host hands a batch
//! as one generic TEXT record per line (busbar-ports `codec::export::encode_batch`; ruling p3-1), so these tests
//! give `deliver` its lines the way the pump does and read the one outgoing request off the scripted FETCH.
//!
//! The expected request is a constant: the bytes a set of span lines makes on the wire, whatever carries them in.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_export_otlp::PLUGIN;
use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::need::egress;
use busbar_plugin_test::fake_needs::{FakeNeeds, FetchNeed};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::{CallCx, PortError};

/// The operator's URL: userinfo (it leaves the URL as `Authorization: Basic`).
const OPERATOR_URL: &str = "https://user:pass@collector.example:4318/v1/traces";
/// What the sink POSTs to.
const POSTED_URL: &str = "https://collector.example:4318/v1/traces";
const STREAM_TRACES: u32 = 2;
/// The request body three span lines (`span(1)`, `span(2)`, `span(3)`) make, as hex: pinned from the sink before
/// it read a batch as records.
const PINNED_REQUEST_HEX: &str = "0acb010a1a0a180a0c736572766963652e6e616d6512080a0662757362617212ac010a080a0662757362617212340a1000000000000000000000000000000001120800000000000000012a027331300139e80300000000000041d00700000000000012340a1000000000000000000000000000000002120800000000000000022a027332300139e80300000000000041d00700000000000012340a1000000000000000000000000000000003120800000000000000032a027333300139e80300000000000041d007000000000000";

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

#[derive(Debug, PartialEq, Eq)]
struct Posted {
    method: String,
    url: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    max_body: u64,
}

fn read(request: FetchNeed<'_>) -> Posted {
    Posted {
        method: request.method.to_owned(),
        url: request.url.to_owned(),
        headers: request
            .headers
            .map(|rec| {
                let (name, value) = rec.expect("a header record").pair().expect("a pair");
                (name.to_owned(), value.to_vec())
            })
            .collect(),
        body: request.body.to_vec(),
        max_body: request.max_body,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn operator() -> Vec<u8> {
    format!(r#"{{"url":"{OPERATOR_URL}"}}"#).into_bytes()
}

fn cx() -> CallCx {
    CallCx {
        request_id: 1,
        deadline: Instant::now() + Duration::from_secs(30),
        stack: Default::default(),
        mono_ns: 0,
    }
}

/// The one request a delivery of `lines` makes, read at its FETCH.
fn request_of(lines: &[&[u8]]) -> Posted {
    let mut needs = FakeNeeds::new();
    let seen = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&seen);
    let parked = needs.park_fetch("POST", POSTED_URL, move |request| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(read(request));
    });
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let port = h.open_export("records", &operator()).expect("opens");
    h.cancel_at_fetch(&parked, port.deliver(cx(), STREAM_TRACES, 1, 1, lines));
    let got = seen.lock().unwrap_or_else(PoisonError::into_inner).take();
    got.expect("the FETCH was reached")
}

fn pinned(posted: &Posted) {
    assert_eq!(posted.method, "POST");
    assert_eq!(posted.url, POSTED_URL);
    assert_eq!(
        posted.headers,
        [
            (
                "content-type".to_owned(),
                b"application/x-protobuf".to_vec()
            ),
            ("authorization".to_owned(), b"Basic dXNlcjpwYXNz".to_vec()),
        ]
    );
    assert_eq!(hex(&posted.body), PINNED_REQUEST_HEX);
    assert_eq!(posted.max_body, 64 * 1024);
}

/// PIN: a batch of several records with no newline in a value makes exactly this one request.
#[test]
fn records_without_a_newline_post_this_exact_request() {
    let spans: Vec<String> = (1..=3).map(span).collect();
    let lines: Vec<&[u8]> = spans.iter().map(String::as_bytes).collect();
    pinned(&request_of(&lines));
}

/// A newline byte inside a record is part of that one record: the same three spans, each spread over lines, make
/// the same request.
#[test]
fn a_newline_inside_a_record_does_not_split_it() {
    let spans: Vec<String> = (1..=3).map(spread).collect();
    let lines: Vec<&[u8]> = spans.iter().map(String::as_bytes).collect();
    pinned(&request_of(&lines));
}

/// Three records are three lines: the answer accepts three, with one POST.
#[test]
fn records_with_newlines_are_accepted_as_that_many_lines() {
    let spans: Vec<String> = (1..=3).map(spread).collect();
    let lines: Vec<&[u8]> = spans.iter().map(String::as_bytes).collect();
    let mut needs = FakeNeeds::new();
    needs.fetch("POST", POSTED_URL, 200, &[], b"");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let port = h.open_export("records", &operator()).expect("opens");
    let answer = h.block_on(port.deliver(cx(), STREAM_TRACES, 1, 1, &lines));
    let text = format!("{:?}", answer.expect("delivered"));
    assert!(text.contains("accepted: 3"), "{text}");
    assert_eq!(h.seen().len(), 1, "one FETCH for the batch");
}

/// A first host refusal disables the instance, and the next batch fails without a FETCH.
#[test]
fn a_denied_collector_is_not_fetched_again() {
    let mut needs = FakeNeeds::new();
    needs.deny(POSTED_URL);
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let port = h.open_export("records", &operator()).expect("opens");
    let line = span(1);
    for attempt in [1, 2] {
        let answer = h.block_on(port.deliver(cx(), STREAM_TRACES, 1, attempt, &[line.as_bytes()]));
        assert!(
            matches!(
                &answer,
                Err(PortError::Refused { code: refused::R_DENIED, error: Some(error), .. })
                    if error.number == 7140
            ),
            "{answer:?}"
        );
    }
    let seen = h.seen();
    assert_eq!(seen.len(), 1, "only the first delivery reaches FETCH");
    assert_eq!(seen[0].op, "fetch");
    assert_eq!(seen[0].dest, POSTED_URL);
    assert_eq!(seen[0].egress, egress::LOOPBACK_ALLOWED);
}

/// A batch on any stream but `traces` is refused as invalid, and nothing is fetched.
#[test]
fn a_batch_on_another_stream_is_refused_without_a_fetch() {
    let needs = FakeNeeds::new();
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let port = h.open_export("records", &operator()).expect("opens");
    let line = span(1);
    let answer = h.block_on(port.deliver(cx(), STREAM_TRACES + 1, 1, 1, &[line.as_bytes()]));
    assert!(
        matches!(
            &answer,
            Err(PortError::Refused {
                code: refused::R_INVALID,
                ..
            })
        ),
        "{answer:?}"
    );
    assert!(h.seen().is_empty(), "no FETCH for another stream");
}

/// A batch with no span in it is accepted whole, without a FETCH: there is no request to send.
#[test]
fn a_batch_with_no_span_is_accepted_without_a_fetch() {
    let needs = FakeNeeds::new();
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let port = h.open_export("records", &operator()).expect("opens");
    let lines: [&[u8]; 3] = [b"not json", b"{}", b" "];
    let answer = h.block_on(port.deliver(cx(), STREAM_TRACES, 1, 1, &lines));
    let text = format!("{:?}", answer.expect("accepted"));
    assert!(text.contains("accepted: 3"), "{text}");
    assert!(h.seen().is_empty(), "no FETCH for a batch with no span");
}
