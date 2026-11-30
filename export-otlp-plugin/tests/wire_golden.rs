// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every deliver with its FETCH step, every refusal) was recorded from the image before
//! its port to the typed interface, and the image must answer exactly it. A changed byte fails here with the
//! transcript.

mod golden;

use busbar_plugin_sdk::need::op;
use golden::{need_res, Deliver};

/// Settings: current and invalid.
const SETTINGS: [&str; 20] = [
    r#"{"url":"https://collector.example:4318/v1/traces"}"#,
    r#"{"url":"http://127.0.0.1:4318/v1/traces"}"#,
    r#"{"url":"https://user:pa%3Ass@collector.example/v1/traces?key=abc#frag"}"#,
    r#"{"url":"https://collector.example/secret/path"}"#,
    r#"{"url":"https://us:er@collector.example"}"#,
    r#"{"url":"https://u%00:p@collector.example"}"#,
    r#"{"url":"https://a:b@c@collector.example"}"#,
    r#"{"url":"https://collector.example/@x"}"#,
    r#"{"url":"ftp://collector.example"}"#,
    r#"{"url":"collector.example"}"#,
    r#"{"url":"admin:secret"}"#,
    r#"{"url":"https://"}"#,
    r#"{"url":"https://collector.example","other":1}"#,
    r#"{"url":5}"#,
    r#"{"url":""}"#,
    r#"{}"#,
    r#"[]"#,
    r#"["https://collector.example"]"#,
    r#""#,
    r#"{"url":"https://collector.example"} x"#,
];

fn span(id: u8) -> Vec<u8> {
    format!(
        r#"{{"trace_id":"00000000000000{id:02x}","span_id":"00000000000000f{id:x}","name":"n{id}","start_ns":1,"end_ns":2,"kind":"server","status":"ok","route":"r","attempt":{id},"member":null}}"#
    )
    .into_bytes()
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_export_otlp_plugin::PLUGIN;
    let (a, b, c) = (span(1), span(2), span(3));
    let (a, b, c) = (a.as_slice(), b.as_slice(), c.as_slice());
    let batches: Vec<Vec<&[u8]>> = vec![
        vec![a, b, c],
        vec![a],
        vec![],
        vec![&b""[..], &b"  "[..]],
        vec![
            a,
            &b"not json"[..],
            &b"{}"[..],
            &br#"{"trace_id":"zz","span_id":"1"}"#[..],
            &b"[1]"[..],
            b,
        ],
        vec![&b"not json"[..]],
        vec![&b"{}"[..]],
        vec![a, &b""[..], b],
    ];
    let mut delivers = Vec::new();
    for (n, lines) in batches.iter().enumerate() {
        delivers.push(Deliver {
            stream: 2,
            delivery: n as u64 + 1,
            attempt: 1,
            lines,
        });
    }
    for stream in [0, 1, 3, 9] {
        delivers.push(Deliver {
            stream,
            delivery: 20,
            attempt: 1,
            lines: &[b"x"],
        });
    }
    let bodies: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x0a, 0x07, 0x08, 0x03, 0x12, 0x03, b'b', b'a', b'd'],
        vec![0x0a, 0x05, 0x12, 0x03, b'w', b'a', b'r'],
        vec![
            0x0a, 0x0b, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ],
        vec![0x0a, 0xff],
        b"garbage".to_vec(),
        vec![0x0a, 0x06, 0x08, 0x01, 0x12, 0x02, 0xff, 0xfe],
    ];
    let mut wire = String::new();
    for settings in SETTINGS {
        wire += &golden::export(
            plugin,
            settings.as_bytes(),
            &delivers,
            &[(0, b"")],
            &[1],
            |_| need_res(op::FETCH, 0, 200, b"", &[]),
        );
    }
    let good = br#"{"url":"https://u:p@collector.example/v1/traces"}"#;
    let one = [Deliver {
        stream: 2,
        delivery: 1,
        attempt: 1,
        lines: &[a, b],
    }];
    let mut answers: Vec<Vec<u8>> = Vec::new();
    for body in &bodies {
        answers.push(need_res(op::FETCH, 0, 200, body, &[]));
    }
    for status in [201, 204, 301, 400, 401, 404, 413, 500, 502] {
        answers.push(need_res(op::FETCH, 0, status, b"", &[]));
    }
    for (status, value) in [
        (429, "5"),
        (503, " 30 "),
        (429, "x"),
        (429, "Wed, 21 Oct 2015 07:28:00 GMT"),
        (503, "99999999999999999999"),
    ] {
        answers.push(need_res(
            op::FETCH,
            0,
            status,
            b"",
            &[("Retry-After", value.as_bytes())],
        ));
    }
    answers.push(need_res(
        op::FETCH,
        0,
        429,
        b"",
        &[("Retry-After", b"1"), ("retry-after", b"2")],
    ));
    for status in 1..=9 {
        answers.push(need_res(op::FETCH, status, 0, b"", &[]));
    }
    // Each answer for the first delivery; then the same answer after the instance is admitted or refused.
    for answer in &answers {
        let mut step = 0;
        wire += &golden::export(plugin, good, &one, &[], &[], |_| {
            step += 1;
            if step == 1 {
                answer.clone()
            } else {
                need_res(op::FETCH, 0, 200, b"", &[])
            }
        });
        let two = [
            Deliver {
                stream: 2,
                delivery: 1,
                attempt: 1,
                lines: &[a, b],
            },
            Deliver {
                stream: 2,
                delivery: 2,
                attempt: 1,
                lines: &[a, b],
            },
        ];
        let mut step = 0;
        wire += &golden::export(plugin, good, &two, &[], &[], |_| {
            step += 1;
            if step == 1 {
                answer.clone()
            } else {
                need_res(op::FETCH, 0, 200, b"", &[])
            }
        });
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
