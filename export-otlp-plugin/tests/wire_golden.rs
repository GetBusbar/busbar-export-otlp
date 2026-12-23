// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Byte-for-byte wire golden check against `wire_golden.txt` for all plugin crossings.

mod golden;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::need::op;
use busbar_plugin_sdk::records::tag;
use busbar_plugin_sdk::types::Status;
use golden::{need_res, Deliver};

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
            stated: None,
            lines,
        });
    }
    for stream in [0, 1, 3, 9] {
        delivers.push(Deliver {
            stream,
            delivery: 20,
            attempt: 1,
            stated: None,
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
        stated: None,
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
    // Exercise each answer both as the initial delivery and after admission settles.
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
                stated: None,
                lines: &[a, b],
            },
            Deliver {
                stream: 2,
                delivery: 2,
                attempt: 1,
                stated: None,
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

#[test]
fn a_misstated_line_count_is_refused_before_any_fetch() {
    let plugin = &busbar_export_otlp_plugin::PLUGIN;
    let settings = br#"{"url":"https://collector.example:4318/v1/traces"}"#;
    let (a, b) = (span(1), span(2));
    let lines: &[&[u8]] = &[a.as_slice(), b.as_slice()];
    let transcript = |stated| {
        let deliver = [Deliver {
            stream: 2,
            delivery: 1,
            attempt: 1,
            stated,
            lines,
        }];
        golden::export(plugin, settings, &deliver, &[], &[], |_| {
            need_res(op::FETCH, 0, 200, b"", &[])
        })
    };
    for stated in [1, 3] {
        let log = transcript(Some(stated));
        assert!(
            !log.contains("deliver.0."),
            "a FETCH Need was issued:\n{log}"
        );
        let (status, hex) = log
            .lines()
            .find_map(|line| line.strip_prefix("deliver.0 "))
            .and_then(|answer| answer.split_once(' '))
            .expect("the deliver crossing");
        assert_eq!(status, Status::REFUSED.0.to_string(), "{log}");
        let answer: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
            .collect();
        let word = |at: usize| u32::from_ne_bytes(answer[at..at + 4].try_into().expect("a word"));
        // FAIL record: tag u16, reserved u16, body length u32; then status u32, code u32, text.
        assert_eq!(u16::from_ne_bytes([answer[0], answer[1]]), tag::FAIL);
        assert_eq!(word(12), refused::R_INVALID);
        let end = 8 + usize::try_from(word(4)).expect("a length");
        assert_eq!(
            std::str::from_utf8(&answer[16..end]).expect("text"),
            format!("core stated {stated} lines for a delivered batch that holds 2")
        );
    }
    assert!(
        transcript(None).contains("\ndeliver.0.1 "),
        "the truly stated batch is fetched"
    );
}

// The host prints a declared destination in its refusals, and a path or query can hold a secret.
#[test]
fn check_declares_only_the_collector_origin() {
    for (url, origin) in [
        (
            "http://collector.internal:4318/tenant/S3CRET?api_key=K3Y",
            "http://collector.internal:4318",
        ),
        (
            "https://user:pw@collector.example/v1/traces?S3CRET#FRAG",
            "https://collector.example",
        ),
        ("https://[::1]:4318/S3CRET", "https://[::1]:4318"),
    ] {
        let settings = format!(r#"{{"url":"{url}"}}"#);
        let log = golden::export(
            &busbar_export_otlp_plugin::PLUGIN,
            settings.as_bytes(),
            &[],
            &[],
            &[],
            |_| Vec::new(),
        );
        let hex = log
            .lines()
            .find_map(|line| line.strip_prefix("check 0 "))
            .unwrap_or_else(|| panic!("{url}: check did not answer OK:\n{log}"));
        let answer: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
            .collect();
        // ENDPOINT record: tag u16, reserved u16, body length u32; then op u32, flags u32, destination.
        assert_eq!(u16::from_ne_bytes([answer[0], answer[1]]), tag::ENDPOINT);
        let len = u32::from_ne_bytes(answer[4..8].try_into().expect("a length"));
        let end = 8 + usize::try_from(len).expect("a length");
        assert_eq!(
            std::str::from_utf8(&answer[16..end]).expect("text"),
            origin,
            "{url}"
        );
        assert_eq!(answer.len(), end.next_multiple_of(8), "one endpoint: {url}");
    }
}
