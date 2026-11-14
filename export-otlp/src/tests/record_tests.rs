// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The single-pass reader against the `Value` path it replaces: every line, alone and batched, must
//! give the same request bytes and the same skip counts as `serde_json::from_slice::<Value>` +
//! [`proto::span`] + [`proto::encode`].

use super::*;

/// The previous pipeline, unchanged: each non-blank line parsed as a `Value`, its span built by
/// [`proto::span`], the request by [`proto::encode`].
fn reference(batch: &[u8]) -> (Option<Vec<u8>>, usize, usize) {
    let mut spans = Vec::new();
    let (mut not_json, mut no_identity) = (0usize, 0usize);
    for line in batch
        .split(|b| *b == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
    {
        match serde_json::from_slice::<Value>(line) {
            Ok(record) => match proto::span(&record) {
                Some(span) => spans.push(span),
                None => no_identity += 1,
            },
            Err(_) => not_json += 1,
        }
    }
    (proto::encode(spans), not_json, no_identity)
}

fn read(batch: &[u8]) -> (Option<Vec<u8>>, usize, usize) {
    let read = Batch::read(batch);
    (read.encode(), read.not_json, read.no_identity)
}

#[track_caller]
fn same(batch: &[u8]) {
    assert_eq!(
        read(batch),
        reference(batch),
        "batch {:?}",
        String::from_utf8_lossy(batch)
    );
}

const IDS: &str = r#""trace_id":"000000000000002a","span_id":"00000000000000ff""#;

/// One full span record carrying `attributes` (a JSON array text) and `extra` members.
fn full(attributes: &str, extra: &str) -> String {
    format!(
        r#"{{"span":{{{IDS},"parent_span_id":"0000000000000007","name":"forward","start_ns":5,"end_ns":9,"attributes":{attributes},"events":[],"status":{{"code":"unset","message":""}}{extra}}}}}"#
    )
}

/// Values in every JSON shape and the edges of each: numbers at every integer boundary and in
/// every float spelling, strings with every escape (and the surrogates serde_json refuses),
/// containers, serde_json's private tokens, and the non-finite marker.
const VALUES: &[&str] = &[
    "null",
    "true",
    "false",
    "0",
    "-0",
    "7",
    "-7",
    "1.5",
    "-1.5",
    "0.0",
    "1e3",
    "1E3",
    "1e+3",
    "1.0e-3",
    "1e400",
    "-1e400",
    "1e-400",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "-9223372036854775809",
    "18446744073709551615",
    "18446744073709551616",
    "123456789012345678901234567890",
    r#""""#,
    r#""text""#,
    r#""q\"uo\\te\/s\b\f\n\r\t""#,
    r#""éA€""#,
    r#""😀 pair""#,
    r#""😀 upper""#,
    r#""lone \ud800""#,
    r#""lone \udc00""#,
    r#""lead \ud800A""#,
    r#""lead \ud800\n""#,
    r#""lead \ud800\ud800""#,
    r#""é ü 😀""#,
    "[]",
    "[1,\"a\",null,true,[2,[3]],{\"k\":1}]",
    "{}",
    r#"{"k":"v"}"#,
    r#"{"k":1,"k":2}"#,
    r#"{"$busbar_f64":"NaN"}"#,
    r#"{"$busbar_f64":"inf"}"#,
    r#"{"$busbar_f64":"-inf"}"#,
    r#"{"$busbar_f64":"other"}"#,
    r#"{"$busbar_f64":1}"#,
    r#"{"$busbar_f64":"NaN","x":1}"#,
    r#"{"$serde_json::private::Number":"5"}"#,
    r#"{"$serde_json::private::Number":"1.25"}"#,
    r#"{"$serde_json::private::Number":"x"}"#,
    r#"{"$serde_json::private::Number":5}"#,
    r#"{"$serde_json::private::Number":"5","more":1}"#,
    r#"{"a":1,"$serde_json::private::Number":"5"}"#,
    r#"{"$serde_json::private::Number":"6"}"#,
    r#"{"$serde_json::private::RawValue":"{\"k\":1}"}"#,
    r#"{"$serde_json::private::RawValue":"\"inner\""}"#,
    r#"{"$serde_json::private::RawValue":"not json"}"#,
    r#"{"$serde_json::private::RawValue":1}"#,
];

#[test]
fn every_value_in_every_member_reads_as_the_value_path_reads_it() {
    let ids = [
        "\"000000000000002a\"",
        "\"00000000000000FF\"",
        "\"0000000000000000\"",
        "\"\\u0030\\u0030000000000000ff\"",
        "\"2a\"",
        "\"0x000000000000ff\"",
        "\"+00000000000000f\"",
    ];
    let mut lines = Vec::new();
    for value in VALUES.iter().copied().chain(ids) {
        // The full span record, member by member.
        for member in [
            "trace_id",
            "span_id",
            "parent_span_id",
            "name",
            "start_ns",
            "end_ns",
            "attributes",
            "events",
            "status",
            "other",
        ] {
            lines.push(full("[]", &format!(r#","{member}":{value}"#)));
        }
        lines.push(full(&format!(r#"[{{"key":"k","value":{value}}}]"#), ""));
        lines.push(full(&format!(r#"[{{"key":{value},"value":1}}]"#), ""));
        lines.push(full(&format!("[{value}]"), ""));
        lines.push(full(
            "[]",
            &format!(r#","events":[{{"time_ns":{value},"name":{value},"attributes":[{{"key":"a","value":{value}}}]}}, {value}]"#),
        ));
        lines.push(full(
            "[]",
            &format!(r#","status":{{"code":{value},"message":{value}}}"#),
        ));
        lines.push(full(
            "[]",
            &format!(r#","status":{{"code":"error","message":{value}}}"#),
        ));
        // The projected fields, member by member.
        for member in [
            "trace_id",
            "span_id",
            "parent_span_id",
            "name",
            "start",
            "duration_us",
            "pool",
            "ingress",
            "op",
            "lane",
            "provider",
            "model",
            "span",
            "other",
        ] {
            lines.push(format!(
                r#"{{{IDS},"start":3,"duration_us":4,"{member}":{value}}}"#
            ));
        }
        // The record itself.
        lines.push(value.to_string());
    }
    for line in &lines {
        same(line.as_bytes());
        same(format!("{line}\n").as_bytes());
    }
    same(lines.join("\n").as_bytes());
}

#[test]
fn repeated_keys_take_the_last_as_the_value_path_does() {
    for line in [
        // A span object, then a non-object span: the projected fields apply.
        format!(r#"{{{IDS},"span":{{{IDS}}},"span":1}}"#),
        format!(r#"{{{IDS},"span":1,"span":{{{IDS},"name":"later"}}}}"#),
        format!(r#"{{"span":{{{IDS}}},{IDS},"span":{{"trace_id":"0000000000000001"}}}}"#),
        format!(r#"{{{IDS},"trace_id":"bad","name":"a","name":"b"}}"#),
        format!(r#"{{"trace_id":"bad",{IDS},"name":7,"name":"b","pool":"p","pool":null}}"#),
        full(
            "[]",
            r#","attributes":[{"key":"a","value":1}],"attributes":[{"key":"b","value":2}]"#,
        ),
        full(
            "[]",
            r#","events":[{"name":"a"}],"events":[{"name":"b"},{"name":"c"}]"#,
        ),
        full(r#"[{"key":"a","key":"b","value":1,"value":"two"}]"#, ""),
        full(
            "[]",
            r#","status":{"code":"error","code":"unset","message":"m"}"#,
        ),
        full(
            "[]",
            r#","status":{"code":"error","message":"m","message":7}"#,
        ),
        full(
            "[]",
            r#","start_ns":1,"start_ns":"x","end_ns":"x","end_ns":2"#,
        ),
        full(
            "[]",
            r#","events":[{"time_ns":1,"time_ns":2,"attributes":[],"attributes":[{"key":"k","value":1}]}]"#,
        ),
    ] {
        same(line.as_bytes());
    }
}

#[test]
fn attribute_names_collide_and_are_renamed_as_the_value_path_renames_them() {
    let kv = |k: &str| format!(r#"{{"key":"{k}","value":1}}"#);
    let lists: Vec<Vec<String>> = vec![
        vec![kv("pool"), kv("busbar.pool")],
        vec![kv("busbar.pool"), kv("pool")],
        vec![kv("pool"), kv("pool")],
        vec![kv("pool"), kv("pool"), kv("pool")],
        vec![
            kv("pool"),
            kv("busbar.pool"),
            kv("busbar.original.706f6f6c"),
            kv("busbar.original.706f6f6c.original"),
        ],
        vec![kv(""), kv("busbar."), kv("")],
        vec![kv("a.b"), kv("a.b"), kv("busbar.a.b")],
        vec![kv("\\u0070ool"), kv("busbar.pool")],
        vec![kv("é"), kv("busbar.é"), kv("\\u00e9")],
        (0..40).map(|i| kv(&format!("k{i}"))).collect(),
        (0..40)
            .map(|i| kv(&format!("k{}", i % 7)))
            .chain([kv("busbar.k3")])
            .collect(),
        (0..33).map(|i| kv(&format!("x.{i}"))).collect(),
    ];
    for list in lists {
        let attributes = format!("[{}]", list.join(","));
        same(full(&attributes, "").as_bytes());
        same(
            full(
                "[]",
                &format!(r#","events":[{{"name":"e","attributes":{attributes}}}]"#),
            )
            .as_bytes(),
        );
    }
}

#[test]
fn lines_that_are_no_json_are_skipped_as_the_value_path_skips_them() {
    let ok = full("[]", "");
    let mut batches: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"\n\n  \n\t\r\n".to_vec(),
        b"\x0c\n".to_vec(),
        b"not json".to_vec(),
        format!("{ok} trailing").into_bytes(),
        format!("{ok},").into_bytes(),
        ok[..ok.len() - 1].to_string().into_bytes(),
        format!("{ok}\r").into_bytes(),
        format!("  {ok}  ").into_bytes(),
        format!("{ok}\n{ok}\r\n\n{ok}").into_bytes(),
        br#"{"span":{"trace_id":"000000000000002a","span_id":"00000000000000ff","name":"a
b"}}"#
            .to_vec(),
        format!(r#"{{"span":{{{IDS},"name":"tab	in"}}}}"#).into_bytes(),
        br#"{"trace_id":"000000000000002a","span_id":"00000000000000ff","name":"\x"}"#.to_vec(),
        br#"{"trace_id":"000000000000002a","span_id":"00000000000000ff","name":"\u12"}"#.to_vec(),
        br#"{"a":01}"#.to_vec(),
        br#"{"a":1.}"#.to_vec(),
        br#"{"a":-}"#.to_vec(),
        br#"{"a":tru}"#.to_vec(),
        br#"{"a":1,}"#.to_vec(),
        br#"{a:1}"#.to_vec(),
        br#"[1,2"#.to_vec(),
    ];
    // Bytes that are no UTF-8, inside a string and outside one.
    let mut bad = format!(r#"{{{IDS},"name":"x"#).into_bytes();
    bad.extend_from_slice(b"\xff\xfe\"}");
    batches.push(bad);
    let mut bad = format!(r#"{{{IDS}}}"#).into_bytes();
    bad.push(0xc3);
    batches.push(bad);
    let mut bad = full(r#"[{"key":"k","value":"v"#, "").into_bytes();
    bad.splice(bad.len() - 4..bad.len() - 4, *b"\xed\xa0\x80\"}]");
    batches.push(bad);
    for batch in batches {
        same(&batch);
        let mut mixed = ok.clone().into_bytes();
        mixed.push(b'\n');
        mixed.extend_from_slice(&batch);
        mixed.push(b'\n');
        mixed.extend_from_slice(ok.as_bytes());
        same(&mixed);
    }
}

#[test]
fn nesting_at_the_parsers_depth_limit_reads_as_the_value_path_reads_it() {
    for depth in [1usize, 100, 125, 126, 127, 128, 129, 200] {
        let arrays = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let objects = format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
        for nested in [&arrays, &objects] {
            same(full("[]", &format!(r#","other":{nested}"#)).as_bytes());
            same(full(&format!(r#"[{{"key":"k","value":{nested}}}]"#), "").as_bytes());
            same(format!(r#"{{{IDS},"pool":{nested}}}"#).as_bytes());
            same(format!(r#"{{{IDS},"other":{nested}}}"#).as_bytes());
        }
    }
}

#[test]
fn a_kernel_shaped_batch_reads_as_the_value_path_reads_it_in_one_exact_buffer() {
    let line = |i: u64, error: bool| {
        let status = if error {
            r#"{"code":"error","message":"upstream \"503\"\n"}"#
        } else {
            r#"{"code":"unset","message":""}"#
        };
        let events = if error {
            r#"[{"name":"exception","time_ns":1731500000123456789,"attributes":[{"key":"exception.message","value":"said \"no\"\n\tlater"},{"key":"level","value":"ERROR"}]}]"#
        } else {
            "[]"
        };
        format!(
            r#"{{"trace_id":"{i:016x}","span_id":"{:016x}","name":"forward_once","start":1731500000123456,"duration_us":1383,"provider":"openai","span":{{"attributes":[{{"key":"code.file.path","value":"crates/busbar-kernel/src/x.rs"}},{{"key":"code.line.number","value":412}},{{"key":"thread.id","value":7}},{{"key":"target","value":"busbar_kernel::planes"}},{{"key":"busy_ns","value":183211}},{{"key":"ratio","value":0.25}},{{"key":"ok","value":true}}],"end_ns":1731500001506456789,"events":{events},"name":"forward_once","parent_span_id":"{:016x}","span_id":"{:016x}","start_ns":1731500000123456789,"status":{status},"trace_id":"{i:016x}"}}}}"#,
            i + 1,
            i + 2,
            i + 1
        )
    };
    let batch: String = (1..=64).map(|i| line(i, i % 5 == 0) + "\n").collect();
    same(batch.as_bytes());
    let body = Batch::read(batch.as_bytes()).encode().expect("spans");
    assert_eq!(body.len(), body.capacity(), "the request is sized exactly");
}

/// A small deterministic generator of record lines from the pieces above, so members, values,
/// repeats and orders combine in ways no hand-written case lists.
#[test]
fn generated_records_read_as_the_value_path_reads_them() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let members = [
        "trace_id",
        "span_id",
        "parent_span_id",
        "name",
        "start",
        "duration_us",
        "pool",
        "model",
        "start_ns",
        "end_ns",
        "x",
        "key",
        "value",
        "code",
        "message",
        "time_ns",
    ];
    let id = |next: &mut dyn FnMut(usize) -> usize| format!("\"{:016x}\"", next(3) as u64 * 0x1234);
    for _ in 0..3000 {
        let value = |next: &mut dyn FnMut(usize) -> usize| -> String {
            match next(4) {
                0 => id(next),
                _ => VALUES[next(VALUES.len())].to_string(),
            }
        };
        let object = |next: &mut dyn FnMut(usize) -> usize, depth: usize| -> String {
            let n = next(6);
            let mut parts = Vec::new();
            for _ in 0..n {
                let member = members[next(members.len())];
                parts.push(format!("\"{member}\":{}", value(next)));
            }
            if depth == 0 && next(2) == 0 {
                let kvs: Vec<String> = (0..next(4))
                    .map(|_| {
                        format!(
                            r#"{{"key":"{}","value":{}}}"#,
                            ["pool", "busbar.pool", "a.b", "k"][next(4)],
                            value(next)
                        )
                    })
                    .collect();
                parts.push(format!(r#""attributes":[{}]"#, kvs.join(",")));
            }
            format!("{{{}}}", parts.join(","))
        };
        let mut top = vec![
            format!(r#""trace_id":{}"#, id(&mut next)),
            format!(r#""span_id":{}"#, id(&mut next)),
        ];
        if next(2) == 0 {
            let mut span = object(&mut next, 0);
            span.insert_str(
                1,
                &format!(
                    r#""trace_id":{},"span_id":{},"#,
                    id(&mut next),
                    id(&mut next)
                ),
            );
            if next(2) == 0 {
                let events: Vec<String> = (0..next(3)).map(|_| object(&mut next, 0)).collect();
                span.insert_str(1, &format!(r#""events":[{}],"#, events.join(",")));
            }
            if next(2) == 0 {
                let status = object(&mut next, 1);
                span.insert_str(1, &format!(r#""status":{status},"#));
            }
            top.push(format!(r#""span":{span}"#));
        }
        let extra = object(&mut next, 1);
        if extra.len() > 2 {
            top.push(extra[1..extra.len() - 1].to_string());
        }
        // Shuffle the top-level members (keys may repeat, so order decides).
        for i in (1..top.len()).rev() {
            top.swap(i, next(i + 1));
        }
        let line = format!("{{{}}}", top.join(","));
        same(line.as_bytes());
    }
}

#[test]
fn decoding_an_escaped_string_matches_serde_json() {
    for body in [
        r#"\""#,
        r#"a\\b"#,
        r#"\/\b\f\n\r\t"#,
        r#"\u0000\u001f\u007f\u0080߿ࠀ￿"#,
        r#"𐀀􏿿"#,
        r#"xéy"#,
        r#"\ud800"#,
        r#"\udfff"#,
        r#"\ud800A"#,
        r#"\ud800\n"#,
        r#"\ud800x"#,
        r#"\ud800𐀀"#,
    ] {
        let expected = serde_json::from_str::<String>(&format!("\"{body}\"")).ok();
        let text = Text::escaped(body);
        assert_eq!(text.map(|t| t.to_cow().into_owned()), expected, "{body}");
        if let Some(text) = text {
            let mut out = Vec::new();
            text.write(&mut out);
            assert_eq!(out.len(), text.len());
            assert_eq!(Some(String::from_utf8(out).unwrap()), expected);
        }
    }
}
