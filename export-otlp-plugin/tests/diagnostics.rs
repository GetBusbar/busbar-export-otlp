// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The linked image logs its delivery diagnostics through the host's `log` service.

mod golden;

use std::sync::Mutex;

use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::host_side::host_vt::set_log_sink;
use busbar_plugin_sdk::need::op;
use golden::{need_res, Deliver};

static LOGGED: Mutex<Vec<(u32, u32, String)>> = Mutex::new(Vec::new());

fn record(_: Option<u32>, level: u32, error: u32, text: &str) {
    LOGGED
        .lock()
        .expect("the log")
        .push((level, error, text.to_owned()));
}

#[test]
fn a_delivery_logs_its_skipped_record_and_its_non_2xx_answer() {
    set_log_sink(record);
    let span: &[u8] = br#"{"trace_id":"0000000000000001","span_id":"0000000000000002","name":"n"}"#;
    let deliver = [Deliver {
        stream: 2,
        delivery: 1,
        attempt: 1,
        stated: None,
        lines: &[span, &b"not json"[..]],
    }];
    let transcript = golden::export(
        &busbar_export_otlp_plugin::PLUGIN,
        br#"{"url":"https://collector.example/v1/traces"}"#,
        &deliver,
        &[],
        &[],
        |_| need_res(op::FETCH, 0, 503, b"", &[]),
    );
    assert!(transcript.contains("\ndeliver.0.1 "), "{transcript}");
    let logged = LOGGED.lock().expect("the log");
    let logged: Vec<_> = logged
        .iter()
        .map(|(level, error, text)| (*level, *error, text.as_str()))
        .collect();
    assert_eq!(
        logged,
        [
            (
                level::WARN,
                7144,
                "records=1 OTLP span export skipped a line that is not JSON"
            ),
            (
                level::INFO,
                0,
                "endpoint=https://collector.example/v1/traces OTLP tracing enabled"
            ),
            (
                level::WARN,
                7141,
                "endpoint=https://collector.example/v1/traces status=503 OTLP span export \
                 returned a non-2xx status"
            ),
        ]
    );
}
