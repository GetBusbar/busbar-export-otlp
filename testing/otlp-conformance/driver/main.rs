// SPDX-License-Identifier: Apache-2.0
//! The conformance subject's driver: busbar-export-otlp's own request builder, fed a JSON-lines
//! `traces` batch, delivering what the sink would deliver to a real collector.
//!
//! It is the ignored library test `conformance_driver::driver`, run with `--ignored --exact`; its
//! mode and arguments come from `BUSBAR_OTLP_DRIVER_MODE`, `BUSBAR_OTLP_DRIVER_ARG1` and
//! `BUSBAR_OTLP_DRIVER_ARG2`, not from argv:
//!
//!   body <batch.jsonl> <out.bin>             write the OTLP request body the sink builds
//!   send <url> <batch.jsonl>                 POST it with the sink's own headers and target
//!
//! Records that are no span are skipped, by the sink's own reading of the records (`otlp::batch_body`). The test
//! passes iff the collector answered 2xx (send) or a body was built (body). The sink's `Endpoint`
//! supplies the URL and headers, so what is sent is what the sink would send; only the host's
//! FETCH is replaced by a plain HTTP/1.1 client.

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::otlp::{batch_body, Endpoint};
use crate::OtlpSettings;

/// The request the sink builds for the JSON lines of a batch file: each non-blank line is one record, as the host
/// writes a delivered batch.
fn body(batch: &[u8]) -> Vec<u8> {
    let lines = batch
        .split(|b| *b == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace));
    let records = crate::tests::records(lines);
    batch_body(&records)
        .expect("records")
        .body
        .expect("the batch holds no span")
}

#[test]
#[ignore = "invoked explicitly by the native collector conformance suite"]
fn driver() {
    let args = [
        "driver".to_string(),
        std::env::var("BUSBAR_OTLP_DRIVER_MODE").expect("driver mode"),
        std::env::var("BUSBAR_OTLP_DRIVER_ARG1").expect("first driver argument"),
        std::env::var("BUSBAR_OTLP_DRIVER_ARG2").expect("second driver argument"),
    ];
    match args.get(1).map(String::as_str) {
        Some("body") if args.len() == 4 => {
            let b = body(&std::fs::read(&args[2]).expect("read batch"));
            std::fs::write(&args[3], b).expect("write body");
        }
        Some("send") if args.len() == 4 => {
            let settings = OtlpSettings::parse(
                serde_json::json!({ "url": args[2].as_str() })
                    .to_string()
                    .as_bytes(),
            )
            .expect("settings");
            let (endpoint, _) = Endpoint::of(&settings);
            let payload = body(&std::fs::read(&args[3]).expect("read batch"));
            let headers = endpoint.headers();
            assert!(
                headers.iter().all(|(name, _)| *name != "authorization"),
                "the suite's collector url carries no credential"
            );
            let collector = &endpoint.collector;
            let authority = collector
                .split("://")
                .nth(1)
                .and_then(|r| r.split('/').next())
                .expect("authority")
                .to_string();
            let target = url::Url::parse(collector)
                .map(|u| u[url::Position::BeforePath..url::Position::AfterQuery].to_string())
                .ok()
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut head = format!(
                "POST {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nContent-Length: {}\r\n",
                payload.len()
            );
            for (k, v) in headers.iter() {
                head.push_str(&format!("{k}: {}\r\n", String::from_utf8_lossy(v)));
            }
            head.push_str("\r\n");
            let mut s = TcpStream::connect(&authority).expect("connect");
            s.write_all(head.as_bytes()).expect("write head");
            s.write_all(&payload).expect("write body");
            let mut reply = Vec::new();
            s.read_to_end(&mut reply).expect("read reply");
            let text = String::from_utf8_lossy(&reply);
            let status = text.lines().next().unwrap_or("");
            println!("{status}");
            let code: u16 = status
                .split(' ')
                .nth(1)
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            assert!(
                (200..300).contains(&code),
                "collector refused export: {status}"
            );
        }
        _ => {
            eprintln!("usage: driver body <batch> <out> | driver send <url> <batch>");
            panic!("invalid conformance driver arguments");
        }
    }
}
