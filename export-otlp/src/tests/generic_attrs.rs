// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The exporter names no producer vocabulary: every member of a `traces` record that is not part of
//! the span's own identity, name or timing is a span attribute, whichever producer wrote it.

use super::*;

/// Members no producer named before: each is an attribute, in the order the line writes them (`json!` writes
/// these in key order), nothing is dropped.
#[test]
fn every_member_a_producer_adds_is_an_attribute() {
    let record = json!({
        "trace_id": "0000000000000011", "span_id": "0000000000000012", "name": "unit.work",
        "start": 9, "duration_us": 3,
        "zone": "z1", "tenant": "t7", "retries": 2, "cached": false,
    });
    let bytes = export_request([&record]).expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    let keys: Vec<&str> = span.attributes.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "busbar.cached",
            "busbar.retries",
            "busbar.tenant",
            "busbar.zone"
        ]
    );
    assert_eq!(span.attributes[2], kv("busbar.tenant", "t7"));
    assert_eq!(span.attributes[3], kv("busbar.zone", "z1"));
}

/// The span's own members are never attributes, and a null member is omitted.
#[test]
fn the_spans_own_members_and_nulls_are_not_attributes() {
    let record = json!({
        "trace_id": "0000000000000021", "span_id": "0000000000000022",
        "parent_span_id": "0000000000000021", "name": "unit.work",
        "start": 9, "duration_us": 3, "gone": null, "kept": "yes",
    });
    let bytes = export_request([&record]).expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(span.attributes, vec![kv("busbar.kept", "yes")]);
}

/// A producer's `attr.<key>` member is the attribute `<key>`; a `usage.<class>` count keeps its name.
#[test]
fn the_export_records_attr_members_name_the_attribute_without_their_prefix() {
    let record = json!({
        "trace_id": "0000000000000031", "span_id": "0000000000000032", "name": "unit.work",
        "start": 9, "duration_us": 3, "attr.zone": "z1", "usage.units": 27,
    });
    let bytes = export_request([&record]).expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    let keys: Vec<&str> = span.attributes.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(keys, ["busbar.zone", "busbar.usage.units"]);
}

/// The line's own member order is the attribute order, whatever it is (`json!` cannot write an unsorted or
/// repeated member), and a member the line repeats is its last value, once, at the last position.
#[test]
fn attributes_follow_the_lines_member_order_and_a_repeated_member_is_its_last() {
    let line: &[u8] = br#"{"trace_id":"0000000000000041","span_id":"0000000000000042","name":"unit.work","start":9,"duration_us":3,"zone":"z0","tenant":"t7","cached":false,"zone":"z1"}"#;
    let batch = records([line]);
    let bytes = crate::otlp::batch_body(&batch)
        .expect("records")
        .body
        .expect("a span");
    let request = decoded(&bytes);
    let span = &request.resource_spans[0].scope_spans[0].spans[0];
    let keys: Vec<&str> = span.attributes.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(keys, ["busbar.tenant", "busbar.cached", "busbar.zone"]);
    assert_eq!(span.attributes[2], kv("busbar.zone", "z1"));
}

/// A line is one JSON value: a valid span followed by more text (a second value, or bytes that are not JSON) is
/// not a span, so nothing of it is sent as if the line ended at the first value.
#[test]
fn a_line_with_text_after_its_one_value_is_not_a_span() {
    let span = r#"{"trace_id":"0000000000000051","span_id":"0000000000000052","name":"one"}"#;
    let alone = records([span.as_bytes()]);
    assert!(crate::otlp::batch_body(&alone)
        .expect("records")
        .body
        .is_some());
    for line in [
        format!("{span} {span}"),
        format!("{span}garbage"),
        format!("{span},"),
    ] {
        let batch = records([line.as_bytes()]);
        let batched = crate::otlp::batch_body(&batch).expect("records");
        assert!(batched.body.is_none(), "{line}");
        assert_eq!(batched.notes().count(), 1, "{line}");
        assert!(
            batched.notes().next().unwrap().text.contains("not JSON"),
            "{line}"
        );
    }
}

/// A bare member and its `attr.`-prefixed counterpart project to the same `busbar.*` wire key;
/// OTLP requires unique attribute keys, so the later non-null winning member takes precedence.
#[test]
fn projected_bare_and_attr_prefixed_keys_do_not_emit_duplicate_otlp_attributes() {
    let bare_then_attr = br#"{"trace_id":"0000000000000061","span_id":"0000000000000062","name":"unit.work","start":9,"duration_us":3,"zone":"bare","attr.zone":"prefixed"}"#;
    let batch = records([bare_then_attr.as_slice()]);
    let bytes = crate::otlp::batch_body(&batch)
        .expect("records")
        .body
        .expect("a span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(span.attributes, vec![kv("busbar.zone", "prefixed")]);

    let attr_then_bare = br#"{"trace_id":"0000000000000063","span_id":"0000000000000064","name":"unit.work","start":9,"duration_us":3,"attr.zone":"prefixed","zone":"bare"}"#;
    let batch = records([attr_then_bare.as_slice()]);
    let bytes = crate::otlp::batch_body(&batch)
        .expect("records")
        .body
        .expect("a span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(span.attributes, vec![kv("busbar.zone", "bare")]);

    let bare_overridden_by_null = br#"{"trace_id":"0000000000000065","span_id":"0000000000000066","name":"unit.work","start":9,"duration_us":3,"zone":"bare","attr.zone":"prefixed","zone":null}"#;
    let batch = records([bare_overridden_by_null.as_slice()]);
    let bytes = crate::otlp::batch_body(&batch)
        .expect("records")
        .body
        .expect("a span");
    let span = &decoded(&bytes).resource_spans[0].scope_spans[0].spans[0];
    assert_eq!(span.attributes, vec![kv("busbar.zone", "prefixed")]);
}
