// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The exporter names no producer vocabulary: every member of a `traces` record that is not part of
//! the span's own identity, name or timing is a span attribute, whichever producer wrote it.

use super::*;

/// Members no producer named before: each is an attribute, in key order (the parsed record keeps members sorted), nothing is dropped.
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
