// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wipe proof over each buffer that holds a credential, read by the SDK boundary's `Watch`
//! (SDK-SAFE-TEST-HOST §3.4, recipe F): the test build's one allocator. A payload is registered
//! where it is made ([`watch`], behind `crate::seams`); a probe runs its body once to list every
//! registration, then once per registration with that one block named to the `Watch`, which reads
//! the block's registered prefix as it is freed (never its spare capacity) and says whether a byte
//! of it was still set.

use std::cell::{Cell, RefCell};

use busbar_plugin_test::{Block, Watch};

#[global_allocator]
static ALLOCATOR: Watch = Watch::new();

thread_local! {
    /// A probe runs on this thread.
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    /// Every registration of the running body, in order.
    static SEEN: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    /// The registration (label, its n-th) whose block this run names to the `Watch`.
    static NAMED: Cell<Option<(&'static str, usize)>> = const { Cell::new(None) };
}

#[derive(Debug)]
pub(super) struct Record {
    label: &'static str,
    /// What the block held as it was freed; `None`: it was not freed in the probe.
    block: Option<Block>,
}

/// Register only an initialized Vec/String/OsString byte payload, at its allocation's start.
/// The caller retains ordinary ownership and must not retype or make the registered prefix
/// uninitialized.
pub(super) fn watch(label: &'static str, bytes: &[u8]) {
    if bytes.is_empty() || !ACTIVE.with(Cell::get) {
        return;
    }
    let nth = SEEN.with(|seen| {
        let mut seen = seen.borrow_mut();
        let nth = seen.iter().filter(|l| **l == label).count();
        seen.push(label);
        nth
    });
    if NAMED.with(Cell::get) == Some((label, nth)) {
        ALLOCATOR.block(bytes.as_ptr(), bytes.len());
    }
}

/// Runs `body` with the probe on: once to list what it registers, then once per registration
/// with that block watched. `body` must register the same payloads on every run.
pub(super) fn probe(body: impl Fn()) -> Report {
    ACTIVE.with(|active| {
        assert!(!active.replace(true), "one probe per test thread");
    });
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            let _ = ACTIVE.try_with(|active| active.set(false));
            let _ = NAMED.try_with(|named| named.set(None));
            let _ = SEEN.try_with(|seen| seen.borrow_mut().clear());
        }
    }
    let off = Off;
    let listed = registrations(&body);
    let mut records = Vec::with_capacity(listed.len());
    for (nth_of, &label) in listed.iter().enumerate() {
        let nth = listed[..nth_of].iter().filter(|l| **l == label).count();
        NAMED.with(|named| named.set(Some((label, nth))));
        let freed = ALLOCATOR.armed_here(b"", || {
            let _ = registrations(&body);
        });
        NAMED.with(|named| named.set(None));
        records.push(Record {
            label,
            block: freed.block,
        });
    }
    drop(off);
    Report(records)
}

/// One run of `body`: the labels it registered, in order.
fn registrations(body: &impl Fn()) -> Vec<&'static str> {
    SEEN.with(|seen| seen.borrow_mut().clear());
    body();
    SEEN.with(|seen| std::mem::take(&mut *seen.borrow_mut()))
}

/// What each registration held as it was freed.
const WIPED: Option<Block> = Some(Block {
    nonzero: false,
    canary: false,
});

pub(super) struct Report(Vec<Record>);

impl Report {
    pub(super) fn assert_wiped_on_linux(&self, labels: &[&str]) {
        for label in labels {
            assert!(
                self.0.iter().any(|record| record.label == *label),
                "no initialized payload was registered for {label}: {:?}",
                self.0
            );
        }
        assert!(!self.0.is_empty(), "the probe must observe a payload");
        for record in &self.0 {
            assert!(
                record.block.is_some(),
                "payload destruction was not observed: {record:?}"
            );
            assert_eq!(
                record.block, WIPED,
                "complete observation must find a wiped payload: {record:?}"
            );
        }
    }

    pub(super) fn allocations(&self) -> usize {
        self.0.len()
    }

    pub(super) fn allocations_for(&self, label: &str) -> usize {
        self.0.iter().filter(|record| record.label == label).count()
    }
}

#[test]
#[cfg(target_os = "linux")]
fn an_unwiped_payload_is_detected_without_reading_its_spare_capacity() {
    let report = probe(|| {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, 0);
        payload[8192] = b'!';
        watch("control", &payload);

        drop(Vec::<u8>::with_capacity(8192));
        drop(payload);
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("control"), 1);
    assert!(
        report.0[0].block.is_some(),
        "the negative control was actually freed"
    );
    assert_eq!(
        report.0[0].block,
        Some(Block {
            nonzero: true,
            canary: false
        }),
        "a complete read must detect the nonzero byte in the final chunk"
    );
}

#[test]
fn a_held_payload_has_a_matched_free_and_is_wiped_on_linux() {
    let report = probe(|| {
        let mut payload = Vec::with_capacity(16_384);
        payload.resize(8193, b'!');
        watch("held control", &payload);
        drop(busbar_contract::abi::sdk::cred::Held::new(payload));
    });
    assert_eq!(report.allocations(), 1);
    assert_eq!(report.allocations_for("held control"), 1);
    report.assert_wiped_on_linux(&["held control"]);
}

#[test]
fn a_live_payload_has_no_deallocation_receipt() {
    let owned = RefCell::new(Vec::new());
    let report = probe(|| {
        let payload = b"still owned".to_vec();
        watch("live", &payload);
        owned.borrow_mut().push(payload);
    });
    assert_eq!(report.allocations(), 1);
    assert!(
        report.0[0].block.is_none(),
        "registration is not a destruction receipt"
    );
    drop(owned);
}
