// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test helper reading framed `TEXT` records into [`super::batch_of`].

use super::{batch_of, Batched, Unreadable};
use busbar_plugin_sdk::typed::export::BadLine;

const TEXT: u16 = 1;

fn frames(batch: &[u8]) -> impl Iterator<Item = Result<&[u8], BadLine>> {
    let mut rest = batch;
    let mut done = false;
    std::iter::from_fn(move || {
        if done || rest.is_empty() {
            return None;
        }
        let framed = (|| {
            let head = rest.get(..8)?;
            let (tag, reserved) = (u16::from_ne_bytes([head[0], head[1]]), [head[2], head[3]]);
            let len = u32::from_ne_bytes([head[4], head[5], head[6], head[7]]) as usize;
            let end = 8usize.checked_add(len)?;
            let padded = end.next_multiple_of(8);
            (reserved == [0, 0] && padded <= rest.len()).then_some((tag, end, padded))
        })();
        let Some((tag, end, padded)) = framed else {
            done = true;
            return Some(Err(BadLine::Framing));
        };
        let body = &rest[8..end];
        rest = &rest[padded..];
        if tag == TEXT {
            Some(Ok(body))
        } else {
            done = true;
            Some(Err(BadLine::NotALine(tag)))
        }
    })
}

pub(crate) fn batch_body(batch: &[u8]) -> Result<Batched, Unreadable> {
    batch_of(frames(batch))
}
