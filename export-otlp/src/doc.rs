// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Flat JSON node arena reused across trace lines via `sonic-rs` raw-number deserialization.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};

#[derive(Clone, Copy, Default)]
struct Text {
    at: usize,
    len: usize,
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Null,
    Bool(bool),
    Int(i64),
    Big(u64),
    Float(f64),
    // Numeric lexeme outside finite f64 range; encoded as text only in attributes.
    Overflow,
    Str,
    Array,
    Object,
}

#[derive(Clone, Copy)]
struct Node {
    key: Text,
    text: Text,
    kind: Kind,
    below: usize,
}

#[derive(Default)]
pub(crate) struct Doc {
    nodes: Vec<Node>,
    text: String,
}

impl Doc {
    // Returns false if `line` is not a single valid JSON value (leaving Doc unspecified).
    pub(crate) fn parse(&mut self, line: &[u8]) -> bool {
        self.nodes.clear();
        self.text.clear();
        let mut de = sonic_rs::Deserializer::from_slice(line).use_rawnumber();
        let seed = Seed {
            doc: &mut *self,
            key: Text::default(),
        };
        seed.deserialize(&mut de).is_ok() && de.end().is_ok()
    }

    pub(crate) fn root(&self) -> Option<V<'_>> {
        (!self.nodes.is_empty()).then_some(V { doc: self, at: 0 })
    }

    fn push(&mut self, key: Text, text: Text, kind: Kind) -> usize {
        self.nodes.push(Node {
            key,
            text,
            kind,
            below: 0,
        });
        self.nodes.len() - 1
    }

    fn close(&mut self, at: usize) {
        let below = self.nodes.len() - at - 1;
        self.nodes[at].below = below;
    }

    fn intern(&mut self, text: &str) -> Text {
        let at = self.text.len();
        self.text.push_str(text);
        Text {
            at,
            len: text.len(),
        }
    }

    fn slice(&self, text: Text) -> &str {
        &self.text[text.at..text.at + text.len]
    }
}

#[derive(Clone, Copy)]
pub(crate) struct V<'d> {
    doc: &'d Doc,
    at: usize,
}

impl<'d> V<'d> {
    fn node(self) -> Node {
        self.doc.nodes[self.at]
    }

    pub(crate) fn kind(self) -> Kind {
        self.node().kind
    }

    pub(crate) fn index(self) -> usize {
        self.at
    }

    pub(crate) fn at_index(self, at: usize) -> Self {
        Self { doc: self.doc, at }
    }

    pub(crate) fn key(self) -> &'d str {
        self.doc.slice(self.node().key)
    }

    pub(crate) fn is_null(self) -> bool {
        matches!(self.kind(), Kind::Null)
    }

    pub(crate) fn is_object(self) -> bool {
        matches!(self.kind(), Kind::Object)
    }

    pub(crate) fn text(self) -> &'d str {
        self.doc.slice(self.node().text)
    }

    pub(crate) fn as_str(self) -> Option<&'d str> {
        match self.kind() {
            Kind::Str => Some(self.text()),
            _ => None,
        }
    }

    pub(crate) fn as_u64(self) -> Option<u64> {
        match self.kind() {
            Kind::Int(i) => u64::try_from(i).ok(),
            Kind::Big(u) => Some(u),
            _ => None,
        }
    }

    pub(crate) fn children(self) -> Children<'d> {
        Children {
            doc: self.doc,
            next: self.at + 1,
            end: self.at + 1 + self.node().below,
        }
    }

    pub(crate) fn array(self) -> Option<Children<'d>> {
        matches!(self.kind(), Kind::Array).then(|| self.children())
    }

    // Returns the last matching member when keys are duplicated.
    pub(crate) fn get(self, key: &str) -> Option<V<'d>> {
        if !self.is_object() {
            return None;
        }
        let mut found = None;
        for member in self.children() {
            if member.key() == key {
                found = Some(member);
            }
        }
        found
    }

    // Returns the last member when every member shares the same key.
    pub(crate) fn single_member(self) -> Option<V<'d>> {
        let mut name: Option<&str> = None;
        let mut last = None;
        for member in self.children() {
            match name {
                None => name = Some(member.key()),
                Some(seen) if seen != member.key() => return None,
                Some(_) => {}
            }
            last = Some(member);
        }
        last
    }

    // Emits compact JSON with sorted, deduplicated object keys (last value wins).
    pub(crate) fn canonical(self, out: &mut Vec<u8>) -> bool {
        sonic_rs::to_writer(&mut *out, &Canon(self)).is_ok()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Children<'d> {
    doc: &'d Doc,
    next: usize,
    end: usize,
}

impl<'d> Iterator for Children<'d> {
    type Item = V<'d>;

    fn next(&mut self) -> Option<V<'d>> {
        if self.next >= self.end {
            return None;
        }
        let at = self.next;
        self.next = at + 1 + self.doc.nodes[at].below;
        Some(V { doc: self.doc, at })
    }
}

struct Canon<'d>(V<'d>);

impl Serialize for Canon<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let node = self.0;
        match node.kind() {
            Kind::Null => serializer.serialize_unit(),
            Kind::Bool(b) => serializer.serialize_bool(b),
            Kind::Int(i) => serializer.serialize_i64(i),
            Kind::Big(u) => serializer.serialize_u64(u),
            Kind::Float(f) => serializer.serialize_f64(f),
            Kind::Str | Kind::Overflow => serializer.serialize_str(node.text()),
            Kind::Array => {
                let mut seq = serializer.serialize_seq(None)?;
                for element in node.children() {
                    seq.serialize_element(&Canon(element))?;
                }
                seq.end()
            }
            Kind::Object => {
                let mut map = serializer.serialize_map(None)?;
                let mut ordered = std::collections::BTreeMap::new();
                for member in node.children() {
                    ordered.insert(member.key(), member);
                }
                for (key, member) in ordered {
                    map.serialize_entry(key, &Canon(member))?;
                }
                map.end()
            }
        }
    }
}

struct Seed<'d> {
    doc: &'d mut Doc,
    key: Text,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        self.doc.push(self.key, Text::default(), Kind::Null);
        Ok(())
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<(), E> {
        self.doc.push(self.key, Text::default(), Kind::Bool(v));
        Ok(())
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<(), E> {
        self.doc.push(self.key, Text::default(), Kind::Int(v));
        Ok(())
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<(), E> {
        let kind = match i64::try_from(v) {
            Ok(i) => Kind::Int(i),
            Err(_) => Kind::Big(v),
        };
        self.doc.push(self.key, Text::default(), kind);
        Ok(())
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<(), E> {
        self.doc.push(self.key, Text::default(), Kind::Float(v));
        Ok(())
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<(), E> {
        let text = self.doc.intern(v);
        self.doc.push(self.key, text, Kind::Str);
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let at = self.doc.push(self.key, Text::default(), Kind::Array);
        while seq
            .next_element_seed(Seed {
                doc: &mut *self.doc,
                key: Text::default(),
            })?
            .is_some()
        {}
        self.doc.close(at);
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut next = map.next_key_seed(KeySeed {
            doc: &mut *self.doc,
        })?;
        if let Some(Key::Number) = next {
            // `use_rawnumber` preserves raw lexemes (keeping `-0.0` signed); only overflow needs interned text.
            let lexeme: &str = map.next_value()?;
            let kind = number_kind(lexeme).ok_or_else(|| A::Error::custom("invalid number"))?;
            let text = if matches!(kind, Kind::Overflow) {
                self.doc.intern(lexeme)
            } else {
                Text::default()
            };
            self.doc.push(self.key, text, kind);
            return Ok(());
        }
        let at = self.doc.push(self.key, Text::default(), Kind::Object);
        while let Some(key) = next {
            let Key::Name(key) = key else {
                return Err(A::Error::custom("unexpected number token"));
            };
            map.next_value_seed(Seed {
                doc: &mut *self.doc,
                key,
            })?;
            next = map.next_key_seed(KeySeed {
                doc: &mut *self.doc,
            })?;
        }
        self.doc.close(at);
        Ok(())
    }
}

fn number_kind(lexeme: &str) -> Option<Kind> {
    if !lexeme.contains(['.', 'e', 'E']) {
        if let Ok(i) = lexeme.parse::<i64>() {
            // Treat `-0` as float 0.0 to match sonic-rs's parsed float path.
            return Some(if i == 0 && lexeme.starts_with('-') {
                Kind::Float(0.0)
            } else {
                Kind::Int(i)
            });
        }
        if let Ok(u) = lexeme.parse::<u64>() {
            return Some(Kind::Big(u));
        }
    }
    lexeme.parse::<f64>().ok().map(|f| {
        if f.is_finite() {
            Kind::Float(f)
        } else {
            Kind::Overflow
        }
    })
}

enum Key {
    Name(Text),
    Number,
}

struct KeySeed<'d> {
    doc: &'d mut Doc,
}

impl<'de> DeserializeSeed<'de> for KeySeed<'_> {
    type Value = Key;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Key, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for KeySeed<'_> {
    type Value = Key;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a member name")
    }

    fn visit_borrowed_str<E: Error>(self, v: &'de str) -> Result<Key, E> {
        if sonic_rs::is_number_token(v) {
            return Ok(Key::Number);
        }
        Ok(Key::Name(self.doc.intern(v)))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Key, E> {
        Ok(Key::Name(self.doc.intern(v)))
    }
}
