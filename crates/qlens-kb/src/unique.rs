// Breadcrumb: crates/qlens-kb/src/unique.rs — Reject duplicated YAML mapping keys before JSON conversion.
//! Reject duplicated mapping keys before a document is converted into a JSON value.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub(crate) struct Document(pub Value);

impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Decoder)
    }
}

struct Decoder;
impl<'de> Visitor<'de> for Decoder {
    type Value = Document;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a document with unique string keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Document, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(A::Error::custom(format!("duplicate key `{key}`")));
            }
            out.insert(key, map.next_value::<Document>()?.0);
        }
        Ok(Document(Value::Object(out)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Document, A::Error> {
        let mut out = Vec::new();
        while let Some(value) = seq.next_element::<Document>()? {
            out.push(value.0);
        }
        Ok(Document(Value::Array(out)))
    }

    fn visit_unit<E: Error>(self) -> Result<Document, E> {
        Ok(Document(Value::Null))
    }
    fn visit_none<E: Error>(self) -> Result<Document, E> {
        self.visit_unit()
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Document, E> {
        Ok(Document(v.into()))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Document, E> {
        Ok(Document(v.into()))
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Document, E> {
        Ok(Document(v.into()))
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Document, E> {
        Ok(Document(v.into()))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Document, E> {
        if v.is_finite() {
            Ok(Document(v.into()))
        } else {
            Err(E::custom("non-finite number"))
        }
    }
}
