// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded metadata JSON with duplicate-key rejection, including ignored objects.
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;
struct Seed<'a> {
    remaining: &'a mut usize,
    depth: usize,
}
impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.depth > 16 || *self.remaining == 0 {
            return Err(de::Error::custom("Metadata JSON budget exceeded"));
        }
        *self.remaining -= 1;
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded unambiguous metadata JSON")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("Non-finite metadata number"))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.into()))
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(Seed {
            remaining: self.remaining,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.len() > 1024 || values.contains_key(&key) {
                return Err(de::Error::custom("Duplicate or oversized metadata key"));
            }
            values.insert(
                key,
                map.next_value_seed(Seed {
                    remaining: self.remaining,
                    depth: self.depth + 1,
                })?,
            );
        }
        Ok(Value::Object(values))
    }
}
pub fn parse(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > 32768 {
        return None;
    }
    let mut remaining = 2048;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = Seed {
        remaining: &mut remaining,
        depth: 0,
    }
    .deserialize(&mut deserializer)
    .ok()?;
    deserializer.end().ok()?;
    Some(value)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_json_rejects_duplicates_at_every_depth_trailing_input_and_resource_exhaustion() {
        assert_eq!(
            parse(br#"{"a":[null,true,-2,3,1.25,"string"],"b":{"c":2}}"#).unwrap()["b"]["c"],
            2
        );
        for bytes in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"ignored":{"secret":1,"secret":2}}"#,
            br#"{"a":1} {"b":2}"#,
            b"NaN",
            br#"{"a":"\ud800"}"#,
        ] {
            assert!(parse(bytes).is_none());
        }
        assert!(parse(format!("{}0{}", "[".repeat(17), "]".repeat(17)).as_bytes()).is_none());
        assert!(
            parse(
                format!(
                    "[{}]",
                    std::iter::repeat_n("0", 2049).collect::<Vec<_>>().join(",")
                )
                .as_bytes()
            )
            .is_none()
        );
        assert!(parse(&vec![b' '; 32769]).is_none());
        let valid = br#"{"a":[1,2]}"#;
        for end in 0..valid.len() {
            assert!(parse(&valid[..end]).is_none());
        }
    }
}
