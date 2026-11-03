// SPDX-License-Identifier: AGPL-3.0-only
//! Stream legacy snapshots without materializing repeated passive web observations.
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{cell::Cell, collections::BTreeSet, fmt, fs::File, io::BufReader, path::Path, rc::Rc};
#[derive(Clone, Copy, Default, Debug)]
pub struct Counts {
    pub surfaces: usize,
    pub advertisements: usize,
    pub pending_checkpoints: usize,
}
#[derive(Clone, Copy, Default)]
enum ArrayMode {
    #[default]
    Plain,
    Surfaces,
    Advertisements,
}
#[derive(Clone)]
struct Node {
    full: bool,
    browser: bool,
    mode: ArrayMode,
    counts: Rc<Cell<Counts>>,
}
impl<'de> DeserializeSeed<'de> for Node {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Node {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a workspace JSON value")
    }
    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("Non-finite workspace number"))
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.into()))
    }
    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut output = Map::new();
        let mut full = self.full;
        while let Some(key) = map.next_key::<String>()? {
            let mode = if full && key == "surfaces" {
                ArrayMode::Surfaces
            } else if full && self.browser && key == "events" {
                ArrayMode::Advertisements
            } else {
                ArrayMode::Plain
            };
            let value = map.next_value_seed(Node {
                full,
                browser: key == "browser",
                mode,
                counts: self.counts.clone(),
            })?;
            if key == "full_site" {
                full = value.as_bool().unwrap_or(false);
            }
            output.insert(key, value);
        }
        if output.get("full_site").and_then(Value::as_bool) == Some(true)
            && output.get("checkpoint").is_none_or(Value::is_null)
            && let Some(coverage) = output.get_mut("coverage").and_then(Value::as_object_mut)
            && let Some(pending) = coverage
                .get("pending")
                .and_then(Value::as_u64)
                .filter(|pending| *pending > 0)
            && coverage.get("checkpoint_omitted").and_then(Value::as_u64) == Some(0)
        {
            coverage.insert("checkpoint_omitted".into(), pending.into());
            let mut counts = self.counts.get();
            counts.pending_checkpoints += 1;
            self.counts.set(counts);
        }
        Ok(Value::Object(output))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        let mut seen = BTreeSet::new();
        let item = Node {
            mode: ArrayMode::Plain,
            browser: false,
            ..self.clone()
        };
        while let Some(value) = seq.next_element_seed(item.clone())? {
            let signature = match self.mode {
                ArrayMode::Surfaces => Some(value.clone()),
                ArrayMode::Advertisements
                    if value.get("outcome").and_then(Value::as_str) == Some("advertised")
                        && value.get("requested").and_then(Value::as_bool) == Some(false)
                        && value.get("bytes").and_then(Value::as_u64) == Some(0) =>
                {
                    let mut fields = value.as_object().cloned().unwrap_or_default();
                    fields.remove("state");
                    Some(Value::Object(fields))
                }
                _ => None,
            };
            if let Some(signature) = signature {
                let bytes = serde_json::to_vec(&signature).map_err(serde::de::Error::custom)?;
                if !seen.insert(bytes) {
                    let mut counts = self.counts.get();
                    match self.mode {
                        ArrayMode::Surfaces => counts.surfaces += 1,
                        ArrayMode::Advertisements => counts.advertisements += 1,
                        ArrayMode::Plain => {}
                    }
                    self.counts.set(counts);
                    continue;
                }
            }
            values.push(value);
        }
        Ok(Value::Array(values))
    }
}
pub fn load(path: &Path) -> Result<(Value, Counts), String> {
    let file = File::open(path).map_err(|error| format!("Read workspace: {error}"))?;
    let counts = Rc::new(Cell::new(Counts::default()));
    let mut reader = serde_json::Deserializer::from_reader(BufReader::with_capacity(262144, file));
    let value = Node {
        full: false,
        browser: false,
        mode: ArrayMode::Plain,
        counts: counts.clone(),
    }
    .deserialize(&mut reader)
    .map_err(|error| format!("Invalid workspace; preserve the file before recovery: {error}"))?;
    reader
        .end()
        .map_err(|error| format!("Invalid workspace trailing data: {error}"))?;
    Ok((value, counts.get()))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_site_recovery_only_coalesces_identical_surfaces_and_passive_advertisements() {
        let source = r#"{"tasks":[{"report":{"full_site":true,"surfaces":[{"path":"/","inputs":["q"]},{"path":"/","inputs":["q"]},{"path":"/","inputs":["other"]}],"coverage":{"pending":5,"checkpoint_omitted":0},"checkpoint":null,"browser":{"events":[{"state":1,"source":"dom_link","path":"/a","outcome":"advertised","requested":false,"bytes":0},{"state":2,"source":"dom_link","path":"/a","outcome":"advertised","requested":false,"bytes":0},{"state":2,"source":"browser","path":"/a","outcome":"response","requested":true,"bytes":20},{"state":3,"source":"browser","path":"/a","outcome":"response","requested":true,"bytes":20}]}}}]}"#;
        let counts = Rc::new(Cell::new(Counts::default()));
        let mut reader = serde_json::Deserializer::from_str(source);
        let value = Node {
            full: false,
            browser: false,
            mode: ArrayMode::Plain,
            counts: counts.clone(),
        }
        .deserialize(&mut reader)
        .unwrap();
        assert_eq!(
            value["tasks"][0]["report"]["surfaces"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            value["tasks"][0]["report"]["browser"]["events"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(counts.get().surfaces, 1);
        assert_eq!(counts.get().advertisements, 1);
        assert_eq!(counts.get().pending_checkpoints, 1);
        assert_eq!(
            value["tasks"][0]["report"]["coverage"]["checkpoint_omitted"],
            5
        );
        let legacy = source.replace("\"full_site\":true", "\"full_site\":false");
        let mut reader = serde_json::Deserializer::from_str(&legacy);
        let value = Node {
            full: false,
            browser: false,
            mode: ArrayMode::Plain,
            counts: Rc::new(Cell::new(Counts::default())),
        }
        .deserialize(&mut reader)
        .unwrap();
        assert_eq!(
            value["tasks"][0]["report"]["browser"]["events"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    }
}
