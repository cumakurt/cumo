// SPDX-License-Identifier: AGPL-3.0-only
//! Preserve JSON member order when translating HTTP header maps into ordered Rust pairs.
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
#[derive(Clone, Debug)]
pub enum Node {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}
impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Node;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON data")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Node, E> {
                Ok(Node::Null)
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Node, E> {
                Ok(Node::Bool(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Node, E> {
                Ok(Node::Number(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Node, E> {
                Ok(Node::Number(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Node, E> {
                serde_json::Number::from_f64(v)
                    .map(Node::Number)
                    .ok_or_else(|| E::custom("Non-finite number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Node, E> {
                Ok(Node::String(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Node, E> {
                Ok(Node::String(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
                let mut result = Vec::new();
                while let Some(v) = seq.next_element()? {
                    result.push(v);
                }
                Ok(Node::Array(result))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
                let mut result = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Node>()? {
                    if let Some((_, v)) = result.iter_mut().find(|(k, _)| k == &key) {
                        *v = value;
                    } else {
                        result.push((key, value));
                    }
                }
                Ok(Node::Object(result))
            }
        }
        deserializer.deserialize_any(Read)
    }
}
impl Node {
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
    pub fn object(&self) -> Option<&[(String, Self)]> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn array(&self) -> Option<&[Self]> {
        if let Self::Array(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn text(&self) -> Option<&str> {
        if let Self::String(v) = self {
            Some(v)
        } else {
            None
        }
    }
    pub fn truth(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(v) => *v,
            Self::String(v) => !v.is_empty(),
            Self::Array(v) => !v.is_empty(),
            Self::Object(v) => !v.is_empty(),
            Self::Number(v) => v.as_f64() != Some(0.0),
        }
    }
    pub fn repr(&self) -> String {
        match self {
            Self::String(value) => {
                let quote = if value.contains('\'') && !value.contains('"') {
                    '"'
                } else {
                    '\''
                };
                let escaped = value
                    .chars()
                    .flat_map(|c| {
                        if c == quote || c == '\\' {
                            format!("\\{c}").chars().collect::<Vec<_>>()
                        } else {
                            match c {
                                '\n' => "\\n".chars().collect(),
                                '\r' => "\\r".chars().collect(),
                                '\t' => "\\t".chars().collect(),
                                _ => vec![c],
                            }
                        }
                    })
                    .collect::<String>();
                format!("{quote}{escaped}{quote}")
            }
            Self::Array(v) => format!(
                "[{}]",
                v.iter().map(Self::repr).collect::<Vec<_>>().join(", ")
            ),
            Self::Object(v) => format!(
                "{{{}}}",
                v.iter()
                    .map(|(k, v)| format!("{}: {}", Self::String(k.clone()).repr(), v.repr()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => self.display(),
        }
    }
    pub fn kind(&self) -> &str {
        match self {
            Self::Null => "NoneType",
            Self::Bool(_) => "bool",
            Self::Number(n) => {
                if n.is_f64() {
                    "float"
                } else {
                    "int"
                }
            }
            Self::String(_) => "str",
            Self::Array(_) => "list",
            Self::Object(_) => "dict",
        }
    }
    pub fn display(&self) -> String {
        match self {
            Self::Null => "None".into(),
            Self::Bool(v) => if *v { "True" } else { "False" }.into(),
            Self::String(v) => v.clone(),
            _ => self.json(),
        }
    }
    pub fn json(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(v) => v.to_string(),
            Self::Number(v) => v.to_string(),
            Self::String(v) => serde_json::to_string(v).unwrap(),
            Self::Array(v) => format!(
                "[{}]",
                v.iter().map(Self::json).collect::<Vec<_>>().join(", ")
            ),
            Self::Object(v) => format!(
                "{{{}}}",
                v.iter()
                    .map(|(k, v)| format!("{}: {}", serde_json::to_string(k).unwrap(), v.json()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}
