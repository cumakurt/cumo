// SPDX-License-Identifier: AGPL-3.0-only
//! Typed identity projection shared by the additional discovery protocols.
use crate::{native_wire::Error, protocol_checks::ResultRow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Identity {
    pub source: String,
    pub protocol: String,
    pub product: String,
    pub version: Option<String>,
    pub hostname: Option<String>,
    pub operating_system: Option<String>,
    pub mac_address: Option<String>,
}
impl Identity {
    pub fn valid(&self) -> bool {
        if self.mac_address.as_ref().is_some_and(|mac| {
            mac.len() != 17
                || mac.split(':').count() != 6
                || mac
                    .split(':')
                    .any(|p| p.len() != 2 || u8::from_str_radix(p, 16).is_err())
        }) {
            return false;
        }
        [&self.source, &self.protocol, &self.product]
            .into_iter()
            .chain(self.version.iter())
            .chain(self.hostname.iter())
            .chain(self.operating_system.iter())
            .chain(self.mac_address.iter())
            .all(|v| !v.is_empty() && v.len() <= 160 && !v.chars().any(char::is_control))
    }
}
pub struct Inventory {
    pub row: ResultRow,
    pub identity: Option<Identity>,
}
pub fn row(id: &str, title: &str) -> Inventory {
    Inventory { row: ResultRow { id: id.into(), title: title.into(), status: "not_assessed".into(),
        severity: "info".into(), evidence: "No complete supported protocol metadata was observed".into(),
        recommendation: "Review intended metadata visibility and validate advertised identity against trusted inventory".into(),
        ..Default::default() }, identity: None }
}
impl Inventory {
    pub fn observed(
        &mut self,
        identity: Identity,
        details: BTreeMap<String, Vec<String>>,
    ) -> Result<(), Error> {
        if !identity.valid() {
            return Err(Error::InvalidResponse);
        }
        self.row.status = "observed".into();
        self.row.evidence = format!(
            "Complete bounded {} response at the pinned endpoint. Identity and version fields are server advertisements, not independently verified software or CVE applicability. Advertised peers were not contacted",
            identity.protocol
        );
        self.row.details = details;
        self.identity = Some(identity);
        if !crate::protocol_checks::validate(std::slice::from_ref(&self.row)) {
            return Err(Error::ByteLimit);
        }
        Ok(())
    }
    pub fn apply(self, f: &mut crate::fingerprint::Fingerprint) {
        if let Some(identity) = self.identity.filter(Identity::valid) {
            let same_product = f
                .product
                .as_ref()
                .is_none_or(|p| p.eq_ignore_ascii_case(&identity.product));
            if f.service_name.is_none() {
                f.service_name = Some(identity.protocol.clone());
            }
            if same_product {
                f.product = Some(identity.product.clone());
                if f.version.is_none() {
                    f.version = identity.version.clone();
                }
            }
            if f.mac_address.is_none() {
                f.mac_address = identity.mac_address.clone();
            }
            if f.hostname.is_none() {
                f.hostname = identity.hostname.clone();
            }
            if let Some(os) = &identity.operating_system {
                crate::identification::banner(os, f);
            }
            if !f.identity_evidence.iter().any(|i| {
                i.source == identity.source
                    && i.product == identity.product
                    && i.version == identity.version
            }) {
                f.identity_evidence.push(identity);
                f.identity_evidence.truncate(16);
            }
        }
        f.protocol_checks.push(self.row);
    }
}
pub fn text(value: &str) -> Result<String, Error> {
    if value.is_empty() || value.len() > 160 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
pub fn version(value: &str) -> Result<String, Error> {
    let value = text(value)?;
    if !value.bytes().any(|b| b.is_ascii_digit())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}

/// JSON object keys are unambiguous; serde_json::Value alone accepts duplicates.
struct Strict<const ENTRIES: usize>(Value);
impl<'de, const ENTRIES: usize> Deserialize<'de> for Strict<ENTRIES> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor<const ENTRIES: usize>;
        impl<'de, const ENTRIES: usize> serde::de::Visitor<'de> for Visitor<ENTRIES> {
            type Value = Strict<ENTRIES>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bounded JSON without duplicate keys")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut m: M,
            ) -> Result<Strict<ENTRIES>, M::Error> {
                let mut object = serde_json::Map::new();
                while let Some((key, Strict(value))) = m.next_entry::<String, Strict<ENTRIES>>()? {
                    if object.len() >= ENTRIES || object.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate key or object limit"));
                    }
                }
                Ok(Strict(Value::Object(object)))
            }
            fn visit_seq<S: serde::de::SeqAccess<'de>>(
                self,
                mut s: S,
            ) -> Result<Strict<ENTRIES>, S::Error> {
                let mut values = Vec::new();
                while let Some(Strict(v)) = s.next_element::<Strict<ENTRIES>>()? {
                    if values.len() >= ENTRIES {
                        return Err(serde::de::Error::custom("array limit"));
                    }
                    values.push(v);
                }
                Ok(Strict(Value::Array(values)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Strict<ENTRIES>, E> {
                Ok(Strict(Value::String(v.into())))
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Strict<ENTRIES>, E> {
                Ok(Strict(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Strict<ENTRIES>, E> {
                Ok(Strict(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Strict<ENTRIES>, E> {
                Ok(Strict(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Strict<ENTRIES>, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Strict(Value::Number(n)))
                    .ok_or_else(|| serde::de::Error::custom("nonfinite number"))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Strict<ENTRIES>, E> {
                Ok(Strict(Value::Null))
            }
        }
        d.deserialize_any(Visitor::<ENTRIES>)
    }
}
pub fn json(body: &[u8]) -> Result<Value, Error> {
    json_with_limit::<128>(body, 32768)
}
/// API contracts use wider collections with their own explicit byte/operation budgets.
pub fn json_with_limit<const ENTRIES: usize>(
    body: &[u8],
    max_bytes: usize,
) -> Result<Value, Error> {
    if body.len() > max_bytes {
        return Err(Error::ByteLimit);
    }
    serde_json::from_slice::<Strict<ENTRIES>>(body)
        .map(|v| v.0)
        .map_err(|_| Error::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_rejects_duplicates_nested_ambiguity_and_trailing_values() {
        for body in [r#"{"a":1,"a":2}"#, r#"{"a":{"x":1,"x":2}}"#, "{} {}"] {
            assert!(json(body.as_bytes()).is_err());
        }
        assert_eq!(json(br#"{"a":[1,true,null]}"#).unwrap()["a"][0], 1);
    }
}
