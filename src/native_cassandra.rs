// SPDX-License-Identifier: AGPL-3.0-only
//! Framed strict-binary Cassandra Thrift describe calls; no login or CQL/data access.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const METHODS: [(&str, &str); 4] = [
    ("describe_cluster_name", "Cluster name advertisement"),
    ("describe_version", "Thrift API version advertisement"),
    ("describe_partitioner", "Partitioner advertisement"),
    ("describe_snitch", "Snitch advertisement"),
];
fn request(method: &str, sequence: u32) -> Vec<u8> {
    let mut payload = 0x80010001u32.to_be_bytes().to_vec();
    payload.extend((method.len() as u32).to_be_bytes());
    payload.extend(method.as_bytes());
    payload.extend(sequence.to_be_bytes());
    payload.push(0);
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend(payload);
    frame
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(size).ok_or(Error::ByteLimit)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn int(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ))
    }
    fn string(&mut self, limit: usize) -> Result<&'a str, Error> {
        let size = self.int()? as usize;
        if size > limit {
            return Err(Error::ByteLimit);
        }
        let value = std::str::from_utf8(self.take(size)?).map_err(|_| Error::InvalidResponse)?;
        if value.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        Ok(value)
    }
}
enum Reply {
    Value(String),
    Exception(u32),
}
fn parse(bytes: &[u8], method: &str, sequence: u32) -> Result<Reply, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let kind = cursor.int()?;
    if ![0x80010002, 0x80010003].contains(&kind)
        || cursor.string(64)? != method
        || cursor.int()? != sequence
    {
        return Err(Error::InvalidResponse);
    }
    let mut result = None;
    let mut exception = None;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..4 {
        let field_type = cursor.take(1)?[0];
        if field_type == 0 {
            if cursor.at != bytes.len() {
                return Err(Error::InvalidResponse);
            }
            return if kind == 0x80010002 {
                result.map(Reply::Value).ok_or(Error::InvalidResponse)
            } else {
                exception
                    .map(Reply::Exception)
                    .ok_or(Error::InvalidResponse)
            };
        }
        let field_id = u16::from_be_bytes(
            cursor
                .take(2)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        if !seen.insert(field_id) {
            return Err(Error::InvalidResponse);
        }
        match (kind, field_id, field_type) {
            (0x80010002, 0, 11) => {
                let value = cursor.string(380)?;
                if value.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                result = Some(value.into());
            }
            (0x80010003, 1, 11) => {
                let _message = cursor.string(4096)?;
            }
            (0x80010003, 2, 8) => {
                exception = Some(cursor.int()?);
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::ByteLimit)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut details = BTreeMap::new();
    let mut successful = 0;
    let mut outcomes = Vec::new();
    for (index, (method, label)) in METHODS.into_iter().enumerate() {
        let sequence = index as u32 + 1;
        let result = (|| {
            session.send(&request(method, sequence))?;
            let size = u32::from_be_bytes(
                session
                    .exact(4)?
                    .try_into()
                    .map_err(|_| Error::InvalidResponse)?,
            ) as usize;
            if !(13..=8192).contains(&size) {
                return Err(Error::ByteLimit);
            }
            parse(&session.exact(size)?, method, sequence)
        })();
        match result {
            Ok(Reply::Value(value)) => {
                details.insert(label.into(), vec![value]);
                successful += 1;
            }
            Ok(Reply::Exception(code)) => {
                outcomes.push(format!(
                    "{method}: application exception {code}; message discarded"
                ));
            }
            Err(error) => {
                // A transport/framing failure makes the stream position untrustworthy.
                outcomes.push(format!(
                    "{method}: {}; remaining calls not sent",
                    error.reason()
                ));
                break;
            }
        }
    }
    if !outcomes.is_empty() {
        details.insert("Describe assessment".into(), outcomes);
    }
    Ok(ResultRow{id:"native-cassandra-info".into(),title:"Cassandra Thrift metadata".into(),status:if successful>0{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"Four bounded credential-free framed strict-binary Thrift describe calls on one pinned connection with exact method, sequence, response kind, field and complete-frame checks. Completed fields and individual exception/failure outcomes remain separate; no empty cluster, all-call success or product identity was inferred after failure. The version is the advertised Thrift API version, not a verified installed database release. No login, CQL, keyspace, row, configuration change, returned destination or credential request was sent".into(),recommendation:"Review intentional metadata exposure and independently validate database version and authorization".into()})
}
#[cfg(test)]
#[path = "native_cassandra_tests.rs"]
mod tests;
