// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only SAMR enumeration of server-advertised domains and accounts.
use crate::{
    auth::AuditConfig,
    native_smb_rpc::Rpc,
    native_smb_session::{Smb, decode_utf16, utf16},
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
const UUID: [u8; 16] = [
    0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0, 1, 0x23, 0x45, 0x67, 0x89, 0xac,
];
const IDS: [&str; 3] = [
    "native-smb-enum-domains",
    "native-smb-enum-users",
    "native-smb-enum-groups",
];
const MAX_ENTRIES: usize = 64;
const MAX_PAGES: usize = 4;
type Handle = [u8; 20];
fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}
struct Ndr<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Ndr<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::ByteLimit)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn word(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    fn half(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into().unwrap()))
    }
    fn align(&mut self) -> Result<(), Error> {
        let padding = (4 - self.at % 4) % 4;
        self.bytes(padding)?;
        Ok(())
    }
    fn finish(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
#[derive(Debug)]
struct Entry {
    rid: u32,
    name: String,
}
struct Page {
    resume: u32,
    more: bool,
    entries: Vec<Entry>,
}
fn parse_page(bytes: &[u8]) -> Result<Page, Error> {
    let mut n = Ndr::new(bytes);
    let resume = n.word()?;
    let pointer = n.word()?;
    let mut entries = vec![];
    if pointer != 0 {
        let count = n.word()? as usize;
        let array = n.word()?;
        if count > MAX_ENTRIES {
            return Err(Error::ByteLimit);
        }
        if array == 0 && count != 0 {
            return Err(Error::InvalidResponse);
        }
        if array != 0 {
            if n.word()? as usize != count {
                return Err(Error::InvalidResponse);
            }
            let mut heads = vec![];
            for _ in 0..count {
                let rid = n.word()?;
                let length = n.half()? as usize;
                let maximum = n.half()? as usize;
                let ptr = n.word()?;
                if !length.is_multiple_of(2)
                    || !maximum.is_multiple_of(2)
                    || length > maximum
                    || maximum > 512
                    || ptr == 0
                {
                    return Err(Error::InvalidResponse);
                }
                heads.push((rid, length, maximum));
            }
            for (rid, length, maximum) in heads {
                let max = n.word()? as usize;
                let offset = n.word()?;
                let actual = n.word()? as usize;
                if offset != 0
                    || actual > max
                    || max > 256
                    || actual * 2 != length
                    || max * 2 != maximum
                {
                    return Err(Error::InvalidResponse);
                }
                let name = decode_utf16(n.bytes(actual * 2)?)?;
                n.align()?;
                if name.is_empty() || name.chars().any(char::is_control) {
                    return Err(Error::InvalidResponse);
                }
                entries.push(Entry { rid, name });
            }
        }
    }
    if n.word()? as usize != entries.len() {
        return Err(Error::InvalidResponse);
    }
    let status = n.word()?;
    if ![0, 0x105].contains(&status) {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(Page {
        resume,
        more: status == 0x105,
        entries,
    })
}
fn parse_handle(bytes: &[u8]) -> Result<Handle, Error> {
    let mut n = Ndr::new(bytes);
    let handle: Handle = n.bytes(20)?.try_into().unwrap();
    if n.word()? != 0 || handle.iter().all(|b| *b == 0) {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(handle)
}
fn parse_sid(bytes: &[u8]) -> Result<(Vec<u8>, String), Error> {
    let mut n = Ndr::new(bytes);
    if n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    let start = n.at;
    let count = n.word()? as usize;
    let head = n.bytes(8)?;
    if head[0] != 1 || head[1] as usize != count || count > 15 {
        return Err(Error::InvalidResponse);
    }
    let mut authority = 0u64;
    for b in &head[2..] {
        authority = (authority << 8) | *b as u64
    }
    let mut text = format!("S-1-{authority}");
    for _ in 0..count {
        text.push_str(&format!("-{}", n.word()?));
    }
    let sid = n.bytes[start..n.at].to_vec();
    if n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok((sid, text))
}
fn lookup_stub(handle: &Handle, name: &str) -> Result<Vec<u8>, Error> {
    let encoded = utf16(name);
    if encoded.is_empty() || encoded.len() > 512 {
        return Err(Error::ByteLimit);
    }
    let mut b = handle.to_vec();
    b.extend((encoded.len() as u16).to_le_bytes());
    b.extend((encoded.len() as u16).to_le_bytes());
    b.extend(words(&[
        0x20000,
        (encoded.len() / 2) as u32,
        0,
        (encoded.len() / 2) as u32,
    ]));
    b.extend(encoded);
    while !b.len().is_multiple_of(4) {
        b.push(0)
    }
    Ok(b)
}
fn clean(mut value: String, audit: &AuditConfig) -> String {
    for secret in audit.passwords.iter().filter(|s| !s.is_empty()) {
        value = value.replace(secret, "[REDACTED]")
    }
    value
}
fn base(id: &str) -> ResultRow {
    ResultRow{id:id.into(),title:match id{ "native-smb-enum-domains"=>"SMB SAMR domain advertisements","native-smb-enum-users"=>"SMB SAMR user account advertisements",_=>"SMB SAMR group and local alias advertisements"}.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"Explicit signed SMB SAMR session unavailable, denied, malformed, cancelled or outside its shared budget; no vulnerability conclusion.".into(),..Default::default()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    ids: &[&str],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut rows = ids
        .iter()
        .filter(|id| IDS.contains(id))
        .map(|id| base(id))
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return rows;
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) else {
        return rows;
    };
    let result = collect(&mut smb, endpoint.host, ids);
    smb.disconnect();
    smb.logout();
    if let Ok(inventory) = result {
        for row in &mut rows {
            if let Some(details) = inventory.get(row.id.as_str()) {
                row.status = "observed".into();
                row.evidence="Read-only SAMR enumeration through the canonical IPC$/samr pipe over authenticated SMB2 signatures. Only returned domain SIDs and account RIDs are used; no guessing, account modifications, password material, membership collection or returned-host follow-up. Coverage is bounded to eight domains, four pages and 64 entries per account class per domain. Server advertisements describe current-account visibility, not a complete directory or vulnerability conclusion.".into();
                row.details = details
                    .iter()
                    .map(|(k, v)| {
                        (
                            clean(k.clone(), audit),
                            v.iter().cloned().map(|s| clean(s, audit)).collect(),
                        )
                    })
                    .collect();
            }
        }
    }
    crate::protocol_checks::bound(&mut rows);
    rows
}
struct Listing {
    entries: Vec<Entry>,
    complete: bool,
    interrupted: bool,
}
fn enumerate(
    rpc: &mut Rpc<'_, '_>,
    handle: &Handle,
    opnum: u16,
    limit: usize,
) -> Result<Listing, Error> {
    enumerate_pages(handle, opnum, limit, &mut |op, stub| rpc.call(op, stub))
}
type PageExchange<'a> = dyn FnMut(u16, &[u8]) -> Result<Vec<u8>, Error> + 'a;
fn enumerate_pages(
    handle: &Handle,
    opnum: u16,
    limit: usize,
    call: &mut PageExchange<'_>,
) -> Result<Listing, Error> {
    let mut resume = 0;
    let mut seen = BTreeSet::new();
    let mut entries = vec![];
    for _ in 0..MAX_PAGES {
        let mut stub = handle.to_vec();
        stub.extend(words(&[resume]));
        if opnum == 13 {
            stub.extend(words(&[0]));
        }
        stub.extend(words(&[1024]));
        let page = match call(opnum, &stub).and_then(|response| parse_page(&response)) {
            Ok(page) => page,
            Err(_) if !entries.is_empty() => {
                return Ok(Listing {
                    entries,
                    complete: false,
                    interrupted: true,
                });
            }
            Err(error) => return Err(error),
        };
        if page.more
            && (page.resume == resume || page.entries.is_empty() || !seen.insert(page.resume))
        {
            if !entries.is_empty() {
                return Ok(Listing {
                    entries,
                    complete: false,
                    interrupted: true,
                });
            }
            return Err(Error::InvalidResponse);
        }
        let remaining = limit.saturating_sub(entries.len());
        let clipped = page.entries.len() > remaining;
        entries.extend(page.entries.into_iter().take(remaining));
        if !page.more {
            return Ok(Listing {
                entries,
                complete: !clipped,
                interrupted: false,
            });
        }
        if entries.len() == limit {
            return Ok(Listing {
                entries,
                complete: false,
                interrupted: false,
            });
        }
        resume = page.resume;
    }
    Ok(Listing {
        entries,
        complete: false,
        interrupted: false,
    })
}
fn close(rpc: &mut Rpc<'_, '_>, handle: &Handle) {
    let _ = rpc.call(1, handle);
}
type Details = BTreeMap<String, Vec<String>>;
fn collect(
    smb: &mut Smb<'_>,
    host: &str,
    ids: &[&str],
) -> Result<BTreeMap<&'static str, Details>, Error> {
    let mut rpc = Rpc::bind(smb, host, "samr", UUID, 1)?;
    // NULL ServerName selects this authenticated bound server. Only enumerate/open-domain access.
    let server = parse_handle(&rpc.call(0, &words(&[0, 0x30]))?)?;
    let result = (|| {
        let domains = enumerate(&mut rpc, &server, 6, 8)?;
        let mut result = BTreeMap::new();
        let mut domain_details = Details::new();
        domain_details.insert(
            "Domain enumeration coverage".into(),
            vec![
                if domains.complete {
                    "All pages reported by server"
                } else {
                    if domains.interrupted {
                        "Domain enumeration interrupted; earlier validated names retained"
                    } else {
                        "Domain/page cap reached; further domains may exist"
                    }
                }
                .into(),
            ],
        );
        let mut user_details = Details::new();
        let mut group_details = Details::new();
        let mut users_observed = false;
        let mut groups_observed = false;
        for domain in domains.entries {
            let looked = lookup_stub(&server, &domain.name)
                .and_then(|stub| rpc.call(5, &stub))
                .and_then(|bytes| parse_sid(&bytes));
            let (sid, sid_text) = match looked {
                Ok(value) => value,
                Err(_) => {
                    domain_details.insert(
                        domain.name.clone(),
                        vec![
                            "Advertised domain; SID lookup denied, malformed or interrupted".into(),
                        ],
                    );
                    user_details.insert(
                        domain.name.clone(),
                        vec!["SID lookup unavailable; users not assessed".into()],
                    );
                    group_details.insert(
                        domain.name,
                        vec!["SID lookup unavailable; groups/aliases not assessed".into()],
                    );
                    continue;
                }
            };
            domain_details.insert(
                domain.name.clone(),
                vec![format!("Advertised SID: {sid_text}")],
            );
            if !ids.iter().any(|id| [IDS[1], IDS[2]].contains(id)) {
                continue;
            }
            let mut stub = server.to_vec();
            stub.extend(words(&[0x100]));
            stub.extend(sid);
            let opened = rpc.call(7, &stub).and_then(|bytes| parse_handle(&bytes));
            let handle = match opened {
                Ok(handle) => handle,
                Err(_) => {
                    user_details.insert(
                        domain.name.clone(),
                        vec!["Domain open unavailable; users not assessed".into()],
                    );
                    group_details.insert(
                        domain.name,
                        vec!["Domain open unavailable; groups/aliases not assessed".into()],
                    );
                    continue;
                }
            };
            for (opnum, class, id) in [
                (13, "users", IDS[1]),
                (11, "domain groups", IDS[2]),
                (15, "local aliases", IDS[2]),
            ] {
                if !ids.contains(&id) {
                    continue;
                }
                let key = format!("{} | {class}", domain.name);
                let values=match enumerate(&mut rpc,&handle,opnum,MAX_ENTRIES){Ok(list)=>{if id==IDS[1]{users_observed=true}else{groups_observed=true}let mut values=vec![if list.complete{"Coverage: server reported final page"}else if list.interrupted {"Coverage: enumeration interrupted; earlier validated entries retained"}else{"Coverage: entry/page cap reached; further entries may exist"}.into()];values.extend(list.entries.into_iter().map(|entry|format!("{}\\{} | RID={} | SID={}-{}",domain.name,entry.name,entry.rid,sid_text,entry.rid)));values},Err(_)=>vec!["Coverage: denied, malformed, unsupported or interrupted; class not assessed".into()]};
                if id == IDS[1] {
                    user_details.insert(key, values);
                } else {
                    group_details.insert(key, values);
                }
            }
            close(&mut rpc, &handle);
        }
        if ids.contains(&IDS[0]) {
            result.insert(IDS[0], domain_details);
        }
        let scope = vec![
            if domains.complete {
                "All advertised domains attempted; individual denials recorded"
            } else {
                "Domain/page cap reached; further domains not assessed"
            }
            .into(),
        ];
        if users_observed {
            user_details.insert("Domain scope coverage".into(), scope.clone());
            result.insert(IDS[1], user_details);
        }
        if groups_observed {
            group_details.insert("Domain scope coverage".into(), scope);
            result.insert(IDS[2], group_details);
        }
        Ok(result)
    })();
    close(&mut rpc, &server);
    result
}
#[cfg(test)]
#[path = "native_smb_accounts_tests.rs"]
mod tests;
