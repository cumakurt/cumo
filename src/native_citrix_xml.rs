// SPDX-License-Identifier: AGPL-3.0-only
//! Selected legacy XML broker metadata; no tickets, address requests or sessions.
use crate::{
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::{BTreeMap, BTreeSet};
pub const APPS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\"><NFuseProtocol version=\"5.0\"><RequestAppData><Scope traverse=\"onelevel\"/><ServerType>all</ServerType><ClientType>ica30</ClientType><DesiredDetails>defaults</DesiredDetails></RequestAppData></NFuseProtocol>";
pub const SERVERS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\"><NFuseProtocol version=\"1.1\"><RequestServerData><ServerType>all</ServerType><ClientType>all</ClientType></RequestServerData></NFuseProtocol>";
pub fn selected(path: &str) -> bool {
    !path.contains('?') && path.eq_ignore_ascii_case("/scripts/wpnbr.dll")
}
pub fn unavailable(apps: bool) -> ResultRow {
    ResultRow{id:if apps{"native-citrix-apps-xml"}else{"native-citrix-servers-xml"}.into(),title:if apps{"Selected XML broker application advertisements"}else{"Selected XML broker server advertisements"}.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported selected XML broker metadata response; names, authentication and effective application/server access remain unassessed".into(),..Default::default()}
}
fn clean(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > 32768 {
        return None;
    }
    let body = std::str::from_utf8(bytes).ok()?;
    let Some(start) = body.find("<!DOCTYPE") else {
        return Some(bytes.to_vec());
    };
    // Permit only the protocol's exact inert external declaration; never resolve it.
    let prefix = body[..start].trim();
    if !prefix.is_empty() {
        let declaration = prefix.strip_prefix("<?xml ")?;
        if !declaration.ends_with("?>") || declaration[..declaration.len() - 2].contains(['<', '>'])
        {
            return None;
        }
    }
    let end = body[start..].find('>')? + start + 1;
    if ![
        "<!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\">",
        "<!DOCTYPE NFuseProtocol SYSTEM 'NFuse.dtd'>",
    ]
    .contains(&&body[start..end])
    {
        return None;
    }
    let mut out = body.as_bytes()[..start].to_vec();
    out.extend(&body.as_bytes()[end..]);
    Some(out)
}
fn collect(node: &Element, apps: bool, names: &mut BTreeSet<String>) -> Option<()> {
    if !node.uri.is_empty() || node.name.contains("Error") {
        return None;
    }
    if (apps && node.name == "AppData") || (!apps && node.name == "ServerName") {
        let value = if apps {
            node.child("", "FName")?.scalar()?
        } else {
            node.scalar()?
        };
        if value.is_empty()
            || value.len() > 160
            || value.chars().any(char::is_control)
            || !names.insert(value.into())
            || names.len() > 128
        {
            return None;
        }
        return Some(());
    }
    for child in &node.children {
        collect(child, apps, names)?;
    }
    Some(())
}
pub fn assess(apps: bool, status: u16, mime: Option<&str>, bytes: &[u8]) -> ResultRow {
    let mut result = unavailable(apps);
    let parsed = (|| {
        if status != 200
            || !mime.is_some_and(|m| {
                matches!(
                    m.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "text/xml" | "application/xml"
                )
            })
        {
            return None;
        }
        let cleaned = clean(bytes)?;
        let root = native_xml::parse(&cleaned)?;
        if !root.uri.is_empty()
            || root.name != "NFuseProtocol"
            || root.children.len() != 1
            || !root.text.trim().is_empty()
        {
            return None;
        }
        let response = root.child(
            "",
            if apps {
                "ResponseAppData"
            } else {
                "ResponseServerData"
            },
        )?;
        let mut names = BTreeSet::new();
        collect(response, apps, &mut names)?;
        Some(names)
    })();
    if let Some(names) = parsed {
        result.status = "observed".into();
        result.details = BTreeMap::from([
            (
                "Returned name advertisements".into(),
                names.iter().take(16).cloned().collect(),
            ),
            (
                "Coverage".into(),
                vec![format!(
                    "{} returned unique names; first 16 displayed; selected response only, not a complete farm inventory",
                    names.len()
                )],
            ),
        ]);
        result.evidence="A fixed metadata-only XML request targets an explicitly selected broker URI, without credentials. Complete bounded namespace-correct XML and unique bounded name values are required; the single exact NFuse.dtd declaration is discarded without retrieval or entity expansion. App details, addresses, tickets, credentials and unrequested data are discarded. Returned advertisements never become targets or sessions. No RequestAddress, launch, ticket, login, trust, effective-access, installed-release or vulnerability conclusion follows".into();
    }
    result
}
#[cfg(test)]
#[path = "native_citrix_xml_tests.rs"]
mod tests;
