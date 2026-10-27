// SPDX-License-Identifier: AGPL-3.0-only
//! Selected SQL Server endpoint metadata from PRELOGIN only.
use crate::{
    native_mssql_ntlm as tds,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut details = BTreeMap::new();
    let mut observed = false;
    let result = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&tds::frame(0x12, tds::PRELOGIN))?;
        let (mut metadata, _) = tds::prelogin(&tds::read(&mut session)?)?;
        let version = metadata
            .remove("Pre-login version advertisement")
            .and_then(|values| values.into_iter().next())
            .ok_or(Error::InvalidResponse)?
            .replace("; sub-build ", ".");
        metadata.remove("NTLM assessment");
        details.extend(metadata);
        details.insert("Version advertisement".into(), vec![version.clone()]);
        details.insert(
            "Release mapping".into(),
            vec![crate::native_sql_browser::release(&version)],
        );
        details.insert(
            "Selected endpoint".into(),
            vec![format!(
                "TCP port {}; no advertised endpoint followed",
                endpoint.address.port()
            )],
        );
        observed = true;
        Ok::<(), Error>(())
    })();
    if let Err(error) = result {
        details.insert(
            "Assessment".into(),
            vec![format!("Not assessed: {}", error.reason())],
        );
    }
    ResultRow {id:"native-mssql-instance-inventory".into(),title:"SQL Server selected instance release inventory".into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"One fixed TDS PRELOGIN on the pinned selected TCP endpoint, preserving any already selected outer TLS. Complete bounded packet assembly and unique nonoverlapping prelogin options are required. All four server VERSION components, encryption response and conservative product/service-pack mapping are retained as advertisements. A TLS-required response is metadata only and causes no login or plaintext fallback. No LOGIN7, NTLM, credentials, SQL batch/RPC, instance guessing, UDP browser query, named-pipe access or returned endpoint connection. Installed updates and service-pack applicability remain unverified. Separately selected SQL Browser observations may add server/instance/cluster/transport advertisements".into(),
        recommendation:"Verify instance identity, installed updates and encryption policy using authorized server inventory".into()}
}
#[cfg(test)]
#[path = "native_mssql_info_tests.rs"]
mod tests;
