// SPDX-License-Identifier: AGPL-3.0-only
//! Exact interface-document advertisements from the existing selected HTML only.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
pub fn assess(path: &str, html: &str) -> Option<ResultRow> {
    if path.split('?').next()? != "/" {
        return None;
    }
    let (_, headings) = crate::native_html::text_metadata(html)?;
    if headings
        .iter()
        .filter(|s| s.as_str() == "Python: OVSAgentServer Document")
        .count()
        != 1
    {
        return None;
    }
    Some(ResultRow{id:"native-http-ovs-agent-document".into(),title:"OVS agent interface-document advertisement".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Exact advertised interface document".into(),vec!["Python: OVSAgentServer Document".into()])]),evidence:"One exact visible heading/title from the existing complete bounded selected root HTML advertises an OVSAgentServer interface document. Comments, script text and unrelated body contents are excluded. Documentation can be copied or proxied; no installed agent, Oracle VM version, OS, authorization policy or CVE is established. No additional GET, XML-RPC method, login, job, virtual machine or management action is performed".into(),..Default::default()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_visible_interface_advertisement_is_bounded_and_not_a_release_inference() {
        let row=assess("/","<html><title>Python: OVSAgentServer Document</title><body>private configuration</body></html>").unwrap();
        assert_eq!(row.status, "observed");
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("private configuration")
        );
        assert!(crate::protocol_checks::validate(&[row]));
        for body in [
            "<script>Python: OVSAgentServer Document</script>",
            "<!--<title>Python: OVSAgentServer Document</title>-->",
            "<title>Python: Other Document</title>",
            "<title>Python: OVSAgentServer Document</title><h1>Python: OVSAgentServer Document</h1>",
        ] {
            assert!(assess("/", body).is_none());
        }
        assert!(assess("/other", "<title>Python: OVSAgentServer Document</title>").is_none());
    }
}
