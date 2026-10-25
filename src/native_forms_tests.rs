// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn static_form_counts_never_retain_field_values_names_actions_or_ids() {
    let html = "<html><form method='post' action='https://private.invalid/?secret=PRIVATE' id='PRIVATE'><input type='hidden' name='csrf_token' value='PRIVATE_TOKEN'><input name='password' value='PRIVATE_PASSWORD'></form><form><input type=hidden name=__RequestVerificationToken value=''></form></html>";
    let row = assess(html).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "info");
    assert!(row.details["Scope and limits"][0].contains("2 closed forms; 1 declared POST"));
    assert!(
        row.details["Scope and limits"][0]
            .contains("2 forms with candidate names; 1 forms with nonempty")
    );
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(
        !serde_json::to_string(&row)
            .unwrap()
            .contains("private.invalid")
    );
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn inert_or_misleading_token_names_never_become_a_protection_verdict() {
    let html = "<!-- <form><input type=hidden name=csrf_token value=FAKE></form> --><script>let x='<form></form>';</script><form method=POST><textarea><form><input type=hidden name=csrf_token value=FAKE></form></textarea><input type=text name=csrf_token value=PRIVATE><input type=hidden name=csrf_token disabled value=PRIVATE><input type=hidden name=_token value=PRIVATE></form>";
    let row = assess(html).unwrap();
    assert!(row.details["Scope and limits"][0].contains("0 forms with candidate names"));
    assert!(row.evidence.contains("Absence is not a CSRF vulnerability"));
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn forms_reject_unclosed_nested_duplicate_detached_foreign_and_override_profiles() {
    for html in [
        "<form>",
        "<form><form></form></form>",
        "<form method=post method=get></form>",
        "<form><input form=other></form>",
        "<form><fieldset disabled><input type=hidden name=csrf_token value=PRIVATE></fieldset></form>",
        "<form><textarea form=other>private</textarea></form>",
        "<form><button formmethod=get></button></form>",
        "<form><input formaction=/other></form>",
        "<template><form></form></template>",
        "<svg><form></form></svg>",
        "<form method=dialog></form>",
        "<form><script>unclosed",
        "<form/><input>",
        "<form><input value='unterminated></form>",
        "<p>No forms</p>",
        "<form></form><input form=elsewhere>",
    ] {
        assert!(assess(html).is_none(), "{html}");
    }
    assert!(assess(&"<form></form>".repeat(33)).is_none());
    assert!(assess(&format!("<form>{}</form>", "<input>".repeat(129))).is_none());
    assert!(assess(&format!("<form>{}</form>", " ".repeat(32768))).is_none());
}
#[test]
fn form_display_limits_and_html_entities_do_not_expose_candidate_values() {
    let html =
        "<form METHOD=post><input TYPE=hidden name='csrf&#95;token' value='&#80;RIVATE'></form>"
            .repeat(20);
    let row = assess(&html).unwrap();
    assert_eq!(row.details["Form summaries"].len(), 16);
    assert!(row.details["Scope and limits"][0].starts_with("20 closed forms"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
}
