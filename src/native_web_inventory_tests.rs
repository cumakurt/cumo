// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn tracking_identifiers_have_bounded_typed_shapes_and_never_trigger_third_party_requests() {
    let rows = html(
        "selected.invalid",
        443,
        "https",
        "<html><script>gtag('config','G-ABC123DEF4'); ga('create','UA-123456-1');</script><div>pub-1234567890123456</div></html>",
    );
    let row = rows
        .iter()
        .find(|r| r.id == "native-http-affiliate-identifiers")
        .unwrap();
    assert_eq!(row.details["Identifier-shaped advertisements"].len(), 3);
    assert!(crate::protocol_checks::validate(&rows));
    for body in [
        "<p>xUA-123456-1 pub-123 G-short G-ABCD-private UA-PRIVATE-1</p>",
        "<p>nothing</p>",
    ] {
        assert!(tracking(body).is_none());
    }
}
#[test]
fn email_and_ip_candidates_are_counted_without_retaining_personal_values_or_raw_text() {
    let row=grep("<p>one@example.test 192.0.2.55 [2001:db8::1]</p><script>private@example.test 198.51.100.77</script><!-- hidden@example.test --><a href='mailto:attribute@example.test'>Contact</a>").unwrap();
    assert!(
        row.details["Redacted candidate counts"][0]
            .starts_with("1 distinct email-shaped candidates; 2 distinct IP-literal candidates")
    );
    let encoded = serde_json::to_string(&row).unwrap();
    for hidden in [
        "one@example.test",
        "192.0.2.55",
        "private@example.test",
        "hidden@example.test",
        "attribute@example.test",
    ] {
        assert!(!encoded.contains(hidden));
    }
}
#[test]
fn wordpress_components_use_actual_same_origin_attributes_and_ignore_comments_raw_text_and_foreign_links()
 {
    let row=wordpress("selected.invalid",443,"https",r#"<html><script src="/site/wp-content/plugins/sample-plugin/public.js?ver=SECRET"></script><link href="https://selected.invalid/site/wp-content/themes/sample-theme/style.css"><!--<script src='/wp-content/plugins/fake/x'></script>--><script>const fake="/wp-content/plugins/inert/x";</script><img src="https://foreign.invalid/wp-content/plugins/foreign/x"><a href='/wp-content/plugins/%2e%2e/private'>x</a></html>"#).unwrap();
    assert_eq!(row.details["Plugin path advertisements"], ["sample-plugin"]);
    assert_eq!(row.details["Theme path advertisements"], ["sample-theme"]);
    let encoded = serde_json::to_string(&row).unwrap();
    for hidden in ["SECRET", "fake", "inert", "foreign.invalid", "private"] {
        assert!(!encoded.contains(hidden));
    }
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn unsupported_browser_contexts_never_create_complete_component_inventory() {
    for body in [
        "<base href='https://foreign.invalid'><script src='/wp-content/plugins/a/x'></script>",
        "<template><a href='/wp-content/plugins/a/x'>x</a></template>",
        "<svg><script src='/wp-content/plugins/a/x'></script></svg>",
        "<script src='/wp-content/plugins/a/x'>unclosed",
    ] {
        assert!(wordpress("selected.invalid", 443, "https", body).is_none());
    }
}
