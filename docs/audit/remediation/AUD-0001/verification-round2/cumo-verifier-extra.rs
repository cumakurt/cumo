#[test]
fn independent_broker_variants_preserve_readonly_and_header_boundaries() {
    let outside = Lab::new("127.0.0.1", "FOREIGN".into(), "");
    let port = outside.address.port();
    let target = Lab::new("127.0.0.1", format!(r#"<title>LIVE</title>
<img src='//127.0.0.1:{port}/scheme-relative'>
<img src='http://2130706433:{port}/integer-ip'>
<img src='http://127.1:{port}/short-ip'>
<script>
fetch('/headers', {{headers: {{'X-Audit-Untrusted':'strip-me','Authorization':'Custom CANARY'}}}});
fetch('/post',{{method:'POST',body:'CANARY'}});
document.title='INDEPENDENT_JS_LIVE';
</script>"#), "Set-Cookie: independent_cookie=CANARY; Path=/; HttpOnly\r\n");
    let mut browser=Browser::launch().unwrap();browser.set_strict_capture_origin(true);
    let output=std::env::temp_dir().join(crate::operations::id("independent-variants")).with_extension("png");
    let (title,error)=browser.capture(&target.url(), &output,Some("VERIFIER"),Some("CANARY")).unwrap();
    assert!(error.is_none(),"{error:?}");assert_eq!(title,"INDEPENDENT_JS_LIVE");
    let seen=target.seen(); let headers=seen.iter().find(|x|x.starts_with("GET /headers ")).expect("fetch must execute");
    assert!(headers.contains("independent_cookie=CANARY"));
    assert!(!headers.to_ascii_lowercase().contains("x-audit-untrusted"));
    assert!(!headers.contains("Custom CANARY"));
    assert!(headers.contains(&crate::digest::base64_encode(b"VERIFIER:CANARY")));
    assert!(headers.contains(&format!("Host: 127.0.0.1:{}",target.address.port())));
    assert!(!seen.iter().any(|x|x.contains(" /post ")));
    assert!(outside.seen().is_empty(),"{:?}",outside.seen());
    println!("strict scheme-relative/integer-IP/short-IP foreign ports blocked; same-origin GET+cookie+Basic live; POST and arbitrary header blocked");
    let _=fs::remove_file(output);
}
