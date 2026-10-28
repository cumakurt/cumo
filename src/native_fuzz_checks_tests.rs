use super::{dns_fuzz_reply_accepted, form_fuzz_error, phpself_xss_reflected};

#[test]
fn fuzz_classifiers() {
    assert!(form_fuzz_error(500, b""));
    assert!(phpself_xss_reflected(
        b"cumo_phpself_xss",
        "cumo_phpself_xss"
    ));
    assert!(dns_fuzz_reply_accepted(&[
        0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0
    ]));
}
