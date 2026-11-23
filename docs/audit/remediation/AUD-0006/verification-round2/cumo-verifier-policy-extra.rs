#[test]
fn independent_policy_alias_and_positive_variants() {
 let mut c=web_scanner::Config{deny_paths:vec!["/private".into()],..Default::default()};
 for p in ["//private", "/public/..//private", "/%2570%2572ivate", "/private;anything/child", "/public/%252e%252e/private", "/public/%2F../private", "/private%00", "/private%zz"] { assert!(!super::allows(&c,p),"alias {p}");println!("blocked {p}"); }
 for p in ["/private-other","/public?redirect=/%70rivate","/public/%C3%A7elik"] {assert!(super::allows(&c,p),"positive {p}");println!("allowed {p}");}
 c.allow_paths=vec!["/public".into()];
 assert!(!super::allows(&c,"/public;matrix/../other"));
 assert!(super::allows(&c,"/public/child"));
}
