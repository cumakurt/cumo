#![allow(dead_code)]
#[path="/depo/cuma/projelerim/cumo/src/digest.rs"] mod digest;
mod operations {pub fn hash(b:&[u8])->String {crate::digest::sha256(b).iter().map(|b|format!("{b:02x}")).collect()}}
mod native_http {pub struct WorkflowResponse {pub request_wire:Vec<u8>,pub response_wire:Vec<u8>,pub headers:std::collections::BTreeMap<String,String>,pub body:Vec<u8>,pub status:u16}}
mod web_scanner {
 #[derive(Default)] pub struct Report {pub exchanges:Vec<http_evidence::Exchange>,pub session:Option<()>,pub limitations:Vec<String>}
 pub fn limit(r:&mut Report,n:&str){r.limitations.push(n.into());}
 #[path="/depo/cuma/projelerim/cumo/src/web_scanner/sensitive_evidence.rs"] pub mod sensitive_evidence;
 pub mod scope {pub fn location(p:&str)->String {p.split('?').next().unwrap_or("/").into()}}
 #[path="/depo/cuma/projelerim/cumo/src/web_scanner/http_evidence.rs"] pub mod http_evidence;

 pub fn check(){
 let cases=[
 ("json_mixed_case",r#"{"PaSsWoRd":"V4_CANARY_JSON","visible":"ordinary evidence"}"#),
 ("form_multiple", "visible=ordinary evidence&client_secret=V4_CANARY_FORM&tail=ok"),
 ("plaintext_arrow", "visible: ordinary evidence\napi_key => V4_CANARY_ARROW"),
 ("json_quoted_comma",r#"{"password":"prefix,V4_CANARY_COMMA","visible":"ordinary evidence"}"#),
 ("json_escaped_quote",r#"{"password":"prefix\"V4_CANARY_ESCAPE","visible":"ordinary evidence"}"#),
 ("json_escaped_key",r#"{"pass\u0077ord":"V4_CANARY_KEY","visible":"ordinary evidence"}"#),
 ("form_encoded_key", "visible=ordinary evidence&%70assword=V4_CANARY_PERCENT"),
 ];
 let mut leaks=0;
 for (name,body) in cases {
 let mut report=Report::default();
 let response=crate::native_http::WorkflowResponse{request_wire:format!("POST / HTTP/1.1\r\nContent-Type: application/json\r\nX-Debug: PaSsWoRd = V4_HEADER_CANARY\r\n\r\n{body}").into_bytes(),response_wire:format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Debug: PaSsWoRd = V4_HEADER_CANARY\r\n\r\n{body}").into_bytes(),headers:std::collections::BTreeMap::from([("content-type".into(),"application/json".into())]),body:body.as_bytes().to_vec(),status:200};
 http_evidence::record(&mut report,"/",&response);
 assert_eq!(report.exchanges.len(),1);
 let e=&report.exchanges[0];
 assert!(e.request.contains("ordinary evidence"));assert!(e.response_body.contains("ordinary evidence"));
 assert_eq!(e.request_sha256,crate::operations::hash(&response.request_wire));assert_eq!(e.response_sha256,crate::operations::hash(&response.response_wire));
 http_evidence::validate(&report.exchanges).unwrap();
 let request_leak=e.request.contains("V4_CANARY_");let response_leak=e.response_body.contains("V4_CANARY_");let header_leak=e.response_headers.contains("V4_HEADER_CANARY");
 println!("case={name} request_leak={request_leak} response_leak={response_leak} generic_header_leak={header_leak} ordinary_evidence=true hashes_match=true validates=true");
 if request_leak||response_leak||header_leak {leaks+=1;}
 }
 assert_eq!(leaks,0,"credential assignments persist in wire evidence");
 }
}
fn main(){web_scanner::check();}
