# Native Go callbacks and opaque PoC boundary

This follow-up supersedes the earlier assumption that all recovered examples would remain an inert catalog. The portable rule interpreter and definitions are implemented in Rust. Source JSON and the files in this directory retain separate provenance; executable rule identifiers use the Cumo namespace. Preserving source metadata is not the same as claiming equivalent execution.

## Seventy supplied Go files

`goby-go-callback-analysis.json` has one record per supplied Go source. The inventory recovers callback bodies without executing Go, respecting quoted/backtick strings, braces and comments. It records separate scan/exploit decisions, original package imports, called functions, callback/source hashes and generator input. Proprietary imports alone are not treated as a reason a behavior cannot be reimplemented.

Thirty Go files do not override the native scan phase; their recovered declarative JSON is therefore the applicable scan program. Thirty-one native scan callbacks consist of one fixed HTTP request and an exact conjunction of status/body predicates. These are translated to typed Rust request/check definitions by `tools/generate_poc_rules.py`, using the generation-time overlay produced by `tools/inventory_go_callbacks.py`. The native requests replace the JSON editor's placeholder request where necessary. A scan that originally tests only body contents does not gain an invented status constraint.

The 31 source-derived Rust fixtures in `src/poc_callback_tests.rs` check the exact method, URI, request-body hash and redirect setting, then require a positive marker/status case and reject a negative body/status case. They never contact a target or execute the original callback. All 31 compiled Rust callback fixture tests passed with `cargo test poc_callback_tests -- --test-threads=1` (0 failures). This establishes offline request/predicate behavior, not a successful PoC against a vulnerable target.

Nine native scan callbacks do not fit that fixed-request translation:

- `Apache Solr Log4j JNDI RCE.go` uses an out-of-band correlation URL and polling service. The supplied source also has a malformed `expJson`, a non-ASCII assignment token and a misspelled callback client identifier. It has no recoverable catalog index.
- `Panabit_Application_Gateway_ajax_top_backstage_RCE.go` and `Panabit_iXCache_ajax_cmd_backstage_RCE.go` perform a login, conditionally propagate `Set-Cookie`, then issue an authenticated command request.
- `Panabit_Panalog_cmdhandle.php_backstage_RCE.go` contains an invalid missing argument in `Header.Store("Cookie", )`; silently inventing the intended cookie would not reproduce the supplied source.
- `ShiziyuCms_wxapp.php_File_update.go` uploads randomized executable content, extracts the returned path using regex/slice operations, then requests that path.
- `Tongda_OA_api.ali.php_RCE.go` builds a randomized/base64 file-write payload and follows multiple conditional requests.
- `WangKang_Next_generation_firewall_router_RCE.go` writes a command result to a web-root file and verifies it through a second request.
- `ZhongYuan_iAudit_get_luser_by_sshport.php_RCE.go` creates a randomized executable path then requests it.
- `showDocGo.go` uploads randomized executable content and derives the verification URL from multiple response captures.

Thirty-nine sources define native exploit callbacks. Seven return the input result without issuing a request or setting success; the originals contain no successful exploit behavior to reproduce in those callbacks. Of the remaining 32, 28 consume runtime parameters (`File`, `Dir`, `Cmd`, or attack options); their results involve raw-body output, parameter escaping, regex capture/replacement, formatting, base64, multiple stages or an out-of-band/reverse-session service. The per-source JSON records exact operations and reasons. The parameter-free D-Link disclosure callback issues a fixed POST and sets success after **any** received response, returning its body: its success/output behavior must not be mislabeled as the more selective scan predicate. Other parameter-free exploit callbacks include randomized uploads or the invalid Panabit source. These phases must remain explicitly unsupported until their parameter/state/output semantics have actual Rust adapters; merely compiling their metadata does not port them.

## One hundred thirteen binary PoC files

`goby-opaque-poc-analysis.json` records every file's size, hash-linked source identity, magic, payload alignment and measured entropy. All 113 begin with `POC ` and have a payload length divisible by 16. Payload entropy ranges from approximately 7.953 to 7.999 bits per byte. This is consistent with encrypted or compressed data, but does not identify the actual format, algorithm or key.

Read-only PE string inspection found symbols named `license.DecryptFileWithMagic`, `license.DecryptWithAES`, `license.AesDecrypt` and `license.XOREncryptDecrypt`, as well as exploit reload helpers. Strings alone do not establish a call graph tying a particular decoder/key to the supplied files. No plaintext rule, decoder specification or successful authorized decode was obtained, and no license mechanism was bypassed. Consequently no equivalent Rust rule can honestly be asserted for these opaque bytes. Their individual status remains unresolved, rather than successful or silently omitted.

## Reproduce source/overlay verification

```sh
python3 cumo/tools/inventory_go_callbacks.py
python3 -m unittest discover -s cumo/tools -p 'test_*inventory*.py' -v
cd cumo
cargo test poc_callback_tests
```

Ten Python source/inventory tests pass. The Python tests verify coverage of all source files, exact callback-vs-placeholder substitution, preservation of a body-only predicate, rejection of dynamic/malformed callbacks, and safe source-boundary parsing. Rust tests validate the compiled programs separately. Original Goby files are read only.
