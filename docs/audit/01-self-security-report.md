# Phase1 Round10 update — 2026-11-14

[DOĞRULANDI] **Bu tur 3 bulgu bağımsız doğrulamayla kapandı (`verified_closed`):**
- **AUD-0006 (P0, S-01/L-01): PASS.** `/tmp` kopyasında düzeltme geri alındı → `sent_paths=["/","/public","/%70rivate"]`, test satır 94'te kırıldı; gerçek repoda 2/2 geçti; 10 kodlama varyantı post-fix bloklu; `/public` hâlâ taranıyor. Tek merkezi kapı `policy.rs:37-52`, çağrı yerleri delege ediyor.
- **AUD-0010 (P1, S-07/S-03): PASS.** 17 API okuma yolu + 5 HTML şablon varyantı + gerçek PDF metin çıkarma → **0 canary**. V3 mutasyonu rapor ve export redaksiyonunu ayrı ayrı kanıtladı.
- **AUD-0012 (P1, S-07/E-08): PASS.** Yalnız 4 satırlık blok kaldırılınca test `api.rs:3312`'de kırılıyor; 17 yol (header/query varyantları dâhil) temiz; canlı bellek içi anahtar korunuyor.

[DOĞRULANDI] **Yeni bulgu AUD-0014 (P2, S-01/L-01/C-01/C-02):** `deny_paths` bayt-eşit karşılaştırma yapıyordu → `/PRIVATE` hariç tutulan alt ağaca ulaşabiliyordu (harf duyarsız yönlendiren IIS/Windows/proxy hedeflerinde). AUD-0006 doğrulayıcısının işaret ettiği kalan riskten doğdu. Düzeltme **yalnız deny** tarafına ASCII harf katlama ekler; allow semantiği harf duyarlı kalır (erişim genişlemez). RED `case variant of a denied prefix was admitted: /PRIVATE` → GREEN 1/1; policy paketi 3/3. Korumalı yol olduğu için `fix_proposed`, insan onayı bekliyor.

[DOĞRULANDI] **AUD-0012 (P1, S-07/E-08) — workspace API projeksiyonları yapılandırılmış sağlayıcı API anahtarını düz metin döndürüyordu.** AUD-0010 yalnızca HTML/PDF rapor ve `/api/export` sınırlarını redakte ediyordu; GUI'nin veri kaynağı olan `workspace_task_value_page` (`src/api.rs:2602`) tüm `Task` değerini serileştirip yalnızca `http_proxy` alanını maskeliyordu. `GET /api/state`, `GET /api/state?view=workspace` ve `GET /api/tasks/{id}/workspace` mutation token'ı istemez (token yalnızca POST'ta zorunludur, `src/main.rs`), yani sır okuyabilen her yerel istemciye açıktı.

[DOĞRULANDI] RED: `cargo test --bin cumo workspace_state_omits_provider_credentials` → `panicked at src/api.rs:3311: /api/state disclosed the configured provider credential`; `0 passed; 1 failed`. GREEN: aynı test `1 passed`, ilgili 72 API testi `72 passed/0 failed`. Kanıt: `remediation/AUD-0012/{red.txt,green.txt,related-api-tests.log}`, ayrıntı `remediation/AUD-0012/finding.md`. Pozitif kontrol testi `external_service_queries`/`external_service_endpoint` alanlarının projeksiyonda korunduğunu, canlı `workspace` değerinin sırrı hâlâ taşıdığını doğrular (aşırı redaksiyon yok).

[DOĞRULANDI] Düzeltme tek noktada: `workspace_task_value_page` içinde mevcut `advanced::redact_export_secrets` çağrısı. Varyant taraması (`grep -rn "serde_json::to_value(task\|to_value(&task"`): `/api/export` ve `/api/report` zaten redakte; `src/api.rs:1065` yalnızca POST+token'lı `/api/scan/preview` yanıtı (istemcinin kendi gönderdiği gövde); `src/backup.rs` şifreli yedek (kasıtlı); `/api/state?view=summary` `advanced` içermez. Kalan örnek: 0.

[DOĞRULANDI] S-07/S-08/E-08 yeniden değerlendirildi: S-07 artık "workspace projeksiyonu temiz" ölçüsünde iyileşti ancak hâlâ **partial** — proxy userinfo'nun düz metin saklanması, tip düzeyinde `Secret<String>` ayrımının olmaması ve daha önce üretilmiş export dosyalarının geriye dönük temizlenmemesi açık. S-08 kapsamı (tek kullanıcılı loopback çalışma tezgâhı, token'lı mutasyonlar) değişmedi.

[DOĞRULANDI] Bu turda yürütülen diğer Faz 1 kontrolleri (yeniden ölçüm, kod değişikliği yok):
- S-03 CSV formül enjeksiyonu: `csvCell` (`ui/app.js:3460`) `^[\s]*[=+@-]` öneklerini `'` ile etkisizleştirir; tüm dışa aktarımlar (`app.js` assets/remediation, `analysis.js`, `ad.js`, `web-findings.js`) bu tek yardımcıyı kullanır. `node tests/ui_contract.cjs` → `UI contracts passed: … XSS escaping, CSV/report flow` (183 boş/dolu görünüm).
- S-02/S-09 GUI render: `ui/` içinde `iframe`/`srcdoc` yok; hedef kaynaklı gövde, header ve URL'ler `<pre>${esc(...)}</pre>` olarak salt metin gösterilir; `esc` `& < > " '` kaçışlar. `innerHTML` yalnızca `esc`/`attr` üretilmiş şablonlarla besleniyor (Round9 33 gerçek-GUI canary'si bu turda tekrarlanmadı, önceki kanıt geçerli).
- S-11 dosya adı enjeksiyonu: `/screenshots/` adı `web::safe_filename` (yalnız alnum/`-_`, `.png`, workspace'te referanslı olma) ve `/backups/` adı `backup::name_valid` ile doğrulanır; `respond_attachment` sabit/doğrulanmış adlar kullanır.
- S-06 komut enjeksiyonu: `Command::new` çağrılarında hedef kaynaklı değerler argv'ye ayrı argüman olarak geçiyor; `sh -c` yalnızca test fixture'larında. Yeni bir kabuk birleştirmesi bulunmadı.
- S-17 log injection: `task_log::Log` mesajları JSON olarak yayınlanır (CRLF JSON'u bölmez) ve GUI `esc` kullanır; düz metin log dosyası dışa aktarımı yok — bu nedenle CRLF ile satır bölme yüzeyi yok.
- S-12 tedarik zinciri: `Cargo.lock` 12 paket (serde/serde_json + transitif), çalışma zamanı bağımlılığı yok; çevrimdışı politika gereği güncel advisory sorgusu yapılmadı → **blocked**.
- S-13/S-18: workspace kalıcılığı JSON; Docker manifesti yok → **not applicable**.

[DOĞRULANDI] Faz 1 toplam yürütme kanıtı: `cargo test -- --test-threads=1` → **3147 passed / 0 failed / 87 ignored** (`artifacts/round10-20261114/final-suite.log`); `cargo clippy --all-targets -- -D warnings` ve `cargo fmt --check` geçti (`artifacts/round10-20261114/quality.log`); 11 çevrimdışı Node sözleşme betiği geçti, 26 Playwright betiği modül yokluğu nedeniyle **blocked** (`artifacts/round10-20261114/browser-tests.log`).

[DOĞRULANAMADI] Tam S-01 scope matrisi (DNS rebinding, popup/worker/WebRTC, tüm giriş noktaları), tüm ekranlar için canary, WCAG ve dış üçüncü taraf doğrulama hâlâ yok. AUD-0014 bağımsız verifier bekliyor; üç `verified_closed` sonucu **aynı denetim koşusu içindeki taze bağlamlı alt ajanlardan** gelir, dış denetim değildir.

[DOĞRULANDI] **Kalan açık güvenlik bulguları:** P0 AUD-0001 (screenshot WebSocket egress), P0 AUD-0002 (paylaşılan tarayıcı kimlik durumu), P1 AUD-0004 (anonim kanıtta kimlik bilgisi), P1 AUD-0007 (ambient curl config), P1 AUD-0011 (Boolean SQL bağlam, `needs_human`). G1 kapısı bu nedenle hâlâ BAŞARISIZ.

[DOĞRULANDI] **S-16 (güvensiz varsayılanlar / TLS doğrulaması) — politika net ve doğru ayrılmış.**
- **Kimlik bilgisi taşıyan her TLS yolu doğrulama yapıyor:** `auth_attempt.rs` içindeki 8 TLS çağrısının tamamı `wrap_socket(..., true, ...)` kullanıyor. Yani parola/oturum gönderilen hiçbir el sıkışmada sertifika doğrulaması kapatılmıyor. Bu, planın istediği "sessizce kapalı olmasın" kuralının en kritik kısmını karşılar.
- **Doğrulama yalnız kimliksiz keşifte kapalı:** `observe.rs` (smtps/ftps banner) ve `native_http` capture yolu `verify=false` kullanıyor; `observe.rs` başlığı açıkça "Credentials are never sent" diyor. Tarayıcı tarafında kalan `--ignore-certificate-errors` bayrağı artık etkisizdir çünkü Chromium'un http(s) trafiği parent-side broker tarafından karşılanıyor (AUD-0001).
- **Görünürlük:** Sertifika envanteri her satırda `"trust": "Inventory handshake; CA trust not verified"` taşıyor (`src/operations.rs:892`); `tls-cert-expired` kural metni "Inventory does not validate CA trust." içeriyor; README bunu kullanıcıya söylüyor.
- Kalan: `--ignore-certificate-errors` bayrağı koddan kaldırılmadı (artık gereksiz); ölü bayrak ileride yanlışlıkla etkin bir yola bağlanırsa sessiz tolerans geri gelir → roadmap'te kaldırılması önerildi.

[DOĞRULANDI] **S-11 (dosya sistemi / içe aktarma) — içe aktarma yoluyla dosya okuma yok.** `/api/import` gövdesi `serde_json` ile tipli ayrıştırılıyor, sonra sırayla doğrulanıyor: `surface_api::validate_task`, `validate_imported_audit`, `rules::validate` + `validate_selection`, `preview_task_endpoints`, `advanced::validate_report`, `identification::validate_fingerprint`, `auth::validate_report`, `web::valid_page`. Sınırlar: ≤200 görev, ≤65 536 varlık, servis başına ≤65 535 port, `evidence`≤8 192, `notes`≤8 000, bulgu başlığı≤300 / kanıt≤16 000, referans yalnız `http(s)://` ve ≤2 048, CVSS `0..=10` ve sonlu, `history`≤64 ve eylem adı beyaz listede. **İçe aktarılan ekran görüntüsü adları dosyadan okunmuyor** — `screenshot` alanı `take()` ile boşaltılıp `screenshot_error` yazılıyor; görev kimliği yeniden üretiliyor (`task.id=identifier()`), parolalar temizleniyor. Yani proje dosyası üzerinden `../../etc/passwd` okutma yolu yok. İndirme tarafı ayrıca `web::safe_filename` (yalnız alnum/`-_`, `.png`, çalışma alanında referanslı) ve `backup::name_valid` ile korunuyor.

# Phase1 Round9 update — 2026-11-14

[DOĞRULANDI] Round9 persistence supplement: all33 canary datasets now pass actual api::dispatch POST /api/import, real Store save/drop/reopen and GET workspace-state projection; all markers retained,2 tasks/case and active workers0. Re-imported IDs are generated by the product; GUI uses actual resulting IDs. The33 actual reloaded datasets then pass the same real-GUI canary checks with live ordinary/unescaped controls: all33 surfaces reached,0 execution/live nodes/marker requests/writes/external requests. This strengthens the earlier mocked-state-only result; same33 cases, not66 distinct tests. No product/GT/assertion changes.

[DOĞRULANDI] Failed fixture stages retained: non-root anonymous page URL rejected by real endpoint validator; corrected only fixture URL to canonical host:port root. Next GUI harness assumed old task ID, but import regenerates it; corrected only unique imported-task lookup. Neither failure was a product vulnerability RED or source fix. All earlier outputs and test versions preserved in import-attempt1/, import-attempt2/ and mock-only/.

[DOĞRULANAMADI] Selected import/storage/state-to-GUI path established; HTTP server authentication, live scanner/target producers, all screens/helpers/URL/export contexts, WCAG and independent full acceptance remain outside this proof. Documentation-range metadata URLs were never navigated or scanned; all browser traffic fulfilled/blocked in isolated local namespace. Previous statements below that persistence was not executed describe the earlier stage and are superseded by this supplement.

[DOĞRULANDI] S-02 selected real-GUI exercise:11 String fields ×3 finite image/SVG/attribute-break text variants =33 cases, all33 reach intended visible text or input surface;0 canary code execution,0 injected nodes,0 marker GETs,0 API writes,0 external requests. Unescaped owned positive-control page executes the same canary and requests marker; each case uses fresh browser context and retains an ordinary task control. Fields: task name, asset notes, service evidence, fingerprint Product, finding title/description/evidence/recommendation, retained HTTP response prefix, web title and screenshot error. Finding/asset dialogs, fingerprint pane and gallery used; details explicitly expanded. All payloads ASCII<=120 bytes. Root commands/logs/results and screenshot under artifacts/round9-20261114/.

[DOĞRULANDI] First harness run failed because its ordinary task-name control was itself replaced by canary. All33 first cases reached their surfaces and no unsafe markup executed, but this is not a complete pass or product RED. Initial source/results/log preserved in attempt1/. Separate ordinary task added, payload handlers shortened to meet strict task-name cap; every original assert line retained. Final valid script exits0 with all controls active. No production fix, weakened product test or new finding claimed.

[DOĞRULANDI] Separate same-parent source trace documents typed String/import checks, serde/state projection and esc/attr sinks in field-trace/trace.md. Fields differ in provenance: asset notes/task name are operator/import context, not established as direct target-derived data. Screenshot must be absent/null for imported error to survive; import replaces errors on records carrying screenshot names. Retained response prefix model cap256 differs from actual import enforcement; no model validation assumed where not called. Static trace is not runtime import acceptance. Small canaries fit selected checks; actual full import/persistence/scanner roundtrip was not executed.

[DOĞRULANAMADI] Partial S-02 only: no all-screen/all-helper/URL/export/producer enumeration or stored-scanner-to-GUI end-to-end proof, no human WCAG/SUS. Mocked API fixtures exercise actual UI resources; they do not prove a complete valid imported task. Same-parent source trace is not independent external verification. Other audit controls and prior SQL Boolean gap unchanged.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

[DOĞRULANDI] Current aggregate unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No product/user/test/GT/dependency changes, commit/merge/deployment. Selected reading154/1241 original files,1087 unread, per-file reasons in artifacts/round9-20261114/reading-scope.json. Round8 full3126/0/87+dev5 and quality evidence retained for unchanged sources; not rerun this round.


## Previous delivery retained — Round9 supersedes aggregate status

[DOĞRULANDI] Earlier results below are historical.

# Phase1 Round8 verification — 2026-11-13

[DOĞRULANDI] Final executable supplement: capture reviewer rebuilt identical original/current canaries and repeated original after GREEN:4 RED/4 GREEN/4 RED, source-only Chromium overlay disclosed. Curl reviewer also freshly replayed original/current/original with eight collected contexts and live controls. Four same-parent delegated verifier contexts total. These supersede initial capture V1/V3-unperformed and curl historical-only statements; full V1–V9/external/global closure remains incomplete. Original inventory fixture also reproduces disabled-control timeout, not product bypass. See artifacts/round8-20261113/verification-matrix.json and reviewer reports.

[DOĞRULANDI] Capture review verifies current three regressions with live JS/PNG/in-scope cookie/auth positives; exact encoded-path engine replay gives RED→GREEN→implementation-revert RED and4 alias variants. Provider export reviewer gives6 RED/6 GREEN/repeated6 RED plus actual PDF RED1/GREEN1 with ordinary text/live credential positives. No tested bypass; global S-controls remain partial. Earlier stale AUD-0001/0006 verification package “no fix” statements now explicitly historical; finding lifecycles unchanged.

[DOĞRULANDI] Gitleaks3 identical masked alerts (1 synthetic fixture/2 recovered constants requiring triage), no clean secret-scan claim. Semgrep initial4GiB attempt aborts core(exit2); same bounds --jobs1 retry executes3 local rules on981 files,56 unchanged review hints, not comprehensive clean SAST. Fresh advisories/SCA not fetched under no-third-party-network constraint. Prior rejected AUD-0004 separate verifier action not retried; normal authorized standard tests only.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

[DOĞRULANDI] Fresh complete local standard suite:3126 product passed/0 failed/87 ignored, dev5/5; Clippy all-targets -D warnings, fmt and5 browser scripts plus GUI contract pass. Full test command570.971s including compilation; product test runtime421.38s. Focused replays/agent runs overlap these tests and are not summed as unique product tests.

[DOĞRULANDI]10 findings remain P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No lifecycle transition or product/user/test/GT/dependency edit. Selected reading148/1241 original files,1093 unread. Exact commands, environment allowlist, per-finding V1–V9 and limitations: artifacts/round8-20261113/README.md, checks.json and verification-matrix.json. No commit/merge/deployment.


## Previous delivery retained — Round8 supersedes aggregate status

[DOĞRULANDI] Historical results retained below.

# Phase1 Round7 update — 2026-11-13

[DOĞRULANDI] S-04/S-11 actual contracts::preview boundary follow-up:5 valid formats (OpenAPI JSON, GraphQL introspection JSON, GraphQL SDL, WSDL, OpenRPC JSON) each produce1 operation before/after negative cases. Five otherwise valid oversize documents rejected;20 query/template/traversal/noncanonical path cases rejected. Three escaped duplicate-key cases rejected. Three depth129 arrays under ignored extension on otherwise valid format-specific JSON rejected; corresponding shallow extensions still produce1 operation.513-entry ignored array rejected while512-entry control parses. These are caller-specific limits, not assertions about all import/JSON paths.

[DOĞRULANDI] S-09 limited reference boundary: controlled loopback listener receives0 connections during synchronous OpenAPI remote-$ref and WSDL import preview. Both references counted blocked and raw callback URL omitted from returned catalog; OpenAPI valid /owned operation retained. Direct source excerpts show remote/cyclic ref denial (openapi.rs:5–44), WSDL import counting without fetching (services.rs:13–37); GraphQL token/type/literal limits examined. No filesystem-resolver instrumentation or generalized no-network proof; network namespace has loopback only.

[DOĞRULANDI]18 existing m3 contract tests pass, including local API::dispatch preview with store lock held, unchanged workspace, network_requests0/task_createdfalse, passive catalogs until GET discovery selected, scope/robots/budgets, unsupported methods remaining unexecuted, and export/import/reload. Positive peers use owned loopback fixture; temporary files/workspaces cleaned by tests, no real worker or provider started. Different /api/detection/openapi/preview path intentionally accepts already-parsed larger documents in an existing test; the32KiB native-contract limit is not global. No new finding confirmed. S-04/S-09/S-11 remain partial.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

[DOĞRULANDI] Exact control descriptions/statuses/evidence: artifacts/round7-20261113/control-checklist.json. No global control promoted from a passing subset.

[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product fixes plus1 grouped fixture repair), needs_human2, verified_closed0. No new confirmed finding or production/test/GT/dependency edit this round. AUD-0011 remains unimplemented; prior failing SQLite quality gate has not become GREEN. No commit/merge/deployment.

[DOĞRULANDI]147/1241 original files inspected by selected excerpts/metadata,1094 unread with per-file reasons in artifacts/round7-20261113/reading-scope.json. Fresh exact-source copy compiled with audit-only tests appended;21 distinct selected tests pass (18 existing product,3 audit),0 fail/ignored. Earlier3 weaker audit executions not added again. Full3126/0/87+dev5 and quality runs remain historical Round4, not rerun here. Exact commands/child results: artifacts/round7-20261113/checks.json.


## Previous delivery retained — current Round7 record supersedes aggregate status

[DOĞRULANDI] Historical evidence/counts retained below.

# Phase1 Round6 update — 2026-11-13

[DOĞRULANDI] S-04: exact current native_xml/native_json/discovery sources used by offline harness. Small deterministic seed/truncation/insertion/replacement/deletion campaign makes5343 calls (XML1861, JSON1661, sitemap1821), no panic; malformed UTF-8 never accepted in this corpus. Accepted counts382/530/209 are not semantic-correctness scores. Existing live XML/JSON/sitemap positives still parse after campaign. Finite DTD/external-entity declarations, duplicate expanded attributes/escaped JSON keys,17-level nesting,32769-byte metadata and ambiguous sitemap locations rejected where asserted. Normal/full-site DTD/depth checks both exercised. No entity expansion or large resource attack executed.

[DOĞRULANDI] Source reads: native_xml.rs:170/240/286 input/declaration/depth limits and Element::child duplicate rejection; native_json.rs:13/61/75 depth/node/key/byte limits; native_metadata.rs:125–199 strict duplicate JSON with configurable collection/byte budgets; contracts/mod.rs:273–306 dispatches strict API JSON. These are different parsers: native_json16-level/2048-node limits do not describe every JSON path. Full-site XML removes normal byte/node ceilings intentionally; callers and complete full-site resource bounds not proven by this harness.

[DOĞRULANDI]3 copied-source mutants caught with unchanged assertions: XML depth threshold16→17 yields2 failures; native_json duplicate-key guard removed yields2 failures; XML Element::child uniqueness removed yields1 failure in new sitemap check. Valid-input campaign still executes on all mutants. Original sources untouched; this is test-sensitivity evidence, not new product vulnerabilities or a product RED→GREEN fix.

[DOĞRULANDI] Relevant existing HTTP/HTML/chunk/auth parsers reject tested incomplete/ambiguous frames and unsupported content encoding; no decompression bomb run. S-08 real loopback tests3 pass, reject missing token/foreign origin/cross-site/foreign host/ambiguous length/oversized body, with positive same-origin JSON task remaining queued and no active worker. Single-user boundary only; no RBAC/IDOR/full-auth assurance. Remaining regex/parser/caller limits, broad fuzz and filesystem resolution instrumentation unmeasured.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

[DOĞRULANDI] Exact descriptions/statuses/evidence in artifacts/round6-20261113/control-checklist.json. Display groups classify reviewed/failed_needs_human as partial, and not_applicable_* as N/A; no lifecycle promotion.

[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product fixes and1 grouped fixture repair), needs_human2, verified_closed0. AUD-0011 remains unimplemented; previous SQLite quality-gate failure remains unresolved. No new confirmed finding in this selected parser work. No production source/test/dependency/ground-truth changes, commit, merge or deployment.

[DOĞRULANDI] Selected reading144/1241 original files,1097 unread with individual reasons in artifacts/round6-20261113/reading-scope.json. Current bounded tests18 pass/0 fail/0 ignored;3 intentionally defective source copies each produce expected test exit101. Full3126/0/87+dev5 and quality results remain historical Round4, not rerun. All exact commands/child exits: artifacts/round6-20261113/checks.json. No passing subset is full control acceptance.


## Previous delivery retained — current Round6 record supersedes aggregate status

[DOĞRULANDI] Prior evidence and historical counts retained below.

# Phase1 Round5 update — 2026-11-13

[DOĞRULANDI] S-06/S-11 selected follow-up: remote_inventory.rs:104 fixed ssh argv, literal pinned IP, restricted username, -F /dev/null and fixed remote script; WinRM fixed script with JSON stdin. inventory.rs:282 bounded process group/output/time cleanup. backup.rs:24 checks absolute regular secret file/permissions; backup naming, archive limits/rollback examined. Current inventory selector40 pass/1 ignored spans multiple inventory modules (remote3 included); backup2, crypto1, import3 pass. These narrow cases do not establish global injection/filesystem safety. No new confirmed finding in these selected paths; no speculative same-user race reported.

[DOĞRULANDI] Completed execution with reported limits: none.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact descriptions/statuses and evidence paths: artifacts/round5-20261113/control-checklist.json. A selected passing test does not complete a global control.

[DOĞRULANDI] Current total10 findings: P0=3/P1=4/P2=1/P3=2. Eight local tested implementations retained (seven product fixes plus AUD-0009 grouped fixture repair); fix_proposed8, needs_human2 (AUD-0005 provenance and new AUD-0011), verified_closed0, ordinary open0, blocked0. AUD-0011 is unimplemented. Formal release acceptance remains incomplete.

[DOĞRULANDI] This round changes audit records/lab artifacts only. Non-audit dirty-baseline SHA comparison shows0 changed files; no production/test/GT expectation/dependency alteration. Selected reading139/1241 original files;1102 unread, per-file reasons in artifacts/round5-20261113/reading-scope.json. Latest source-bound selected suite48 distinct pass/0 fail/1 ignored; prior full3126/0/87 plus dev5 and quality results are historical Round4, not rerun here. Commands/results: artifacts/round5-20261113/checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Earlier counts/results below are historical; the Round5 record above supersedes aggregate status. Raw evidence is preserved.

# Phase1 Round4 update — 2026-11-13

[DOĞRULANDI] AUD-0010 fixes configured provider API key leakage in actual HTML, JSON and downstream PDF exports. Source replay with valid Options is RED3; product GREEN3; PDF text RED1/GREEN1. S-03/S-07 remain partial overall. CSV10 encoding variants and a real download pass; selected HTTP(S)-only escaped-reference paths were inspected, no additional issue confirmed.

[DOĞRULANDI] Current aggregate9 findings (P0=3/P1=3/P2=1/P3=2), eight tested implementations (seven product + one fixture group),0 verified_closed;135/1241 excerpts inspected. Authoritative control states/commands: artifacts/round4-20261113/control-checklist.json and checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Prior counts/results below are historical; the current round above supersedes aggregate status. Raw previous evidence remains intact.

# Phase1 Round3 update — 2026-11-13

[DOĞRULANDI] No product change or new metric in this phase during Round3; previous bounded evidence retained.

[DOĞRULANDI] Aggregate8 findings (P0=3/P1=2/P2=1/P3=2), seven tested implementations (six product + one fixture repair),0 verified_closed. Current details: PROGRESS.md, findings.json and artifacts/round3-20261113/control-checklist.json.


## Preserved previous delivery — superseded aggregate status

[DOĞRULANDI] Earlier failures/counts below are historical. This round supplies the corrected fixture evidence above; prior raw failures are retained.

# Phase1 follow-up — 2026-11-13

[DOĞRULANDI] AUD-0007 fixed two real probe curl argument-order errors and three adjacent optional constructors. All9 directly constructed curl commands were reviewed for leading --disable; this is not a universal subprocess safety proof. Independent API boundaries were sampled with23 negatives and5 positives, with no new issue confirmed. No real enrichment, official feeds, or scanner worker was contacted.

[DOĞRULANDI] completed with limits: none.

[DOĞRULANDI] open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] blocked: S-12.

[DOĞRULANDI] N/A: S-13, S-18.

[DOĞRULANDI] Current findings7 (P0=3/P1=2/P2=1/P3=1), implemented/tested6, verified_closed0. Read scope132/1241 excerpts/metadata. Full current checklist: artifacts/followup-20261113/control-checklist.json; executed commands: artifacts/followup-20261113/checks.json.


## Historical results retained from the previous delivery

[DOĞRULANDI] Prior statuses and counts below are historical; the current follow-up above supersedes them. Prior raw evidence is retained.

# Phase 1 — current continuation results, 2026-11-13

[DOĞRULANDI] AUD-0001 and AUD-0002 are implemented/tested. Chromium/descendants cannot open Internet sockets; validated intercepted GETs use pinned-IP parent transport with64 requests,8MiB total,2MiB response and15-second broker deadline. Explicit URL mode retains strict scheme/host/port; host-only mode retains same-host multiport contract. BrowserContext reset/disposal works on success and actual output error. WS/WSS/worker/popup/iframe/STUN loopback canaries record0 foreign TCP/UDP with live JS/GET/PNG/auth positives. This demonstrates specified regressions, not universal scope/audit-chain conformance. S-01/S-05/S-15 remain partial pending complete verification.

[DOĞRULANDI] Actual commands/results: [artifacts/continuation-20261112/checks.json](artifacts/continuation-20261112/checks.json). Detailed original evidence and control descriptions retained below.

[DOĞRULANDI] completed execution with limits: none.

[DOĞRULANDI] open / partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] blocked: S-12.

[DOĞRULANDI] not applicable: S-13, S-18.

[DOĞRULANAMADI] Partial controls have not been promoted to full PASS from narrow tests. Current complete disposition list: [artifacts/continuation-20261112/control-checklist.json](artifacts/continuation-20261112/control-checklist.json).

## Historical record — superseded status, retained evidence

[DOĞRULANDI] The text below records earlier work. Current disposition and test results are above; earlier statements of missing fixes/tests are historical.

# Phase 1 — Scanner self security

[DOĞRULANDI] Evaluated the current dirty working tree; previous Phase 0/partial Phase 1 evidence preserved. This is a bounded review, not a complete security certification. Existing 21 grouped test logs in `artifacts/phase1/` are historical evidence from this working tree; the three canaries were rerun in this session. `poc.log` reports three successful reproductions, including two unsafe browser behaviors; successful PoC execution is not a successful security control.

## Controls and limits

- [DOĞRULANDI] S-01, S-05: **failed** screenshot WebSocket boundary (AUD-0001). HTTP image negative control blocked. Discovery's seccomp filter is a different transport (`src/chromium/egress.rs`). DNS rebinding, popup/worker/WebRTC coverage is incomplete.
- [DOĞRULANDI] S-15: **failed** shared screenshot cookie isolation (AUD-0002); remediation follows below. Role-based native session tests already exist, but do not cover this global browser context.
- [DOĞRULANDI] S-02/S-03: sampled escaping/CSV guards in `ui/app.js:3458`, `ui/web-findings.js`, `src/report.rs`; report tests in `phase1/rust-15.log`. No universal all-screen canary guarantee.
- [DOĞRULANDI] S-04: bounded scope/parser inputs and byte caps inspected; no arbitrary regex dependency in Cargo.toml. [DOĞRULANAMADI] full parser fuzz, compression bombs and exhaustive ReDoS analysis; dangerous resource exhaustion inputs were not run.
- [DOĞRULANDI] S-06: subprocess argv boundaries were searched, custom-rule execution is typed (`web_scanner/rules.rs`). [DOĞRULANAMADI] all 360k source lines and optional executors have not been manually traced.
- [DOĞRULANDI] S-07/S-11: proxy userinfo persists plaintext in a mode-0600 snapshot (canary); exports have separate redaction. This is a design observation, not a demonstrated unauthorized-reader exploit. No real secrets were printed. Temporary profiles use 0700. [DOĞRULANAMADI] universal secret absence and filesystem race coverage.
- [DOĞRULANDI] S-08: `http_tests.rs` exercises loopback binding, mutation token/origin, Host and framing boundaries; no multi-user service claim inferred from a local workbench. IDOR/RBAC threat model needs product decision.
- [DOĞRULANDI] S-09: this product is explicitly a local network workbench; private addresses are intentional. Applying a blanket private-IP ban would break authorized product behavior. [DOĞRULANAMADI] per-target consent/audit coverage for every entry point (S-10).
- [DOĞRULANAMADI] S-12: fresh advisory DB/network lookups prohibited; offline SCA availability recorded separately. Lockfile/SBOM exist; absence of CVEs is not claimed.
- [DOĞRULANDI] S-13: workspace persistence is JSON, not relational query construction; SQLi of workspace queries **not applicable**. Vendor SQLite importer is a distinct bounded input surface, not a workspace DB.
- [DOĞRULANDI] S-14: active detector list is compiled; catalog imports cannot add executable code. Optional external Nuclei execution remains a separate authorized-tool boundary.
- [DOĞRULANDI] S-16: screenshot browser includes `--ignore-certificate-errors`; transport visibility/consent needs follow-up. [DOĞRULANAMADI] credentials under a MITM fixture were not tested.
- [DOĞRULANAMADI] S-17: all log sinks/rotations not traced; structured redaction tests exist. See Phase 4.
- [DOĞRULANDI] S-18: no repository Docker deployment manifest inventoried; Docker hardening is **not applicable** to current packaging, not a passing deployment guarantee.

## Current findings and remediation

# AUD-0001 — Screenshot WebSocket egress bypasses HTTP origin interception

- Phase / control IDs: 1 / S-01, S-05, L-01, L-02.
- Priority / confidence: P0 / [DOĞRULANDI].
- Location (current source): `src/chromium.rs:489`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/phase1/poc.log`.
- Code/document evidence (<=10 lines):

```text
        if method == "Fetch.requestPaused" {
            let request_id = message
                .pointer("/params/requestId")
                .and_then(|value| value.as_str())
                .unwrap_or("")
```

[DOĞRULANDI] Description: The screenshot transport allows a page script to open a WebSocket to another loopback host while strict capture-origin mode blocks a normal image to that host.

[DOĞRULANDI] Impact: Untrusted scanned pages can initiate out-of-scope connections from the scanner. Isolated discovery uses a separate egress model and is not proof of screenshot safety.

[DOĞRULANDI] Reproduction:

1. Run python3 docs/audit/artifacts/phase1/run.py compile if needed.
2. Inside a loopback-only network namespace run /tmp/cumo-phase1-canaries phase1_canaries::screenshot_cross_host_websocket --nocapture.
3. Observe websocket_requests=1 and image_requests=0.

[DOĞRULANDI] Root cause: Screenshot Browser::launch_mode(false) uses direct network access and only Fetch.requestPaused origin filtering; WebSocket handshake bypasses that event.

[DOĞRULANDI] Applied fix / unresolved reason: Route screenshot traffic through the existing isolated fetch/fulfillment model or enforce a fail-closed network boundary across all browser targets and protocols. CDP Fetch checks alone are insufficient. Local implementation: not applied; architecture/provenance decision needs human review.

- RED/equivalent proof: `artifacts/phase1/poc.log`.
- GREEN: `not run; no fix applied`.
- Regression: `Retain image negative control and WebSocket canary; add worker/popup/iframe/WebRTC/DNS coverage before replacing capture transport.`.
- Verification: `remediation/AUD-0001/verification.md`.
- Decision: insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: Scope breach remains reachable. Do not treat the benchmark as final or run screenshots on untrusted non-lab targets.
- Effort: L; automation C; implementation attempts 0 (maximum 3).

# AUD-0002 — Process-wide screenshot worker shares browser authentication state

- Phase / control IDs: 1 / S-07, S-15, A-05.
- Priority / confidence: P0 / [DOĞRULANDI].
- Location (current source): `src/chromium.rs:230`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/session-20261112/red.log`.
- Code/document evidence (<=10 lines):

```text
        let (target_id, session) = self.attach("about:blank")?;
        self.allow_local = false;
        let result = self.capture_session(&session, url, &host, output, username, password);
        let _ = self.call(None, "Target.closeTarget", json!({"targetId": target_id}));
        result
```

[DOĞRULANDI] Description: Two loopback services on the same hostname but different ports receive the same host cookie when captured sequentially by the shared browser. Workspace/task isolation is not enforced by cookie origin rules.

[DOĞRULANDI] Impact: Authentication state from one workspace or task can reach another capture service on the same host.

[DOĞRULANDI] Reproduction:

1. Compile audit regression wrapper with session run.py compile.
2. Run session run.py red inside the authorized loopback namespace.
3. Expected no leak assertion fails with exit 101 and workspace_a_cookie_received_by_b=true.

[DOĞRULANDI] Root cause: A process-wide screenshot browser creates targets in its persistent default context. Closing a target does not clear that context cookies/storage/auth cache.

[DOĞRULANDI] Applied fix / unresolved reason: Create and dispose a fresh incognito BrowserContext for every capture, including error paths; never fall back to the default context. Local implementation: applied and executed RED/GREEN.

- RED/equivalent proof: `remediation/AUD-0002/red.txt`.
- GREEN: `remediation/AUD-0002/green.txt`.
- Regression: `src/chromium/capture_tests.rs::screenshot_shared_browser_retains_cookie_between_distinct_origins`.
- Verification: `remediation/AUD-0002/verification.md`.
- Decision: başarılı (yerel düzeltme testleri); insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: Await GREEN, bypass variants and quality gates. AUD-0001 is a separate unresolved scope issue.
- Effort: S; automation C; implementation attempts 1 (maximum 3).

[DOĞRULANDI] AUD-0002 local RED/GREEN and bounded independent same-parent variants pass; no verified closure. Fresh direct-product full run3113 pass/1 missing-peer failure/87 ignored, then exact failed fixture test1/1 passes; current distinct active product tests3114 observed passing across runs. This is not one all-green full run. Source preservation/commands/final caveats in Phase9 and ledger.
