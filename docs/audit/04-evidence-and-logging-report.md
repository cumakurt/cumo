# Phase4 Round10 update — 2026-11-14

[DOĞRULANDI] **E-08 (maskeleme politikası) bu turda gerçek bir kanal ile iyileşti:** AUD-0012 kapsamında sağlayıcı API anahtarı workspace projeksiyonlarından (`/api/state`, `?view=workspace`, `/api/tasks/{id}/workspace`) çıkarıldı. Maskeleme artık üç sınırda tutarlı: HTML/PDF rapor, `/api/export` JSON ve workspace okuma yolları. Kanıt: `remediation/AUD-0012/`.

[DOĞRULANDI] Sır tutarlılığı yeniden denetlendi (kod okuma):
- `audit.passwords` → `#[serde(skip_serializing)]` (`src/auth.rs:52`), görev kabulünde doldurulur, kalıcı görevde boş (`src/model.rs:1198-1204` doğrular).
- `http_proxy` userinfo → `net_policy::redact_http_proxy` (state, export, task projection).
- `operations::public()` webhook URL'sini boşaltıp `configured` bayrağı veriyor (`src/operations.rs:324-333`).
- HTTP kanıtı: `http_evidence::redacted_head` `authorization`/`cookie`/`token`/`api-key`/`secret` başlıklarını ve URL query'sini `[redacted]` yapar; authenticated iken gövde hiç saklanmaz (`src/web_scanner/http_evidence.rs:32-140`).
- `sensitive_evidence` 12 hassas anahtar parçası ile gövde redaksiyonu.
- `advanced::Options::external_service_api_key` artık tüm operatör-görünür sınırlarda boş.
Kalan sır yüzeyi: proxy userinfo'nun **disk üzerinde düz metin** olması (0600 dosya; tasarım kararı, açık), tip düzeyinde `Secret<String>` yok.

[DOĞRULANDI] **E-07 / ET-05 / ET-06 (audit log hash zinciri) — primitive eklendi, bağlama yok.** `src/audit_chain.rs` (9 test) kanonik uzunluk-önekli kodlama, `sha256(previous‖payload)` bağlama, doğrulama, `out_of_scope` sorgusu ve JSONL kodek sunuyor; düzenleme, tek-hash yeniden hesaplama, silme ve sıra değiştirme **dördü de yakalanıyor**. Python doğrulayıcı aynı formata bağlandı ve dört fixture ile test edildi (`artifacts/round10-20261114/audit-chain-tool.log`). **Ancak hiçbir istek yolu zincire yazmıyor**, bu yüzden uçtan uca yetenek hâlâ yok. Kalan iş: karar noktasını tipli hale getirmek, sink + dış çapa kararı, fail-closed append. Bulgu: AUD-0018 (`needs_human`, seviye C).

[DOĞRULANDI] Bu nedenle "scope dışı istek = 0" iddiası hâlâ **yalnız koşu-bazlı fixture dinleyicileriyle** kanıtlanıyor; kalıcı ve değiştirilemez bir kayıt yok. `grep -rn "request_log\|audit_log\|egress_log\|hash_chain" src` → 0 sonuç. Bu nedenle "scope dışı istek = 0" iddiası yalnızca kapsam-bazlı fixture'larla (istenen yolların dinleyicide görülmesi) kanıtlanabiliyor, zincir doğrulaması ile değil. Durum: **blocked / açık** (P2, mimari iş).

[DOĞRULANDI] **E-11 (CVSS vektörü):** `Finding` yalnız `cvss_score: Option<f32>` taşıyor (`src/model.rs:319`); vektör ve gerekçe alanı yok. CVE bulgularında skor NVD'den geliyor (`vuln_intel.rs:1151`). Durum: **partial**.

[DOĞRULANDI] **E-12 (önem ≠ güven):** ikisi ayrı alan (`severity`, `confidence`) ve GUI'de ayrı rozet; `confidenceMeter` ile gösterim var. Durum: **karşılandı** (bu iki eksen için).

[DOĞRULANDI] **E-16/E-17 (FP gerekçesi ve suppression):** bulgu durumları `open/reviewed/accepted/resolved/not_applicable` + `history`; serbest metin gerekçe alanı ve süreli suppression kuralı **yok**. Durum: **partial** (P2).

[DOĞRULANDI] **ET-04 (loglarda sır taraması):** bu turda grep-tabanlı hedefli kontrol yapıldı; `src/` içinde `println!`/`eprintln!` yalnız başlatma/hata yollarında ve testlerde; hedef kaynaklı değer basan yeni bir nokta bulunmadı. Tam gitleaks koşusu çevrimdışı politikası gereği yapılmadı → **blocked**.

[DOĞRULANDI] **ET-07 (CRLF log injection):** görev logları JSON alanı olarak taşınıyor (`task_log::reply`), GUI `esc` ile basıyor; düz metin log dosyası yok → satır bölünmesi yüzeyi yok.

[DOĞRULANDI] **ET-02 (50 MB yanıt):** `http_evidence` `MAX_TOTAL = 1 MiB`, `MAX_PART = 16 KiB`, kırpma `truncated` bayrağıyla işaretli; 4 test bunu doğruluyor (paket içinde geçti). Durum: **karşılandı** (kanıt katmanı sınırı için).

[DOĞRULANAMADI] E-01/E-02 (tek tık replay + oturum yönetimi), E-03 (5 koşu kararlılığı), E-04 (başka makinede kanıt paketi), ET-01 (kanıt silinince Confirmed düşürmesi), ET-08 (oturum ortasında sona erme → yanlış bulgu yok), ET-09 (paket taşınabilirliği) bu turda çalıştırılmadı; önceki `blocked` durumları geçerli.

[DOĞRULANDI] **S-03 / 9.9 — rapor ve PDF enjeksiyonu yeniden denetlendi (kanıtlı negatifler):**
- HTML raporunda isimli `format!` argümanları tarandı (`src/report.rs`): 18 "escape edilmemiş" görünen atama incelendi; hepsi **sayısal** (`port`, `checked`, `total`, `attempts`), **sabit enum çıktısı** (`severity_class`, `on_off` → "on"/"off") veya **hex hash**. Hedef kaynaklı hiçbir metin `esc()` atlanarak yazılmıyor. `href` üretimleri ya sabit `#anchor` ya `esc(url)` ve referanslar `http(s)://` ile filtreleniyor (javascript: yok).
- **Rapor logosu (`report_logo_png_base64`) HTML attribute enjeksiyonuna kapalı:** `net_policy::validate_report_branding` yalnız `[A-Za-z0-9+/=\n\r]` kabul ediyor, base64'ü çözüyor, `\x89PNG\r\n\x1a\n` imzasını ve 90 KiB sınırını doğruluyor; `validate_persisted_settings` üzerinden **import yolunda da** çalışıyor. Yani içe aktarılmış bir proje dosyası `" onerror="` taşıyamaz. [DOĞRULANDI]
- **CSV formül enjeksiyonu:** tek `csvCell` yardımcısı `^[\s]*[=+@-]` (boşluk/tab/CR dahil) önekini `'` ile nötrler; 4 dışa aktarım noktası aynı yardımcıyı kullanır; `node tests/ui_contract.cjs` bunu doğrular (`csvCell("=SUM(A1:A3)")`, `csvCell("  +cmd")`).
- **İndirme adları:** `respond_attachment` sabit rapor adları ve `backup::name_valid` ile doğrulanmış yedek adı kullanıyor; CRLF enjeksiyonu yok.
- **PDF:** aynı escape edilmiş HTML `Page.setDocumentContent` ile basılıyor; sayfa içi `file://` referansı enjekte edilemiyor (tüm veri escape'li, görseller `data:` URI). [VARSAYIM] PDF baskısı sırasında `allow_local=true` olduğu için enjekte edilebilir bir `file://` referansı olsaydı Chromium onu okuyabilirdi — savunma tek katmanlı (escape). Sıkılaştırma önerisi roadmap'te.

# Phase4 Round10 update — 2026-11-16 (redactor architecture)

[DOĞRULANDI] **E-08 maskeleme mimarisi dört doğrulama turu sonunda yeniden tasarlandı.** Önceki yaklaşım "anahtar parçasını ham baytlarda ara" idi; her tur yeni bir kaçan sınıf üretti (`şifre=`, bileşik anahtarlar, `Basic dXNlcjpwYXNz`, satır içi PEM). Yeni yaklaşım **atama-deseni taraması**:

| Katman | Davranış |
|---|---|
| `redact_pem_blocks` | `-----BEGIN … PRIVATE KEY-----` bloğu, çevre nesir korunarak maskelenir; kapanmamış blok metin sonuna kadar |
| `redact_assignments` | `key <sep> value` şeklini tarar, **tüm anahtar token'ını** çıkarır, `key_names_credential` ile karar verir |
| `key_segments` | `_`, `-`, `.`, boşluk ve camelCase sınırlarını normalize eder; büyük-harf dizileri (`PASSWORD`) tek segment kalır |
| `key_names_credential` | segment/joined eşleşmesi + `META_SUFFIXES` istisnası (`password_policy`, `token_count` gibi meta alanlar maskelenmez) |
| `starts_key_token` | kelime sınırı: `shipping` içindeki `pin` eşleşmez; camelCase ve `-`/`_` sınır sayılır |
| değer kuralı | eşleşen kredensiyel anahtar + **tek token** = atama, şekli ne olursa olsun maskelenir; çok-token nesirde yalnız ilk token |
| auth şeması | `Bearer/Basic/Digest/Negotiate/Token/NTLM` + base64-biçimli token maskelenir; `Basic realm="example"` gibi challenge parametreleri korunur |

[DOĞRULANDI] **Sınır artık ölçülü, varsayılmıyor.** `src/web_scanner/sensitive_evidence_sweep_tests.rs` (7 test):

| Ölçüm | Başlangıç | Sonuç |
|---|---|---|
| 87 kredensiyel anahtar × 3 ayırıcı × 6 değer = **1566 kombinasyon** | 606 sızıntı | **0** |
| 21 sıradan anahtar × 2 ayırıcı × 4 değer | 56 kanıt bozulması | **0** |
| `sensitive_evidence` grubu | — | **23/0** |

[DOĞRULANDI] **Sınır kodda beyan edilir:** `KNOWN_UNCOVERED` (6 kayıt: etiketsiz yüksek-entropi sır, base64 JSON gövdesi, anahtarsız çıplak değer, keyfi PII, Türkçe dışı yerelleştirilmiş anahtarlar) ve `KNOWN_OVER_REDACTED` (1 kayıt: `secret_santa` — `secret` içeren uydurma ad). Her ikisi de testle sabitlendi; liste sessizce kayamaz.

[DOĞRULANDI] **Kapanan belgelenmiş sınır:** `pass: letmein` (rakamsız tek kelime) artık maskeleniyor — tek-token kuralı sayesinde.

[DOĞRULANAMADI] Hâlâ açık: mevcut kalıcı kayıtların geriye dönük temizliği, keyfi PII sınıflandırması, ve dış doğrulama (dördüncü/beşinci tur). Bu turda **sınıf avı yerine sınır ölçümü** yapıldı.

# Phase4 Round9 update — 2026-11-14

[DOĞRULANDI] Round9 persistence supplement: all33 canary datasets now pass actual api::dispatch POST /api/import, real Store save/drop/reopen and GET workspace-state projection; all markers retained,2 tasks/case and active workers0. Re-imported IDs are generated by the product; GUI uses actual resulting IDs. The33 actual reloaded datasets then pass the same real-GUI canary checks with live ordinary/unescaped controls: all33 surfaces reached,0 execution/live nodes/marker requests/writes/external requests. This strengthens the earlier mocked-state-only result; same33 cases, not66 distinct tests. No product/GT/assertion changes.

[DOĞRULANDI] Failed fixture stages retained: non-root anonymous page URL rejected by real endpoint validator; corrected only fixture URL to canonical host:port root. Next GUI harness assumed old task ID, but import regenerates it; corrected only unique imported-task lookup. Neither failure was a product vulnerability RED or source fix. All earlier outputs and test versions preserved in import-attempt1/, import-attempt2/ and mock-only/.

[DOĞRULANAMADI] Selected import/storage/state-to-GUI path established; HTTP server authentication, live scanner/target producers, all screens/helpers/URL/export contexts, WCAG and independent full acceptance remain outside this proof. Documentation-range metadata URLs were never navigated or scanned; all browser traffic fulfilled/blocked in isolated local namespace. Previous statements below that persistence was not executed describe the earlier stage and are superseded by this supplement.

[DOĞRULANDI] No new execution in this phase during Round9; earlier evidence retained. Selected S-02 real-GUI canaries and source trace described in01/05 reports. No inferred improvement in detector accuracy, audit-chain/replay, performance or content acceptance.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Current aggregate unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No product/user/test/GT/dependency changes, commit/merge/deployment. Selected reading154/1241 original files,1087 unread, per-file reasons in artifacts/round9-20261114/reading-scope.json. Round8 full3126/0/87+dev5 and quality evidence retained for unchanged sources; not rerun this round.


## Previous delivery retained — Round9 supersedes aggregate status

[DOĞRULANDI] Earlier results below are historical.

# Phase4 Round8 verification — 2026-11-13

[DOĞRULANDI] Actual PDF generation and pdftotext: original RED1/current GREEN1, ordinary task/provider text and unchanged runtime credential controls live. Export variants preserve schema, ordinary options and reopened credential persistence;10 nearby export tests pass. Evidence timeline browser passes and8 screenshots retained. No full replay or application audit-chain acceptance; prior exported files not rewritten.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Fresh complete local standard suite:3126 product passed/0 failed/87 ignored, dev5/5; Clippy all-targets -D warnings, fmt and5 browser scripts plus GUI contract pass. Full test command570.971s including compilation; product test runtime421.38s. Focused replays/agent runs overlap these tests and are not summed as unique product tests.

[DOĞRULANDI]10 findings remain P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No lifecycle transition or product/user/test/GT/dependency edit. Selected reading148/1241 original files,1093 unread. Exact commands, environment allowlist, per-finding V1–V9 and limitations: artifacts/round8-20261113/README.md, checks.json and verification-matrix.json. No commit/merge/deployment.


## Previous delivery retained — Round8 supersedes aggregate status

[DOĞRULANDI] Historical results retained below.

# Phase4 Round7 update — 2026-11-13

[DOĞRULANDI] Existing contract export/import/reload and sanitized preview tests pass; no complete replay, evidence-schema or audit-chain acceptance inferred. Raw source-bound test outputs retained. No new finding, credential handling or report implementation change.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact control descriptions/statuses/evidence: artifacts/round7-20261113/control-checklist.json. No global control promoted from a passing subset.

[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product fixes plus1 grouped fixture repair), needs_human2, verified_closed0. No new confirmed finding or production/test/GT/dependency edit this round. AUD-0011 remains unimplemented; prior failing SQLite quality gate has not become GREEN. No commit/merge/deployment.

[DOĞRULANDI]147/1241 original files inspected by selected excerpts/metadata,1094 unread with per-file reasons in artifacts/round7-20261113/reading-scope.json. Fresh exact-source copy compiled with audit-only tests appended;21 distinct selected tests pass (18 existing product,3 audit),0 fail/ignored. Earlier3 weaker audit executions not added again. Full3126/0/87+dev5 and quality runs remain historical Round4, not rerun here. Exact commands/child results: artifacts/round7-20261113/checks.json.


## Previous delivery retained — current Round7 record supersedes aggregate status

[DOĞRULANDI] Historical evidence/counts retained below.

# Phase4 Round6 update — 2026-11-13

[DOĞRULANDI] Raw parser/HTTP/source-mutation commands and failing mutant outputs retained. Failed mutants are labelled deliberately modified copies, not product failures or fixes. Source bindings/test assertions preserved. No new replay/hash-chain/evidence completeness acceptance measurement.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact descriptions/statuses/evidence in artifacts/round6-20261113/control-checklist.json. Display groups classify reviewed/failed_needs_human as partial, and not_applicable_* as N/A; no lifecycle promotion.

[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product fixes and1 grouped fixture repair), needs_human2, verified_closed0. AUD-0011 remains unimplemented; previous SQLite quality-gate failure remains unresolved. No new confirmed finding in this selected parser work. No production source/test/dependency/ground-truth changes, commit, merge or deployment.

[DOĞRULANDI] Selected reading144/1241 original files,1097 unread with individual reasons in artifacts/round6-20261113/reading-scope.json. Current bounded tests18 pass/0 fail/0 ignored;3 intentionally defective source copies each produce expected test exit101. Full3126/0/87+dev5 and quality results remain historical Round4, not rerun. All exact commands/child exits: artifacts/round6-20261113/checks.json. No passing subset is full control acceptance.


## Previous delivery retained — current Round6 record supersedes aggregate status

[DOĞRULANDI] Prior evidence and historical counts retained below.

# Phase4 Round5 update — 2026-11-13

[DOĞRULANDI] New actual-engine reports, manual SQL/HTTP controls, source binding, traffic metadata, immutable truth and failed conformance gate retained. Main traffic260 scanner GETs plus8 manual case controls and1 health GET, no external route. This network/source evidence is not an end-to-end application audit-chain/replay proof. Existing redaction/export fixes and limitations retained.

[DOĞRULANDI] Completed execution with reported limits: none.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact descriptions/statuses and evidence paths: artifacts/round5-20261113/control-checklist.json. A selected passing test does not complete a global control.

[DOĞRULANDI] Current total10 findings: P0=3/P1=4/P2=1/P3=2. Eight local tested implementations retained (seven product fixes plus AUD-0009 grouped fixture repair); fix_proposed8, needs_human2 (AUD-0005 provenance and new AUD-0011), verified_closed0, ordinary open0, blocked0. AUD-0011 is unimplemented. Formal release acceptance remains incomplete.

[DOĞRULANDI] This round changes audit records/lab artifacts only. Non-audit dirty-baseline SHA comparison shows0 changed files; no production/test/GT expectation/dependency alteration. Selected reading139/1241 original files;1102 unread, per-file reasons in artifacts/round5-20261113/reading-scope.json. Latest source-bound selected suite48 distinct pass/0 fail/1 ignored; prior full3126/0/87 plus dev5 and quality results are historical Round4, not rerun here. Commands/results: artifacts/round5-20261113/checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Earlier counts/results below are historical; the Round5 record above supersedes aggregate status. Raw evidence is preserved.

# Phase4 Round4 update — 2026-11-13

[DOĞRULANDI] Known provider key excluded from report/task exports with runtime value unchanged. No new raw-evidence/history cleanup, generalized PII masking, replay or tamper-evident log architecture. AUD-0004 remains separately recorded.

[DOĞRULANDI] Current aggregate9 findings (P0=3/P1=3/P2=1/P3=2), eight tested implementations (seven product + one fixture group),0 verified_closed;135/1241 excerpts inspected. Authoritative control states/commands: artifacts/round4-20261113/control-checklist.json and checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Prior counts/results below are historical; the current round above supersedes aggregate status. Raw previous evidence remains intact.

# Phase4 Round3 update — 2026-11-13

[DOĞRULANDI] No product change or new metric in this phase during Round3; previous bounded evidence retained.

[DOĞRULANDI] Aggregate8 findings (P0=3/P1=2/P2=1/P3=2), seven tested implementations (six product + one fixture repair),0 verified_closed. Current details: PROGRESS.md, findings.json and artifacts/round3-20261113/control-checklist.json.


## Preserved previous delivery — superseded aggregate status

[DOĞRULANDI] Earlier failures/counts below are historical. This round supplies the corrected fixture evidence above; prior raw failures are retained.

# Phase4 follow-up — 2026-11-13

[DOĞRULANDI] No additional evidence-redaction source change. Previous AUD-0004 RED/GREEN remains valid and final full suite is green. Existing snapshot cleanup and arbitrary sensitive-data classification remain unverified.

[DOĞRULANDI] completed with limits: none.

[DOĞRULANDI] open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] N/A: none.

[DOĞRULANDI] Current findings7 (P0=3/P1=2/P2=1/P3=1), implemented/tested6, verified_closed0. Read scope132/1241 excerpts/metadata. Full current checklist: artifacts/followup-20261113/control-checklist.json; executed commands: artifacts/followup-20261113/checks.json.


## Historical results retained from the previous delivery

[DOĞRULANDI] Prior statuses and counts below are historical; the current follow-up above supersedes them. Prior raw evidence is retained.

# Phase 4 — current continuation results, 2026-11-13

[DOĞRULANDI] AUD-0004 second attempt closes demonstrated escaped JSON-key/value and encoded form-key gaps, after actual RED1 failed101. Whole JSON field values are replaced recursively, malformed/incomplete structured bodies omitted, decoded form keys classified. Ordinary evidence and original wire digest controls still pass. HTTP evidence5/5 and shared redactor13/13 pass, as does final full suite. Legacy snapshots, arbitrary PII/unknown formats, universal audit-chain/replay remain unverified; no retrospective cleanup or new log architecture was performed.

[DOĞRULANDI] Actual commands/results: [artifacts/continuation-20261112/checks.json](artifacts/continuation-20261112/checks.json). Detailed original evidence and control descriptions retained below.

[DOĞRULANDI] completed execution with limits: none.

[DOĞRULANDI] open / partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] not applicable: none.

[DOĞRULANAMADI] Partial controls have not been promoted to full PASS from narrow tests. Current complete disposition list: [artifacts/continuation-20261112/control-checklist.json](artifacts/continuation-20261112/control-checklist.json).

## Historical record — superseded status, retained evidence

[DOĞRULANDI] The text below records earlier work. Current disposition and test results are above; earlier statements of missing fixes/tests are historical.

# Phase 4 — Evidence, logging and reliability

[DOĞRULANDI] Four existing test groups were rerun in an isolated loopback namespace before the AUD-0004 fix; these are baseline behavior evidence, not fix verification. Results:

- sensitive_evidence: test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 3190 filtered out; finished in 0.01s
- http_evidence: test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 3199 filtered out; finished in 0.02s
- web_sessions: test result: ok. 7 passed; 0 failed; 12 ignored; 0 measured; 3184 filtered out; finished in 0.08s
- operations: test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3203 filtered out; finished in 0.00s

## Proven behavior and limits

[DOĞRULANDI] `http_evidence.rs` caps retained exchanges at 64, parts at 16 KiB and total at 1 MiB; authenticated, encoded, binary and non-UTF8 bodies have explicit omission notes. Original-wire SHA-256 hashes exist. `sensitive_evidence.rs` has bounded prefix/allowlisted headers/credential assignment masking. A hash of unrecoverable original wire bytes is not a manifest over retained redacted data and cannot by itself detect all export tampering.

[DOĞRULANDI] E-08/ET-04 failed for anonymous wire evidence (AUD-0004): authentication gating did not redact body credentials. Standalone actual-module RED exit 101; same assertion after minimal sanitizer reuse GREEN exit 0 (`remediation/AUD-0004/red.txt`, `green.txt`). JSON, form and plaintext assignments keep an ordinary-evidence positive control. Real-product regression is newly added; full-product execution follows in Phase 9. No body values were printed in reports.

[DOĞRULANDI] `model.rs:665` Event contains timestamp/message; `task_log.rs:8` keeps a bounded 1000-entry operational history with generation/cursor, not an append-only per-request hash chain. `rg` for audit_log/prev_hash/previous_hash/scope_decision found no such interface in reviewed `src`. [DOĞRULANAMADI] ET-05/ET-06 cannot be marked passed; no audit-chain verification result or universal zero-out-of-scope certificate exists. Actual scope canaries contradict that zero claim.

[DOĞRULANDI] Operations retest has queued/running/observed-or-error state; errors are `inconclusive`, and `operations_worker.rs:317` explicitly leaves review state unchanged. Regeneration can reopen a previously resolved case (`operations.rs:481`). These conservative behaviors do not establish the plan's automatic `Fixed (verified)` workflow or arbitrary edited-request replay.

[DOĞRULANDI] E-01/E-02/ER-01…ER-06: targeted verification and role session machinery are present; UI uses reviewed/resolved triage semantics, not the entire target-state protocol. [DOĞRULANAMADI] manual resolved decisions versus verified-fixed labels, universal replay credential refresh, positive replay control and scope audit integration need cross-entry-point proofs. No code change was made to critical audit-log/auth state architecture.

[DOĞRULANAMADI] E-03 five complete scan repeats, E-04 cross-machine export/replay, E-05 all-record scanner/module/payload versions and config snapshots, E-06 signed retained manifest, E-07 verify-audit-log, E-09 retention/deletion semantics and ET-01/02/03/05/06/08/09 are not fully measured. A 50-MB response was not allocated solely to prove a failure; existing bounded tests were used. Critical/high evidence completeness %, replay % and Confirmed precision remain **unmeasured**, not 100% inferred from hashes.

[DOĞRULANDI] Importance/confidence are separate data/UI fields in sampled contracts; CVE priority can include KEV/EPSS, with version-only candidate warnings. [DOĞRULANAMADI] every finding's CVSS vector, provenance freshness, confidence calibration, FP/suppression reasons/expiry and automatic fixture feedback are not complete acceptance proofs (E-11…E-18). No broad suppression or ground-truth change was introduced.


## Control disposition

- [DOĞRULANDI] reviewed_partial: E-01, E-02, E-05, E-06, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07.
- [DOĞRULANDI] blocked_no_full_replay_measurement: E-03.
- [DOĞRULANDI] blocked_no_second_machine: E-04.
- [DOĞRULANDI] blocked_no_chain_verifier: E-07.
- [DOĞRULANDI] failed_fix_pending_full_verification: E-08.
- [DOĞRULANDI] blocked_missing_scenario_proof: ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANAMADI] `reviewed_partial` means evidence sampling or a bounded test, not complete satisfaction of the plan acceptance criterion. All per-control definitions and evidence paths are in `artifacts/session-20261112/control-checklist.json`.

[DOĞRULANDI] Final actual-source validation: wire evidence group5/5, plus the 3114 distinct active product tests across full run/exact fixture recheck described in Phase9. This does not close AUD-0004 without complete independent/gate evidence.
