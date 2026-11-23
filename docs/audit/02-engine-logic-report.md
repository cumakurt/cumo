# Phase2 Round10 update — 2026-11-14

[DOĞRULANDI] Bu turda motor mantığında **yeni P0/P1 bulgu yok**; iki yeni bulgu P2 (AUD-0013 içerik, AUD-0014 scope harf ekseni). Yapılan: (a) tüm paket iki kez koşturuldu, (b) D-04/D-09/D-13/D-16 için kod-temelli yeniden doğrulama, (c) AUD-0006/AUD-0010/AUD-0012 bağımsız kapanış, (d) AUD-0011 (Boolean SQL bağlam) durumu.

[DOĞRULANDI] Paket: `cargo test -- --test-threads=1` → **3147 passed / 0 failed / 87 ignored** (`artifacts/round10-20261114/final-suite.log`). Paralel koşuda (`--test-threads=4`) 3–7 Chromium zamanlama testi düşüyor; tek tek ve seri çalıştırmada geçiyor (`auth-browser-serial.log`: 21/21). Bu bir **test izolasyonu/kararlılık (T-05) sorunudur**, ürün tespit hatası değildir; kanıt: aynı testler seri modda geçiyor.

[DOĞRULANDI] **Scope kapısı (L-01/C-01/C-02) bu turda ölçüldü ve iyileşti:**
- AUD-0006 (kodlama ekseni) **bağımsız PASS** → `verified_closed`. Tek merkezi kapı `policy.rs:37-52`; on çağrı yeri (engine, frontier, browser, inventory) canonicalizasyonu tekrar etmiyor, delege ediyor.
- AUD-0014 (harf ekseni) yerel RED→GREEN: `deny_paths=["/private"]` iken `/PRIVATE` kabul ediliyordu. Düzeltme yalnız deny tarafına ASCII katlama ekler; allow harf duyarlı kalır. `fix_proposed`, korumalı yol nedeniyle insan onayı bekliyor.
- Kalan: harf duyarsız **allow** listesi desteklenmiyor (bilinçli, erişim genişletmemek için); `/PRIVATE`'ın gerçekten aynı kaynağa ulaştığı hedef bazlı ölçülmedi.

[DOĞRULANDI] **D-04 (zaman tabanlı doğrusallık):** `src/web_scanner/sql_diff.rs:63` `TIMING_DELAY_MS = 200` **tek sabit gecikme**; farklı gecikme değerlerinde doğrusal ilişki ölçen kod yok. İki tur (delay/no-delay) ve "en az iki gecikme örneği kontrol maksimumunu aşmalı" koşulu var (`:94`, `:145`) — plan istediği ≥3 tekrar ve çok-noktalı doğrusallık karşılanmıyor. Durum: **partial** (P2, FP riski sınırlı çünkü onay çok koşullu).

[DOĞRULANDI] **D-09 (WAF/blok sayfası ayrımı):** motor blok/CAPTCHA/429 yanıtlarını ayrı "blocked" sayacına yazıyor (`Report.blocked`, örn. `authentication_browser_tests` çıktısında `blocked: 2`) ama "yanıt gövdesi WAF interstitiali"ni tanıyan bağımsız bir sınıflandırıcı **yok** — yalnız durum kodu ve oturum nesli kullanılıyor. Durum: **partial** (P2).

[DOĞRULANDI] **D-13 (güven skoru şeffaflığı):** her aile `Assessment { outcome, confidence }` döndürüyor ve `Confidence::{Confirmed, Unconfirmed, Inconclusive, Unassessed}` sınırlı; skor ağırlıkları yerine kural-tabanlı eşikler kullanılıyor. Bu, planın istediği "hangi sinyal kaç puan" ayrıştırmasından farklı ama **deterministik ve şeffaf**. Durum: **partial** — GUI'de sinyal-bazlı ağırlık dökümü (F-03) yok.

[DOĞRULANDI] **D-16 (dedektör başına TP/TN/tuzak):** 17 derlenmiş `Detector::ALL` varyantı; her aile kendi `*_tests.rs` dosyasında negatif/tuzak vakaları içeriyor (örn. `xss_tests::escaped_reflection_is_unconfirmed`, `redirect_tests::stable_controls_without_a_probe_redirect_never_confirm`, `sql_diff_tests::timing_differential_confirms_only_with_two_rounds`). Zorunlu %100 TP/TN/trap matrisi **kanıtlanmadı** (her aile için resmi fixture eşlemesi yok) → **partial**.

[DOĞRULANDI] **D-01 tek sinyalle onay:** `redirect.rs` iki bağımsız probe + stabil kontrol şartı, `xss` oracles yürütme kanıtı, `sensitive` soft-404 bastırma, `sql_diff` iki tur + kontrol karşılaştırması. Tek-sinyal onayı **bulunmadı** incelenen ailelerde; ailelerin tamamı taranmadı.

[DOĞRULANDI] **AUD-0011 durumu değişmedi:** Boolean SQL ailesi, sahipli SQLite string-bağlam fixture'larında 10/10 pozitifi kaçırıyor (`benchmarks/sqlite-string-metrics.json` tarihsel). Bu turda yeniden ölçülmedi; kaynak değişmedi. `needs_human` (tasarım incelemesi gerekli: bağlam-farkındalıklı SELECT stratejisi + yan etkili GET riski).

[DOĞRULANAMADI] L-02 (headless alt istekler) tam matrisi, C-03…C-12, A-01…A-06, H-01…H-07, M-01…M-04, ST-01…ST-04 için bu turda yeni ölçüm yok; önceki `reviewed_partial` durumları geçerli. P0 AUD-0001 ve AUD-0002 hâlâ `fix_proposed` — screenshot transportu ayrı egress modeli kullanıyor, yani tek merkezi kapı garantisi **hâlâ yok**.

[DOĞRULANDI] **ST-04 (partial sonuçların açıkça belirtilmesi) — karşılandı.** `src/web_coverage.rs` (197 satır, 3 test) `summarize(task)` ile türetilmiş bir kapsam durumu üretiyor ve **görev tamamlanmasını kanıt saymıyor**: `State::{NotRequested, Pending, Running, Paused, Complete, Partial, Unassessed, Historical}`. `Complete` yalnız `status=="complete"` **ve** hiçbir rapor `limited/failed/cancelled/unassessed` **ve** hiçbir aile `partial/not_assessed` değilse dönüyor; `imported` → `Historical`; `responses==0` → `Unassessed`; `unassessed` durumundaki raporların sayfa sayısı `responses`'a eklenmiyor. API bunu `workspace_task_value_page` içinde `value["web_coverage"]` olarak yayınlıyor, yani GUI görebiliyor. Testler: `task_completion_requires_complete_engine_and_family_evidence`, `lifecycle_historical_and_disabled_states_do_not_claim_current_completion`, `summary_is_derived_without_mutating_findings_or_persisted_reports`.

[DOĞRULANDI] **ST-01 (durum makinesi):** `queued/running/paused/imported/completed/stopped/interrupted` geçişleri test edilmiş; kapsam özeti geçersiz durumları `Partial`/`Pending`/`Running`/`Historical`'a düşürüyor, `Complete`'e terfi ettirmiyor. Tam geçiş tablosu (izinsiz geçişin reddi) için ayrı doğrulama yok → **kısmi**.

# Phase2 Round10 update — 2026-11-16 (startup recovery)

[DOĞRULANDI] **ST-02 (çökme sonrası kurtarma) ihlali bulundu ve düzeltildi — AUD-0021 (P1).** Operatör raporu:

```text
Cumo: Invalid browser client-observation envelope
```

Süreç `exit 1`. Yükleme yolu (`Store::open` → `identification::validate_fingerprint` → `Report::validate`) 32'den fazla saklanmış `postMessage`/`storage` satırı olan bir raporu reddediyor ve hata en dışa kadar çıkıp **tüm uygulamayı** düşürüyor. Operatörün ne GUI'si ne API'si ne de dışa aktarma yolu kalıyor; dosya sağlam olmasına rağmen.

| Ölçüm | Sonuç |
|---|---|
| Release ikilisi, 40 geçerli satırlı çalışma alanı (öncesi) | `Cumo: Invalid browser client-observation envelope`, exit 1 |
| Aynı çalışma alanı (sonrası) | **HTTP 200**, satırlar 40→**32**, `status: limited`, limitation + olay kaydı |

Düzeltme: `browser::Report::bound_client_observations` yükleme yolunda **doğrulamadan önce** kırpar, kaybı limitation olarak **açıkça yazar**, `complete` → `limited` düşürür ve çalışma alanı olay günlüğüne kayıt düşer. **Satır bazlı bütünlük kontrolleri korunuyor** — uydurulmuş bir satır hâlâ reddedilir; düzeltme yalnız *sayı* aşımını sınırlar.

[DOĞRULANDI] Regresyon: `legacy_evidence` **4/0**, `web_scanner::browser` **9/0**, `store` **71/0**.

[DOĞRULANDI] **İkinci operatör raporu ve genel karantina politikası.** İkinci rapor `Cumo: Invalid native web page evidence` idi — aynı sınıf, farklı kapı. Tek tek kapı avlamak yerine **genel yükleme karantinası** uygulandı:

| Kayıt türü | Doğrulanamazsa |
|---|---|
| istemci-gözlem satırları | yüklemede sınırlanır (kayıp limitation olarak yazılır, `complete`→`limited`) |
| `web_scan_report` | karantinaya alınır; kalan raporlar korunur |
| `discovery_ledger` | karantinaya alınır, varsayılana döner |
| `fingerprint` | karantinaya alınır, gerekçe kaydedilir |
| `desktop_capture` | karantinaya alınır, payload saklanır |

Karantina `workspace.quarantine[]` içinde `kind`/`location`/`reason`/64 KiB `payload` ile tutulur, `/api/state`'te yayınlanır ve dashboard'da **uyarı bandı** olarak görünür (`docs/audit/screenshots/10-quarantine-banner.png`). Hiçbir kayıt sessizce silinmez. **Satır bazlı bütünlük kontrolleri korunuyor:** uydurulmuş `evidence_hash` hâlâ reddedilir; karantina yalnız şema/sınır uyumsuzluğu içindir.

[DOĞRULANDI] **Mevcut test güçlendirildi, zayıflatılmadı.** `desktop_storage_tests::reopening_…` eskiden "açılış reddedilir" diyordu; şimdi "açılır, geçersiz yakalama servisten **kaldırılır**, karantina kaydı ve olay vardır, geçerli liste değişmeden geri açılır" diyor.

[DOĞRULANAMADI] **Aynı yapısal kusur başka kapılarda duruyor:** `web_pages` sayısı, bulgu metin uzunlukları, `safe_scan` tutarlılığı — herhangi biri tek bir kayıt yüzünden açılışı düşürebilir. Genel "karantinaya al ve devam et" politikası mimari karar; roadmap'e eklendi.

# Phase2 Round9 update — 2026-11-14

[DOĞRULANDI] Round9 persistence supplement: all33 canary datasets now pass actual api::dispatch POST /api/import, real Store save/drop/reopen and GET workspace-state projection; all markers retained,2 tasks/case and active workers0. Re-imported IDs are generated by the product; GUI uses actual resulting IDs. The33 actual reloaded datasets then pass the same real-GUI canary checks with live ordinary/unescaped controls: all33 surfaces reached,0 execution/live nodes/marker requests/writes/external requests. This strengthens the earlier mocked-state-only result; same33 cases, not66 distinct tests. No product/GT/assertion changes.

[DOĞRULANDI] Failed fixture stages retained: non-root anonymous page URL rejected by real endpoint validator; corrected only fixture URL to canonical host:port root. Next GUI harness assumed old task ID, but import regenerates it; corrected only unique imported-task lookup. Neither failure was a product vulnerability RED or source fix. All earlier outputs and test versions preserved in import-attempt1/, import-attempt2/ and mock-only/.

[DOĞRULANAMADI] Selected import/storage/state-to-GUI path established; HTTP server authentication, live scanner/target producers, all screens/helpers/URL/export contexts, WCAG and independent full acceptance remain outside this proof. Documentation-range metadata URLs were never navigated or scanned; all browser traffic fulfilled/blocked in isolated local namespace. Previous statements below that persistence was not executed describe the earlier stage and are superseded by this supplement.

[DOĞRULANDI] No new execution in this phase during Round9; earlier evidence retained. Selected S-02 real-GUI canaries and source trace described in01/05 reports. No inferred improvement in detector accuracy, audit-chain/replay, performance or content acceptance.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Current aggregate unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No product/user/test/GT/dependency changes, commit/merge/deployment. Selected reading154/1241 original files,1087 unread, per-file reasons in artifacts/round9-20261114/reading-scope.json. Round8 full3126/0/87+dev5 and quality evidence retained for unchanged sources; not rerun this round.


## Previous delivery retained — Round9 supersedes aggregate status

[DOĞRULANDI] Earlier results below are historical.

# Phase2 Round8 verification — 2026-11-13

[DOĞRULANDI] AUD-0006 delegated exact original real-engine RED101/current GREEN0/revert101; policy regression2/2 and four live nested/separator/matrix/dot aliases blocked while /public remains live, each vulnerable after revert. Source preserved. V4 complete permanent guard/CI and global S-01/L-01/C-01 remain unproven; these are bounded tests, not all scope correctness. Existing SQL family still misses actual quoted SQLite positives.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Fresh complete local standard suite:3126 product passed/0 failed/87 ignored, dev5/5; Clippy all-targets -D warnings, fmt and5 browser scripts plus GUI contract pass. Full test command570.971s including compilation; product test runtime421.38s. Focused replays/agent runs overlap these tests and are not summed as unique product tests.

[DOĞRULANDI]10 findings remain P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No lifecycle transition or product/user/test/GT/dependency edit. Selected reading148/1241 original files,1093 unread. Exact commands, environment allowlist, per-finding V1–V9 and limitations: artifacts/round8-20261113/README.md, checks.json and verification-matrix.json. No commit/merge/deployment.


## Previous delivery retained — Round8 supersedes aggregate status

[DOĞRULANDI] Historical results retained below.

# Phase2 Round7 update — 2026-11-13

[DOĞRULANDI] C-06 contract input boundaries exercised through actual preview, not only leaf XML/JSON parsers. Existing18 m3 tests cover declarative inventory, local-only selected GET discovery, robots/frontier and conflict handling. Callers have distinct collection budgets: metadata JSON128 versus contract JSON512; no assertion widened. No detector/scan behavior changed. AUD-0011 context/baseline review still pending.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact control descriptions/statuses/evidence: artifacts/round7-20261113/control-checklist.json. No global control promoted from a passing subset.

[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product fixes plus1 grouped fixture repair), needs_human2, verified_closed0. No new confirmed finding or production/test/GT/dependency edit this round. AUD-0011 remains unimplemented; prior failing SQLite quality gate has not become GREEN. No commit/merge/deployment.

[DOĞRULANDI]147/1241 original files inspected by selected excerpts/metadata,1094 unread with per-file reasons in artifacts/round7-20261113/reading-scope.json. Fresh exact-source copy compiled with audit-only tests appended;21 distinct selected tests pass (18 existing product,3 audit),0 fail/ignored. Earlier3 weaker audit executions not added again. Full3126/0/87+dev5 and quality runs remain historical Round4, not rerun here. Exact commands/child results: artifacts/round7-20261113/checks.json.


## Previous delivery retained — current Round7 record supersedes aggregate status

[DOĞRULANDI] Historical evidence/counts retained below.

# Phase2 Round6 update — 2026-11-13

[DOĞRULANDI] Existing sitemap namespace/ambiguous-location and robots rule tests pass against source-bound current product binary. Three selected parser mutations are caught without weakening old assertions. No detector implementation or request behavior changed. AUD-0011 Boolean context/baseline design remains needs_human.

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact descriptions/statuses/evidence in artifacts/round6-20261113/control-checklist.json. Display groups classify reviewed/failed_needs_human as partial, and not_applicable_* as N/A; no lifecycle promotion.

[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product fixes and1 grouped fixture repair), needs_human2, verified_closed0. AUD-0011 remains unimplemented; previous SQLite quality-gate failure remains unresolved. No new confirmed finding in this selected parser work. No production source/test/dependency/ground-truth changes, commit, merge or deployment.

[DOĞRULANDI] Selected reading144/1241 original files,1097 unread with individual reasons in artifacts/round6-20261113/reading-scope.json. Current bounded tests18 pass/0 fail/0 ignored;3 intentionally defective source copies each produce expected test exit101. Full3126/0/87+dev5 and quality results remain historical Round4, not rerun. All exact commands/child exits: artifacts/round6-20261113/checks.json. No passing subset is full control acceptance.


## Previous delivery retained — current Round6 record supersedes aggregate status

[DOĞRULANDI] Prior evidence and historical counts retained below.

# Phase2 Round5 update — 2026-11-13

[DOĞRULANDI] Boolean SQL payload/baseline architecture reviewed: src/web_scanner/sql_diff.rs:333–352 emits independent markers plus AND without string context termination; :569–620 requires true different from marker baseline and false equal. engine.rs:3839–3866 interleaves two rounds. AUD-0011 actual SQLite evidence proves a bounded miss; a simple quote append is not an established safe repair. D-02/D-10/D-16 remain partial.

[DOĞRULANDI] Completed execution with reported limits: none.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

[DOĞRULANDI] Exact descriptions/statuses and evidence paths: artifacts/round5-20261113/control-checklist.json. A selected passing test does not complete a global control.

[DOĞRULANDI] Current total10 findings: P0=3/P1=4/P2=1/P3=2. Eight local tested implementations retained (seven product fixes plus AUD-0009 grouped fixture repair); fix_proposed8, needs_human2 (AUD-0005 provenance and new AUD-0011), verified_closed0, ordinary open0, blocked0. AUD-0011 is unimplemented. Formal release acceptance remains incomplete.

[DOĞRULANDI] This round changes audit records/lab artifacts only. Non-audit dirty-baseline SHA comparison shows0 changed files; no production/test/GT expectation/dependency alteration. Selected reading139/1241 original files;1102 unread, per-file reasons in artifacts/round5-20261113/reading-scope.json. Latest source-bound selected suite48 distinct pass/0 fail/1 ignored; prior full3126/0/87 plus dev5 and quality results are historical Round4, not rerun here. Commands/results: artifacts/round5-20261113/checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Earlier counts/results below are historical; the Round5 record above supersedes aggregate status. Raw evidence is preserved.

# Phase2 Round4 update — 2026-11-13

[DOĞRULANDI] No engine/detector/scope source change. Prior logic findings and control evidence retained; current full tests/oracle pass, not a universal re-audit.

[DOĞRULANDI] Current aggregate9 findings (P0=3/P1=3/P2=1/P3=2), eight tested implementations (seven product + one fixture group),0 verified_closed;135/1241 excerpts inspected. Authoritative control states/commands: artifacts/round4-20261113/control-checklist.json and checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Prior counts/results below are historical; the current round above supersedes aggregate status. Raw previous evidence remains intact.

# Phase2 Round3 update — 2026-11-13

[DOĞRULANDI] No product change or new metric in this phase during Round3; previous bounded evidence retained.

[DOĞRULANDI] Aggregate8 findings (P0=3/P1=2/P2=1/P3=2), seven tested implementations (six product + one fixture repair),0 verified_closed. Current details: PROGRESS.md, findings.json and artifacts/round3-20261113/control-checklist.json.


## Preserved previous delivery — superseded aggregate status

[DOĞRULANDI] Earlier failures/counts below are historical. This round supplies the corrected fixture evidence above; prior raw failures are retained.

# Phase2 follow-up — 2026-11-13

[DOĞRULANDI] AUD-0006 further runtime evidence: new HTML-link/redirect/sitemap entry canaries fail0/3 on saved original policy and pass3/3 on fixed policy with live public-path controls and0 request failures. Original controls remain partial; this does not prove all scope paths.

[DOĞRULANDI] completed with limits: none.

[DOĞRULANDI] open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] blocked: none.

[DOĞRULANDI] N/A: none.

[DOĞRULANDI] Current findings7 (P0=3/P1=2/P2=1/P3=1), implemented/tested6, verified_closed0. Read scope132/1241 excerpts/metadata. Full current checklist: artifacts/followup-20261113/control-checklist.json; executed commands: artifacts/followup-20261113/checks.json.


## Historical results retained from the previous delivery

[DOĞRULANDI] Prior statuses and counts below are historical; the current follow-up above supersedes them. Prior raw evidence is retained.

# Phase 2 — current continuation results, 2026-11-13

[DOĞRULANDI] AUD-0006 now requires raw and canonical comparison paths to pass configured rules. The actual crawler RED requested /%70rivate despite deny /private; fixed engine stops it while public crawl remains live. Nested percent, slash/dot, matrix, malformed, Unicode positive and allowlist non-widening variants pass. Wire bytes are preserved. Resume validation was manually checked to use policy::allows; this is not a separate checkpoint vulnerability. L-01/L-02/C-01 remain partial, not universal PASS.

[DOĞRULANDI] Actual commands/results: [artifacts/continuation-20261112/checks.json](artifacts/continuation-20261112/checks.json). Detailed original evidence and control descriptions retained below.

[DOĞRULANDI] completed execution with limits: none.

[DOĞRULANDI] open / partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] blocked: none.

[DOĞRULANDI] not applicable: none.

[DOĞRULANAMADI] Partial controls have not been promoted to full PASS from narrow tests. Current complete disposition list: [artifacts/continuation-20261112/control-checklist.json](artifacts/continuation-20261112/control-checklist.json).

## Historical record — superseded status, retained evidence

[DOĞRULANDI] The text below records earlier work. Current disposition and test results are above; earlier statements of missing fixes/tests are historical.

# Phase 2 — Engine logic and architecture

[DOĞRULANDI] Current-source wrapper executed the real web engine suite in a loopback-only network namespace: `test result: ok. 828 passed; 0 failed; 3 ignored; 0 measured; 2372 filtered out; finished in 323.75s`. Command, duration and complete per-test results: `artifacts/session-20261112/phase2-engine.log` (323.781 s). No ignored tests were silently enabled. Passing test assertions are not general completeness or detection-rate measurements.

## Evidence mapped to engine controls

- [DOĞRULANDI] L-01/L-02: two transports must be distinguished. Native engine uses pinned `Endpoint` through `native_http.rs:1295`; isolated discovery uses Chromium fulfillment/seccomp. Shared screenshot browser has AUD-0001; full-site encoded deny-prefix handling has AUD-0006. A universal central scope guarantee **fails**.
- [DOĞRULANDI] L-03/C-09/H-04/D-10: `scope::navigable` blocks mutation-shaped navigation, active detectors are opt-in, XXE/stored XSS need declared fixture contracts. The suite covers cleanup/restoration failure downgrades. This is not proof every custom target workflow is read-only.
- [DOĞRULANDI] L-04/L-05/Pacing: resource budget and cancellation tests execute, including `budgets_and_cancellation_are_visible_and_never_look_like_clean_coverage`; headless watchdog has child memory/CPU caps. Universal cancel latency was not timed.
- [DOĞRULANDI] C-01/C-02: literal normalization, dedup, template/query caps and finite frontier exist; default-mode scope tests pass. Full-site encoded deny-prefix handling fails the extra audit RED test (AUD-0006), so passing defaults do not establish full-site correctness.
- [DOĞRULANDI] C-03…C-07: form inventory/static JS/API schemas/SPA frame-shadow/journey inputs have concrete typed tests. Importing a declaration does not mean every operation is sent: incomplete/remote-ref schemas are unassessed; POST mutations require explicit contracts.
- [DOĞRULANDI] C-08/C-10/C-11/C-12: two missing-path controls, soft-404 classifiers, technology hints, omitted-surface counters, charset/compression/truncation handling have fixture tests. Encoded bodies are unassessed rather than magically decompressed/analyzed.
- [DOĞRULANDI] A-01…A-06: role sessions, verified refresh, CSRF replays, generation epochs and expired renderer tests passed. `authentication.rs` binds references to roles, while AUD-0002 covers a separate screenshot context. Real IdP/MFA/SAML product configurations were not tested.
- [DOĞRULANDI] H-01…H-07: bounded HTTP transport, remaining deadlines, cancellation and monotonic `Instant` are visible. H2/raw-exact-byte protocol breadth is not established by HTTP/1 fixture success. Third-party proxy/TLS matrix was not exercised.
- [DOĞRULANDI] D-01…D-04: `sql.rs` confirms SQL **error-disclosure indicators**, expressly not exploitation. `sql_diff.rs` requires two boolean rounds and at least three timing rounds, bounded controls and distribution comparator. Single slow response and unstable/page/media/login changes have negative tests. Multiple requested delay slopes required by D-04 are not evidenced: current timing delay is fixed 200 ms.
- [DOĞRULANDI] D-05…D-09: opt-in local OOB correlation, reflected markup vs execution distinction, inert XSS oracle, encoded-body/CSP negatives and block/login response variants are tested. This is not a calibrated all-detector precision claim.
- [DOĞRULANDI] D-11…D-16: stored-XSS restoration, conservative banner wording, typed outcome validation and stable identities are represented. Every family TP/TN/trap completeness, second-order SQL and calibration are not established. DOM static analysis is explicitly block co-occurrence, not taint/data-flow (`dom_analysis.rs:1`).
- [DOĞRULANDI] M-01…M-04: 17 compiled `Detector::ALL` variants; catalog cannot add arbitrary executable modules. All-finding module/payload provenance/version completeness still needs an export schema audit.
- [DOĞRULANDI] ST-01…ST-04: checkpoint policy hashes, bounded pending work, invalid import rejection, partial/unassessed reasons are exercised. Snapshot JSON is the durable store; relational transaction/migration checks do not apply. Complete lifecycle transition and crash consistency proofs were not obtained.

## New finding AUD-0006; withdrawn candidate AUD-0003

[DOĞRULANDI] Actual-engine local RED: `artifacts/session-20261112/deny-policy-red.log`, exit101. With `full_site=true`, `deny_paths=[/private]`, the real crawler sends `/%70rivate`; the fixture serves its denied-resource canary there. Literal `/private` remains blocked and `/public` is crawled. Requests=3, only loopback. Root cause: raw prefix comparison in `src/web_scanner/policy.rs:37` versus encoded routes admitted by full-site discovery. This is a reachable request-policy bypass, not merely a helper result. Full record: `findings.json` / `remediation/AUD-0006/`. State needs_human, automation C, effort M, zero production fix attempts: canonical comparison/Unicode/explicit-probe behavior needs a reviewed contract and wider tests.

[DOĞRULANAMADI] Earlier AUD-0003 helper-only restricted-subtree candidate was withdrawn after final call-chain review: the real engine constructs scope with `restricted && !config.full_site` (`engine.rs:8215,8270`), intentionally covering the whole origin in full-site mode. That helper-only test did not prove a reachable subtree bypass. Original candidate and RED are retained separately, excluded from verified totals: `artifacts/session-20261112/withdrawn-candidate-AUD-0003.json`.

## Edge cases and blockers

[DOĞRULANDI] Existing suite includes malformed imports, non-UTF8/encoded response downgrades, short bodies, bounded retries, redirect/expiry/truncation fixtures. [DOĞRULANAMADI] All listed edge cases (wildcard DNS, every Unicode normalization, slowloris/tarpit, H2 reset and binary parser corpus) have not been individually replayed. Plan section 6.7 names `E-01…` but assigns no concrete edge-case IDs; Phase 4 E-01…E-18 remain a separate namespace.


## Control disposition

- [DOĞRULANDI] failed: L-01, L-02, C-01.
- [DOĞRULANDI] reviewed_partial: L-03, L-04, L-05, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANAMADI] `reviewed_partial` means evidence sampling or a bounded test, not complete satisfaction of the plan acceptance criterion. All per-control definitions and evidence paths are in `artifacts/session-20261112/control-checklist.json`.
