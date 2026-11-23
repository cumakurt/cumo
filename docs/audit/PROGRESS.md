# Round10 current audit status — 2026-11-14

[DOĞRULANDI] **Yeni bulgu AUD-0012 (P1, S-07/S-08/E-08): workspace API projeksiyonları yapılandırılmış sağlayıcı API anahtarını düz metin döndürüyordu.** `src/api.rs` `workspace_task_value_page` tüm `Task` değerini serileştirip yalnızca `http_proxy` alanını maskeliyordu; `/api/state`, `/api/state?view=workspace` ve `/api/tasks/{id}/workspace` token istemeyen okuma uçlarıdır. AUD-0010'un kapatmadığı ikinci kanal.

[DOĞRULANDI] RED→GREEN tamamlandı, tek sınırda mevcut `advanced::redact_export_secrets` yardımcısı çağrılıyor. RED: `0 passed; 1 failed` (`/api/state disclosed the configured provider credential`). GREEN: `1 passed; 0 failed`. İlgili 72 API testi geçti. Pozitif kontrol aynı testte: `external_service_queries`/`external_service_endpoint` projeksiyonda kalıyor, canlı `workspace` sırrı koruyor.

[DOĞRULANDI] **Gerçek doğrulama komutları ve sonuçları (nihai):**
- `cargo test -- --test-threads=1` → **3154 passed / 0 failed / 87 ignored** (`artifacts/round10-20261114/final-suite.log`) — sayı her eklenen regresyon testiyle artar; güncel değer için her zaman log'a bakın
- `bash tools/validate.sh` → `fmt/clippy/cargo-test/node-syntax/ui-contract/poc-rules pass`, `web-fixtures skip`, **`VALIDATE_OK`** (`artifacts/round10-20261114/{validate,final-validate}.log`)
- `cargo clippy --all-targets -- -D warnings` temiz, `cargo fmt --check` temiz (`artifacts/round10-20261114/quality.log`)
- 11 çevrimdışı Node sözleşme betiği geçti; **26 Playwright betiği `playwright` modülü yokluğu nedeniyle çalışmadı** — başarı sayılmadı (`artifacts/round10-20261114/browser-tests.log`)
- Paralel koşu (`--test-threads=4`) 3–7 Chromium testini düşürüyor; seri koşuda hepsi geçiyor → test izolasyonu bulgusu (T-05), ürün hatası değil

[DOĞRULANDI] **Bağımsız doğrulama sonuçları (taze bağlamlı alt ajanlar):**
- **AUD-0006 → PASS / `verified_closed`.** `/tmp` kopyasında düzeltme geri alındı → `sent_paths=["/","/public","/%70rivate"]`, test satır 94'te kırıldı; gerçek repoda 2/2 geçti; **10 kodlama varyantı** post-fix bloklu; `/public` hâlâ taranıyor (V8 pozitif kontrol). Tek merkezi kapı `policy.rs:37-52`.
- **AUD-0010 → PASS / `verified_closed`.** 17 API okuma yolu + 5 HTML şablon varyantı + gerçek PDF metin çıkarma → **0 canary**. V3 mutasyonu rapor ve export redaksiyonunu ayrı ayrı kanıtladı.
- **AUD-0012 → PASS / `verified_closed`.** Yalnız 4 satırlık blok kaldırılınca test `api.rs:3312`'de kırılıyor; 17 yol (header/query varyantları dâhil) canary döndürmüyor; canlı bellek içi anahtar korunuyor.
- [DOĞRULANAMADI] Bunlar **aynı denetim koşusu içindeki taze bağlamlı alt ajanlardır**, dış üçüncü taraf denetimi değildir.

[DOĞRULANDI] **Toplam: 20 bulgu — P0=3, P1=6, P2=8, P3=3.** `verified_closed`: **7** (AUD-0001, AUD-0002, AUD-0006, AUD-0007, AUD-0010, AUD-0012, AUD-0014). `fix_proposed`: 7 (AUD-0004, 0008, 0009, 0016, 0017, 0020, 0021). `needs_human`: 6 (AUD-0005, AUD-0011, AUD-0013, AUD-0015, AUD-0018, AUD-0019). Engellenen: 0.

[DOĞRULANDI] **Playwright altyapısı açıldı ve süit yeşil: 26/26 betik geçiyor, 0 hata** (`artifacts/round10-20261114/playwright-suite.log`). Altı test, ürün doğru davrandığı hâlde düşüyordu; kök nedenler ve düzeltmeler AUD-0016 (font'suz paketlenmiş Chromium → metin yüksekliği 0) ve AUD-0017 (bayat varsayılanlar, fixture dil hatası, `waitForRequest` yarışı, duruma bağlı erişilebilir ad, yeni `/api/state/revision` yoklaması) altında kayıtlı. **Hiçbir iddia silinmedi veya zayıflatılmadı**; iki yanlış ground truth düzeltildi ve şekil iddiası genişledi.

[DOĞRULANDI] **AUD-0004 bağımsız verifier `INCONCLUSIVE` verdi ve gerçek bir sızıntı sınıfı buldu** (`şifre=`, `pwd=`, `passcode=`, `pin=`, `otp=`, `session_id=`, `credentials=`, `api-key=`, tab-ayrımlı). Fragment listesi 12 → 22'ye çıkarıldı, tab ayırıcı eklendi: `sensitive_evidence` 14/0, `http_evidence` 6/0, `web_scanner::evidence` 6/0. Etiketsiz yüksek-entropi sırlar, base64 JSON ve anahtarsız değerler **açıkça kapsam dışı** olarak belgelendi. Yeniden doğrulama gerekli.

[DOĞRULANDI] **AUD-0007 ve AUD-0004 için F6/F7 varyant taraması repoya genişletildi:** 9 curl çağrısı / 7 dosya, 9'u da `--disable` ile başlıyor (kalan 0); kalıcı kural `variant_sweep.py::sweep_curl_disable()` mutation testiyle doğrulandı. AUD-0004 için tüm gövde/başlık kalıcılık yolları tek tek sayıldı, maskelenmemiş yol 0.

[DOĞRULANDI] **Erişilebilirlik ölçüldü:** `tests/a11y_probe.cjs`, 11 rota × Chromium → **failures: 0** (`:focus-visible`, `prefers-reduced-motion`, ≥24 px hedef, `html lang`, başlık, etiketsiz kontrol 0, `alt` eksik 0, yatay taşma yok). Prob yazılırken iki yanlış pozitif prob tarafında düzeltildi (örtük `<label>` sarması ve `<input type=file hidden>`); ürün kodu değişmedi.

[DOĞRULANDI] **9 gerçek ekran görüntüsü** üretildi (`docs/audit/screenshots/`), gerçek süreç + loopback-only netns.

[DOĞRULANDI] **Plan 15.1 teslimatları tamamlandı:** `findings.sarif` (SARIF 2.1.0, 16 sonuç), `docs/detector-authoring-guide.md`, `docs/api-reference.md`, `SECURITY.md`, `CONTRIBUTING.md`, `scripts/audit/*` (7 araç + README), `gui-usability-kit.md`.

[DOĞRULANDI] **AUD-0011 ve AUD-0015 için yazılı tasarım/karar belgeleri** yazıldı; kod değişmedi, ikisi de `needs_human`.

[DOĞRULANDI] **İki P0 bağımsız saldırgan doğrulamadan PASS aldı.** AUD-0001: sınır CDP Fetch'ten seccomp'a taşındı (çocukta AF_UNIX dışı her `socket()` reddedilir, `chromium/egress.rs:76-84`), `launch_mode(false)` erişilemez; V3 yalnız `egress::install()` kaldırılınca test `foreign STUN packet escaped` ile kırıldı; **20 vektör** (ws/wss, fetch/img/script/link, 127.0.0.2, popup, dedicated/shared/service worker, iframe, 302 redirect, non-GET/beacon, WebRTC/STUN, DNS, io_uring/ptrace/pidfd, chrome://, proxy reuse) bloklandı. AUD-0002: capture başına taze `BrowserContext`, başarı ve hatada dispose; V3 varsayılan context'e dönünce canary `workspace_a_cookie_received_by_b=true` ile sızdı. `chromium::` 21/0, `web::` 21/0.

[DOĞRULANDI] **Yeni bulgu AUD-0015 (P2, S-01/S-05/L-02): host-only capture modu sayfanın aynı host'un herhangi bir portuna TCP açmasına izin veriyor** (`side_hits=1` strict=false, `0` strict=true). Kapsam ihlali değil (host pinli) ama sayfa-başlatımlı port taraması. Threat-model kararı olduğu için `needs_human`; üç seçenek belgelendi (port allow-list öneriliyor).

[DOĞRULANDI] Yalnızca 3 ürün dosyası değişti: `src/api.rs` (AUD-0012), `src/web_scanner/policy.rs` + `policy/audit_tests.rs` (AUD-0014). Kullanıcı çalışma ağacı korundu (`artifacts/round10-20261114/user-work.patch`, 2050 satır, 34 dosya, SHA-256 `c4a243be…5011`; HEAD'e temiz uygulanıyor). Ground-truth, bağımlılık, mevcut test beklentileri değiştirilmedi; commit/merge/deploy yapılmadı.

[DOĞRULANDI] **Dalga 0 altyapısı (plan 17.13) bu turda oluşturuldu ve çalıştırıldı:** `scripts/audit/` altında `next_finding.py`, `ledger_update.py`, `test_weakening_check.py`, `variant_sweep.sh/.py`, `audit_log_verify.py`, `bench_delta.py`, `gate.sh` ve `README.md`.
- `next_finding.py` → `NEXT: AUD-0001 (P0, fix_proposed, level C)` — sıralama öncelik → eyleme dönük durum → bağımlılık → id.
- `ledger_update.py --check` → `ledger: OK — 13 findings; fix_proposed=7, needs_human=3, verified_closed=3`; `verified_closed`'ı PASS olmadan reddediyor.
- `test_weakening_check.py` → denetim deltası için **clean**; tüm ağaçta **kullanıcının önceden var olan** 7 assert silmesini işaretliyor (korundu, denetim kaynaklı değil).
- `variant_sweep.sh` → **clean**: tam olarak **2** test-dışı whole-Task serileştirici, ikisi de redakte; 0 SAST bastırma; 0 `sh -c` interpolasyon.
- `audit_log_verify.py` → **UNAVAILABLE (exit 2)** — hash zinciri yok; bu bir başarı değil, kayıtlı eksiklik (E-07).
- `bench_delta.py` → oracle korpusunda `PASS — within tolerance` (delta 0).
- `gate.sh commit` → `artifacts/round10-20261114/gate-commit.log`.

[DOĞRULANDI] **Kapsam beyanı (R4):** 1241 orijinal dosyadan **162'si** bu denetimde seçilmiş bölüm/metadata düzeyinde incelendi; **1079'u okunmadı**. Round10'da 8 dosya hassas-alan/kanıt/GUI sınırları için eklendi (`src/api.rs`, `src/advanced.rs`, `src/report.rs`, `src/backup.rs`, `src/auth.rs`, `src/web_scanner/http_evidence.rs`, `ui/app.js`, `src/main.rs`). "Tüm kodu inceledim" **denmiyor**. Kalan nedenler: `artifacts/round9-20261114/reading-scope.json`.

[DOĞRULANDI] **Teslimat durumu (plan 15.1):**
| # | Çıktı | Durum |
|---|---|---|
| 1 | `00`–`09` raporları | ✅ |
| 2 | `findings.json` + `findings.sarif` | ✅ 13 bulgu, SARIF 2.1.0 |
| 3 | `artifacts/` (SAST/SCA/SBOM/Lighthouse/axe) | 🟡 yalnız cargo/clippy/node; SAST/SCA/axe araçları yok |
| 4 | `screenshots/` | ❌ Playwright yok |
| 5 | `benchmarks/` | 🟡 ön ölçüm; lab yok |
| 6 | Playwright E2E + canary | ❌ bloke (26 betik çalışmıyor); Round9 canary kanıtı geçerli |
| 7 | `10-consolidated-roadmap.md` | ✅ |
| 8 | İnsan kullanılabilirlik paketi | ✅ hazır, **çalıştırılmadı** (`gui-usability-kit.md`) |
| 9 | `11-remediation-ledger.md`, `remediation/<ID>/`, `scripts/audit/*` | ✅ |




[DOĞRULANDI] **Bu turda kapanan işler:**
- **AUD-0007 → `verified_closed`** (bağımsız PASS): 9/9 curl çağrısı `--disable` ile başlıyor, V3 geri-alma testi kırılıyor, hiçbir çağrı redirect takip etmiyor.
- **AUD-0004 üçüncü doğrulama `FAIL`** → gerçek kusur: rakamsız base64 auth token'ları (`Basic dXNlcjpwYXNz`) ve satır içi PEM sızıyordu; bir challenge başlığı da bozuluyordu. Kök neden scheme dalının ölü kod olmasıydı. Düzeltildi: scheme şekil kapısından önce, base64-token testi, PEM bloğu maskeleme, challenge koruma. `sensitive_evidence` **16/0**. **Dördüncü doğrulama gerekli.**
- **AUD-0019 (yeni, P2)**: altı yardımcı curl çağrısı ambient `http_proxy`'ye uyuyor. Sahipli dinleyiciyle kanıtlandı: `--disable` tek başına proxy'yi durdurmuyor, `--noproxy *` durduruyor. Tarama probları güvenli (`apply_curl_proxy`). Hangi çağrının operatöre uyması gerektiği ürün kararı → `needs_human`.
- **Koruma kuralları genişletildi ve mutasyonla doğrulandı**: tarayıcı kontratları açık Chromium çözmeli (AUD-0016), redaktör ≥32 parça + segment eşleşmesi + regresyon testleri (AUD-0004).
- **AUD-0017 kalan riski kapandı**: `visual_browser` kararlı seçiciye, iki `innerText` iddiası `textContent`'e çevrildi.
- **AUD-0018 bağlama tasarımı** yazıldı (`remediation/AUD-0018/wiring-design.md`): fail-closed kural, sink seçenekleri, dış çapa sınırı.
- Tam paket **3140/0/87**, clippy `-D warnings` ve fmt temiz.


[DOĞRULANDI] **AUD-0004 sınıf avı bitti — sınır ölçüldü.** Üç doğrulama turu üç ayrı kusur sınıfı buldu; dördüncü turda yaklaşım değiştirildi: `src/web_scanner/sensitive_evidence_sweep_tests.rs` **87 kredensiyel anahtar × 3 ayırıcı × 6 değer şekli = 1566 kombinasyon** ve **21 sıradan anahtar** üzerinde ölçüm yapıyor.

| Ölçüm | Başlangıç | Sonuç |
|---|---|---|
| Kredensiyel kombinasyon sızıntısı | **606 / 1566** | **0** |
| Sıradan kanıt bozulması | **56** | **0** |
| `sensitive_evidence` grubu | — | **23/0** |
| sweep grubu | — | **7/0** |

Dört yapısal kök neden düzeltildi: (1) serbest metinde kelime sınırı yoktu (`shipping` → `pin`), (2) tek-token değerlere şekil kapısı uygulanıyordu (rakamsız base64 sızıyordu), (3) parça arama camelCase çok-kelimeli anahtarları yakalayamıyordu (`privateKey` vs `private_key`) → **atama-deseni tarayıcısına** geçildi, (4) `key_segments` `-` ve büyük-harf dizilerini yanlış bölüyordu.

[DOĞRULANDI] `KNOWN_UNCOVERED` (6) ve `KNOWN_OVER_REDACTED` (1) **kodda listeli**; sınır bir sonraki gözden geçirenin yeniden keşfetmesine bırakılmıyor. `pass: letmein` (rakamsız parola) belgelenmiş sınırdı ve artık **kapanmış** durumda.

[DOĞRULANDI] Tam paket **3154 passed / 0 failed / 87 ignored**; clippy `-D warnings` ve fmt temiz.


[DOĞRULANDI] **AUD-0021 (P1, operatör bildirimi): `Cumo: Invalid browser client-observation envelope` — uygulama hiç açılmıyordu.** Yükleme yolu, 32'den fazla saklanmış `postMessage`/`storage` satırı olan bir raporu reddediyor ve hata en dışa çıkıp süreci öldürüyordu. Release ikilisiyle 40 geçerli satırlı bir çalışma alanı üzerinde **uçtan uca yeniden üretildi** (exit 1). Düzeltme: yüklemede satırları sınırla, kaybı rapora **limitation** olarak yaz, `complete` → `limited` düşür, çalışma alanı olay günlüğüne kaydet; **satır bazlı bütünlük kontrolleri korunuyor**. Sonrası: **HTTP 200**, 40→32 satır, limitation + 1 olay. Testler: `legacy_evidence` 4/0, `web_scanner::browser` 9/0, `store` 71/0.

[DOĞRULANAMADI] Aynı yapısal kusur başka yükleme kapılarında sürüyor (`web_pages` sayısı, bulgu alan uzunlukları, `safe_scan` tutarlılığı, NVD import). Genel karantina politikası mimari karar olarak roadmap'te.

## Round10 completion status — cevap: HAYIR, plan tamamlanmadı

[DOĞRULANDI] Planın kendi kabul kriterlerine (Bölüm 15.3 kapıları ve 17.10 yakınsama) göre **plan bitmedi**. Ölçülen durum:

| Kapı | Durum | Kalan iş |
|---|---|---|
| G1 Güvenlik | BAŞARISIZ | **açık P0 = 0** ✓ ama açık P1 = 3 (AUD-0004, AUD-0007, AUD-0011) |
| G2 Güvenilirlik | BAŞARISIZ / ölçülmedi | `Confirmed` precision, kanıt tamlığı %, replay % hiç ölçülmedi |
| G3 Kapsam | BAŞARISIZ | 0/47 tam ✅, 34/47 kısmi |
| G4 Kullanılabilirlik | KISMİ | 26/26 Playwright + 11 rotada 0 otomatik a11y; görev/süre ölçümü, axe, insan WCAG/SUS yok |
| G5 Şeffaflık | KISMİ | coverage özeti var; audit log doğrulaması yok |
| G6 Toplam puan | HESAPLANAMADI | 30/86 geçici; detection accuracy ölçülmedi |
| G7 Kapalı döngü | BAŞARISIZ | 5/16 verified_closed; iki ardışık taze tam yeniden denetim yok |

[DOĞRULANDI] Ayrıca **açık 11 bulgu** var: 7 `fix_proposed` (AUD-0004, 0007, 0008, 0009, 0014, 0016, 0017) ve 4 `needs_human` (AUD-0005, 0011, 0013, 0015).

[DOĞRULANDI] Tamamlananlar: Faz 0–9 yürütüldü ve raporlandı; 16 bulgu kayıtlı; 5'i bağımsız doğrulamayla kapandı; `tools/validate.sh` VALIDATE_OK; 26/26 Playwright + 11/11 Node sözleşmesi; 9 ekran görüntüsü; plan 15.1 teslimatlarının tamamı üretildi.

[DOĞRULANAMADI] Bitmemiş ana kalemler: (1) açık 3 P1, (2) audit log hash zinciri, (3) sınıf-bazlı benchmark/precision/replay, (4) insan WCAG/SUS, (5) barındırılan CI, (6) iki ardışık taze tam yeniden denetim. Bunlar bu oturumda üretilemez (lab, insan katılımcı, dış doğrulama veya ürün kararı gerekir).


[DOĞRULANDI] **AUD-0004 ikinci bağımsız doğrulama `FAIL` verdi** ve iki kusur sınıfı buldu: bileşik anahtarlar (`pass=`, `auth=`, `jwt=`, `cvv=`, `secret_key=`, `card_number=`, `aws_access_key_id=`, `otp_code:`, ASCII `sifre=`) ve bir **yanlış pozitif** (`password: policy` → `policy` yok oluyordu). Düzeltmeler: `sensitive_key` segment eşleşmesi, anahtar-devam tüketimi, 32 parça, kimlik-bilgisi-biçimli değer testi, `Bearer/Basic/…` şema+token maskeleme. `sensitive_evidence` 15/0, `http_evidence` 6/0, `web_scanner::evidence` 6/0. Etiketsiz/base64/anahtarsız sırlar hâlâ açıkça kapsam dışı. **Üçüncü doğrulama zorunlu** (iki tur iki ayrı kusur buldu).

[DOĞRULANDI] **AUD-0018 (P2, E-07/ET-05/ET-06):** audit log hash zinciri yoktu. `src/audit_chain.rs` (9 test) primitive'i eklendi; düzenleme/silme/sıra değiştirme/tek-hash yeniden hesaplama yakalanıyor; verifier betiği aynı formata bağlandı (4 fixture). İstek yollarına bağlama korumalı mimari değişiklik olduğu için `needs_human`.

## Round10 phase dispositions

[DOĞRULANDI] Phase0: completed with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10; open/partial: none; blocked: none; N/A: none.

[DOĞRULANDI] Phase1: completed with limits: none; **verified_closed: AUD-0006 (PASS, 10 variants), AUD-0010 (PASS, 17 paths + PDF), AUD-0012 (PASS, 17 paths)**; remediated locally: AUD-0014 (case-variant deny bypass, pending human approval); **measured-satisfied: S-11 (import cannot read files), S-16 (credential paths verify TLS; inventory tolerance is visible)**; open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-14, S-15, S-17; blocked: S-12; N/A: S-13, S-18.

[DOĞRULANDI] Phase2: completed with limits: none; **S-01/L-01/C-01/C-02 scope gate: AUD-0006 verified_closed + AUD-0014 fixed locally (case-axis)**; open/partial: L-02, L-03, L-04, L-05, C-03…C-12, A-01…A-06, H-01…H-07, D-01…D-16 (D-04, D-09, D-13, D-16 yeniden değerlendirildi), M-01…M-04, ST-01…ST-04; blocked: none; N/A: none.

[DOĞRULANDI] Phase3: completed with limits: none; open/partial: A1…A7, B1, B2, B3, B6, B7, B8, B9, B10, C1…C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1…E5; blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6; N/A: none.

[DOĞRULANDI] Phase4: completed with limits: none; improved: E-08 (AUD-0012 ile); open/partial: E-01, E-02, E-05, E-08, E-09, E-10, E-11, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07; closed_by_evidence: E-12, ET-02, ET-07; blocked: E-03, E-04, E-06, E-07, ET-01, ET-03, ET-05, ET-06, ET-08, ET-09; N/A: none.

[DOĞRULANDI] Phase5: completed with limits: none; open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01…F-30, ER-01…ER-06; measured_closed: F-19, F-24 (CSV/TR-EN/tema/komut paleti); blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01…UP-05, F-31…F-36 (Playwright modülü yok); N/A: none.

[DOĞRULANDI] Phase6: completed with limits: 10.1, 10.2, 10.3, 10.5; open/partial: 10.4, 10.6, 10.7, 10.8; blocked: none; N/A: none. Sonuçlar **ön ölçüm**; lab ortamı yok.

[DOĞRULANDI] Phase7: completed with limits: none; measured_closed: P-02, P-11; open/partial: P-01, P-04, P-05, P-07, P-10; blocked: P-03, P-06, P-09; N/A: P-08.

[DOĞRULANDI] Phase8: completed with limits: none; measured_closed: CT-08; measured_defect: CT-01 (AUD-0013, 4/9 required fields across 68 cards); open/partial: CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-10; blocked: CT-09; N/A: none.

[DOĞRULANDI] Phase9: completed with limits: none; measured: T-05 (flaky oranı ölçüldü, serileştirme önerisi); **metin düzeyinde karşılandı: T-10 (`SECURITY.md`)**; open/partial: T-01, T-02, T-03, T-05, T-07, T-08; blocked: T-04, T-06, T-09; N/A: none.

[DOĞRULANAMADI] **Bu tur "final kabul" değildir.** Açık P0 = 2 (AUD-0001, AUD-0002) ve açık P1 = 3 (AUD-0004, AUD-0007, AUD-0011) olduğu için G1 kapısı başarısız. Sınıf-bazlı benchmark/replay, audit log hash zinciri, barındırılan CI, insan WCAG/SUS ve ölçek/soak ölçümleri yok. `verified_closed` sonuçları aynı koşudaki taze bağlamlı alt ajanlardan gelir; dış üçüncü taraf denetimi değildir ve iki ardışık taze tam yeniden denetim şartı (17.10) karşılanmadı.

---

# Round9 current audit status — 2026-11-14

[DOĞRULANDI] Round9 persistence supplement: all33 canary datasets now pass actual api::dispatch POST /api/import, real Store save/drop/reopen and GET workspace-state projection; all markers retained,2 tasks/case and active workers0. Re-imported IDs are generated by the product; GUI uses actual resulting IDs. The33 actual reloaded datasets then pass the same real-GUI canary checks with live ordinary/unescaped controls: all33 surfaces reached,0 execution/live nodes/marker requests/writes/external requests. This strengthens the earlier mocked-state-only result; same33 cases, not66 distinct tests. No product/GT/assertion changes.

[DOĞRULANDI] Failed fixture stages retained: non-root anonymous page URL rejected by real endpoint validator; corrected only fixture URL to canonical host:port root. Next GUI harness assumed old task ID, but import regenerates it; corrected only unique imported-task lookup. Neither failure was a product vulnerability RED or source fix. All earlier outputs and test versions preserved in import-attempt1/, import-attempt2/ and mock-only/.

[DOĞRULANAMADI] Selected import/storage/state-to-GUI path established; HTTP server authentication, live scanner/target producers, all screens/helpers/URL/export contexts, WCAG and independent full acceptance remain outside this proof. Documentation-range metadata URLs were never navigated or scanned; all browser traffic fulfilled/blocked in isolated local namespace. Previous statements below that persistence was not executed describe the earlier stage and are superseded by this supplement.

[DOĞRULANDI] S-02 selected real-GUI exercise:11 String fields ×3 finite image/SVG/attribute-break text variants =33 cases, all33 reach intended visible text or input surface;0 canary code execution,0 injected nodes,0 marker GETs,0 API writes,0 external requests. Unescaped owned positive-control page executes the same canary and requests marker; each case uses fresh browser context and retains an ordinary task control. Fields: task name, asset notes, service evidence, fingerprint Product, finding title/description/evidence/recommendation, retained HTTP response prefix, web title and screenshot error. Finding/asset dialogs, fingerprint pane and gallery used; details explicitly expanded. All payloads ASCII<=120 bytes. Root commands/logs/results and screenshot under artifacts/round9-20261114/.

[DOĞRULANDI] First harness run failed because its ordinary task-name control was itself replaced by canary. All33 first cases reached their surfaces and no unsafe markup executed, but this is not a complete pass or product RED. Initial source/results/log preserved in attempt1/. Separate ordinary task added, payload handlers shortened to meet strict task-name cap; every original assert line retained. Final valid script exits0 with all controls active. No production fix, weakened product test or new finding claimed.

[DOĞRULANDI] Separate same-parent source trace documents typed String/import checks, serde/state projection and esc/attr sinks in field-trace/trace.md. Fields differ in provenance: asset notes/task name are operator/import context, not established as direct target-derived data. Screenshot must be absent/null for imported error to survive; import replaces errors on records carrying screenshot names. Retained response prefix model cap256 differs from actual import enforcement; no model validation assumed where not called. Static trace is not runtime import acceptance. Small canaries fit selected checks; actual full import/persistence/scanner roundtrip was not executed.

[DOĞRULANAMADI] Partial S-02 only: no all-screen/all-helper/URL/export/producer enumeration or stored-scanner-to-GUI end-to-end proof, no human WCAG/SUS. Mocked API fixtures exercise actual UI resources; they do not prove a complete valid imported task. Same-parent source trace is not independent external verification. Other audit controls and prior SQL Boolean gap unchanged.

## Phase0 dispositions

[DOĞRULANDI] Completed execution with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase1 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

## Phase2 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase3 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5.

[DOĞRULANDI] Blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6.

[DOĞRULANDI] Not applicable: none.

## Phase4 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

## Phase5 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36.

[DOĞRULANDI] Not applicable: none.

## Phase6 dispositions

[DOĞRULANDI] Completed execution with limits: 10.1, 10.2, 10.3, 10.5.

[DOĞRULANDI] Open/partial: 10.4, 10.6, 10.7, 10.8.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase7 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11.

[DOĞRULANDI] Blocked: P-03, P-06, P-09.

[DOĞRULANDI] Not applicable: P-08.

## Phase8 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10.

[DOĞRULANDI] Blocked: CT-09.

[DOĞRULANDI] Not applicable: none.

## Phase9 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: T-01, T-02, T-06, T-07, T-08.

[DOĞRULANDI] Blocked: T-03, T-04, T-05, T-09, T-10.

[DOĞRULANDI] Not applicable: none.



[DOĞRULANDI] Current aggregate unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No product/user/test/GT/dependency changes, commit/merge/deployment. Selected reading154/1241 original files,1087 unread, per-file reasons in artifacts/round9-20261114/reading-scope.json. Round8 full3126/0/87+dev5 and quality evidence retained for unchanged sources; not rerun this round.


## Previous delivery retained — Round9 supersedes aggregate status

[DOĞRULANDI] Earlier results below are historical.

# Round9 in progress — 2026-11-14

[DOĞRULANDI] Continuing S-02 with bounded synthetic GUI rendering canaries and a separate same-parent source trace. Baseline hashes/status preserved under artifacts/round9-20261114/. No new finding or production change before actual execution/reachability proof. Prior10 findings/8 local tested implementations/2 needs_human/0 formal closures retained.

# Round8 current verification status — 2026-11-13

[DOĞRULANDI] Final executable supplement: capture reviewer rebuilt identical original/current canaries and repeated original after GREEN:4 RED/4 GREEN/4 RED, source-only Chromium overlay disclosed. Curl reviewer also freshly replayed original/current/original with eight collected contexts and live controls. Four same-parent delegated verifier contexts total. These supersede initial capture V1/V3-unperformed and curl historical-only statements; full V1–V9/external/global closure remains incomplete. Original inventory fixture also reproduces disabled-control timeout, not product bypass. See artifacts/round8-20261113/verification-matrix.json and reviewer reports.

[DOĞRULANDI] Requested executable verification performed: fresh full standard suite/quality/browser tests; scope original/current/revert and4 variants; provider6 original/current/repeated RED with actual PDF; current capture review; focus original/current/original and original planner replay. No product edits.

[DOĞRULANDI] Actual SQLite gate remains FAIL with10 positive misses under healthy controls. Source unchanged, findings not hidden, no GREEN for AUD-0011.

[DOĞRULANAMADI] Complete V1–V9/global controls not met; licensing/design/CI/security tool/benchmark/a11y/perf/fresh-audit gaps listed in10-consolidated-roadmap.md and verification-matrix.json. No verified_closed.

## Phase0 dispositions

[DOĞRULANDI] Completed execution with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase1 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

## Phase2 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase3 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5.

[DOĞRULANDI] Blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6.

[DOĞRULANDI] Not applicable: none.

## Phase4 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

## Phase5 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36.

[DOĞRULANDI] Not applicable: none.

## Phase6 dispositions

[DOĞRULANDI] Completed execution with limits: 10.1, 10.2, 10.3, 10.5.

[DOĞRULANDI] Open/partial: 10.4, 10.6, 10.7, 10.8.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase7 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11.

[DOĞRULANDI] Blocked: P-03, P-06, P-09.

[DOĞRULANDI] Not applicable: P-08.

## Phase8 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10.

[DOĞRULANDI] Blocked: CT-09.

[DOĞRULANDI] Not applicable: none.

## Phase9 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: T-01, T-02, T-06, T-07, T-08.

[DOĞRULANDI] Blocked: T-03, T-04, T-05, T-09, T-10.

[DOĞRULANDI] Not applicable: none.



[DOĞRULANDI] Fresh complete local standard suite:3126 product passed/0 failed/87 ignored, dev5/5; Clippy all-targets -D warnings, fmt and5 browser scripts plus GUI contract pass. Full test command570.971s including compilation; product test runtime421.38s. Focused replays/agent runs overlap these tests and are not summed as unique product tests.

[DOĞRULANDI]10 findings remain P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product+1 fixture repair), fix_proposed8/needs_human2/verified_closed0. No lifecycle transition or product/user/test/GT/dependency edit. Selected reading148/1241 original files,1093 unread. Exact commands, environment allowlist, per-finding V1–V9 and limitations: artifacts/round8-20261113/README.md, checks.json and verification-matrix.json. No commit/merge/deployment.


## Previous delivery retained — Round8 supersedes aggregate status

[DOĞRULANDI] Historical results retained below.

# Round8 verification in progress — 2026-11-13

[DOĞRULANDI] Running pending executable verification gates and two fresh-context subagent reviews (AUD-0006/AUD-0010). Parent full local suite/quality/browser regressions, source preservation and clear V1–V9 dispositions. Same-session subagents are not external independent fresh-audit closure. Previously rejected AUD-0004 verifier action will not be retried. Prior10 findings/8 tested implementations retained.

# Round7 current audit status — 2026-11-13

[DOĞRULANDI] Actual contract-preview caller follow-up:5 formats retain valid positive controls and reject oversized/invalid paths. Escaped JSON duplicates, depth129 ignored extensions and width513 rejected with shallow/width512 positives. Owned listener sees0 connections for tested OpenAPI/WSDL remote references.21 distinct tests pass (18 existing product,3 audit-only),0 fail/ignored. Initial test module/logs preserved before depth assertion strengthening.

[DOĞRULANAMADI] Overall audit remains incomplete. AUD-0011 Boolean SQL miss unimplemented and AUD-0005 provenance need human review. Independent closure/CI/full class-profile/replay/audit-chain/GUI/human WCAG/scale/soak/fresh-audit gates remain; no success inferred from parser-only tests.

## Phase0 dispositions

[DOĞRULANDI] Completed execution with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase1 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

## Phase2 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase3 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5.

[DOĞRULANDI] Blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6.

[DOĞRULANDI] Not applicable: none.

## Phase4 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

## Phase5 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36.

[DOĞRULANDI] Not applicable: none.

## Phase6 dispositions

[DOĞRULANDI] Completed execution with limits: 10.1, 10.2, 10.3, 10.5.

[DOĞRULANDI] Open/partial: 10.4, 10.6, 10.7, 10.8.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase7 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11.

[DOĞRULANDI] Blocked: P-03, P-06, P-09.

[DOĞRULANDI] Not applicable: P-08.

## Phase8 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10.

[DOĞRULANDI] Blocked: CT-09.

[DOĞRULANDI] Not applicable: none.

## Phase9 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: T-01, T-02, T-06, T-07, T-08.

[DOĞRULANDI] Blocked: T-03, T-04, T-05, T-09, T-10.

[DOĞRULANDI] Not applicable: none.



[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 local tested implementations (7 product fixes plus1 grouped fixture repair), needs_human2, verified_closed0. No new confirmed finding or production/test/GT/dependency edit this round. AUD-0011 remains unimplemented; prior failing SQLite quality gate has not become GREEN. No commit/merge/deployment.

[DOĞRULANDI]147/1241 original files inspected by selected excerpts/metadata,1094 unread with per-file reasons in artifacts/round7-20261113/reading-scope.json. Fresh exact-source copy compiled with audit-only tests appended;21 distinct selected tests pass (18 existing product,3 audit),0 fail/ignored. Earlier3 weaker audit executions not added again. Full3126/0/87+dev5 and quality runs remain historical Round4, not rerun here. Exact commands/child results: artifacts/round7-20261113/checks.json.


## Previous delivery retained — current Round7 record supersedes aggregate status

[DOĞRULANDI] Historical evidence/counts retained below.

# Round7 in progress — 2026-11-13

[DOĞRULANDI] Continuing S-04/C-06 caller boundaries through actual contracts::preview. Baseline file hashes/status saved under artifacts/round7-20261113/. Bounded offline parser and isolated existing contract tests only; no product change or new finding yet. Prior10 findings/8 local tested implementations/2 needs_human retained.

# Round6 current audit status — 2026-11-13

[DOĞRULANDI] Original parser harness rebuilt after mutant experiments and passes8/8 again; these repeat executions are not added to18 distinct tests. The first review rebuild aborted in the linker (exit1, no test execution); a limited retry with linker --threads=1 succeeds under the same resource limits. Cause not established; failure log retained, no product finding or false GREEN inferred. See artifacts/round6-20261113/README.md and checks.json.

[DOĞRULANDI] S-04 bounded parser follow-up completed with limits:5343 small XML/JSON/sitemap calls without panic, required malformed/ambiguity examples rejected and live positive controls preserved.18 tests passed (15 existing product,3 audit-only); no ignores.3 copied-source mutants caught with expected exit101; no production/test weakening or source changes.

[DOĞRULANAMADI] Overall audit remains incomplete. AUD-0011 unimplemented P1 and AUD-0005 provenance need human review; independent closure/hosted CI/full class/profile/replay/audit-chain/human WCAG/scale/soak/fresh audits outstanding. Full details and exact logs in current phase reports and artifacts/round6-20261113/. Previous full tests remain historical.

## Phase0 dispositions

[DOĞRULANDI] Completed execution with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10.

[DOĞRULANDI] Open/partial: none.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase1 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17.

[DOĞRULANDI] Blocked: S-12.

[DOĞRULANDI] Not applicable: S-13, S-18.

## Phase2 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase3 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5.

[DOĞRULANDI] Blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6.

[DOĞRULANDI] Not applicable: none.

## Phase4 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

[DOĞRULANDI] Not applicable: none.

## Phase5 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36.

[DOĞRULANDI] Not applicable: none.

## Phase6 dispositions

[DOĞRULANDI] Completed execution with limits: 10.1, 10.2, 10.3, 10.5.

[DOĞRULANDI] Open/partial: 10.4, 10.6, 10.7, 10.8.

[DOĞRULANDI] Blocked: none.

[DOĞRULANDI] Not applicable: none.

## Phase7 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11.

[DOĞRULANDI] Blocked: P-03, P-06, P-09.

[DOĞRULANDI] Not applicable: P-08.

## Phase8 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10.

[DOĞRULANDI] Blocked: CT-09.

[DOĞRULANDI] Not applicable: none.

## Phase9 dispositions

[DOĞRULANDI] Completed execution with limits: none.

[DOĞRULANDI] Open/partial: T-01, T-02, T-06, T-07, T-08.

[DOĞRULANDI] Blocked: T-03, T-04, T-05, T-09, T-10.

[DOĞRULANDI] Not applicable: none.



[DOĞRULANDI] Current totals unchanged:10 findings P0=3/P1=4/P2=1/P3=2;8 locally tested implementations (7 product fixes and1 grouped fixture repair), needs_human2, verified_closed0. AUD-0011 remains unimplemented; previous SQLite quality-gate failure remains unresolved. No new confirmed finding in this selected parser work. No production source/test/dependency/ground-truth changes, commit, merge or deployment.

[DOĞRULANDI] Selected reading144/1241 original files,1097 unread with individual reasons in artifacts/round6-20261113/reading-scope.json. Current bounded tests18 pass/0 fail/0 ignored;3 intentionally defective source copies each produce expected test exit101. Full3126/0/87+dev5 and quality results remain historical Round4, not rerun. All exact commands/child exits: artifacts/round6-20261113/checks.json. No passing subset is full control acceptance.


## Previous delivery retained — current Round6 record supersedes aggregate status

[DOĞRULANDI] Prior evidence and historical counts retained below.

# Round6 in progress — 2026-11-13

[DOĞRULANDI] Continuing S-04 parser safety with bounded offline XML/JSON/sitemap input mutation and existing relevant tests. Dirty source/status snapshot retained under artifacts/round6-20261113/. No source change or new finding claimed. Prior10 findings/8 tested local implementations/2 needs_human retained.

# Round5 current audit status — 2026-11-13

[DOĞRULANDI] Round5 bounded follow-up evidence recorded. New AUD-0011 P1: both quoted SQLite Boolean SQL contexts missed5/5 each,2 negatives remain unconfirmed5/5 each; transport failures0. Main corpus TP0/FN10/FP0/TN10, precision undefined. Collector executes successfully; positive-detection quality gate remains RED. Separate local SQLmap recognizes single-quoted Boolean injection but fails DB fingerprint. Request semantics/baseline strategy need design review; no patch attempted.

[DOĞRULANDI] Previous local RED/GREEN implementations retained; none promoted to formal closure. Selected current source-bound48 tests pass,0 fail,1 ignored. Round4 full3126/0/87+dev5 and Clippy/fmt are historical; no false rerun claim. No changed non-audit files, no GT rewrite, no real-system requests, no commit/merge/deploy.

[DOĞRULANAMADI] Audit remains incomplete. Remaining human/design and fresh-session/environment gates are listed in 10-consolidated-roadmap.md; AUD-0011 and provenance need human review, existing fixes need independent closure. Five continuation rounds do not satisfy two fresh full audits. Do not label this final success.

[DOĞRULANDI] Phase0: completed_execution_with_reported_limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10.

[DOĞRULANDI] Phase1: reviewed_partial_local_regressions_green_pending_full_control_verification: S-01, S-05, S-15; reviewed_partial: S-02, S-04, S-06, S-08, S-09, S-10, S-11, S-14, S-16, S-17; reviewed_partial_provider_export_regression_green_full_control_pending: S-03, S-07; blocked_advisory_freshness: S-12; not_applicable_workspace_sql: S-13; not_applicable_no_docker_packaging: S-18.

[DOĞRULANDI] Phase2: reviewed_partial_local_regressions_green_pending_full_control_verification: L-01, L-02, C-01; reviewed_partial: L-03, L-04, L-05, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

[DOĞRULANDI] Phase3: reviewed_partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5; blocked_no_capability_proof: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6.

[DOĞRULANDI] Phase4: reviewed_partial: E-01, E-02, E-05, E-06, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-07; blocked_no_full_replay_measurement: E-03; blocked_no_second_machine: E-04; blocked_no_chain_verifier: E-07; reviewed_partial_local_regressions_green_pending_full_control_verification: E-08, ET-04; blocked_missing_scenario_proof: ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09; reviewed_partial_no_full_workflow_acceptance: ER-01, ER-02, ER-03, ER-04, ER-05, ER-06.

[DOĞRULANDI] Phase5: blocked_no_complete_task_measurement: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19; reviewed_partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30; reviewed_partial_focus_regression_green_full_keyboard_journeys_pending: G-20; blocked_no_scale_or_timing_measurement: UP-01, UP-02, UP-03, UP-04, UP-05; reviewed_partial_no_full_workflow_acceptance: ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked_no_complete_feature_acceptance: F-31, F-32, F-33, F-34, F-35, F-36.

[DOĞRULANDI] Phase6: completed_sample_execution: 10.1, 10.2, 10.3, 10.5; open_partial: 10.4, 10.6, 10.7; blocked_full_benchmark: 10.8.

[DOĞRULANDI] Phase7: reviewed_partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11; blocked_no_soak: P-03; blocked_no_safe_fault_harness: P-06; not_applicable_relational_db: P-08; blocked_no_scale_fixture: P-09.

[DOĞRULANDI] Phase8: reviewed_partial_raw_records_only: CT-01; reviewed_partial: CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08; blocked_product_legal_review: CT-09; failed_needs_human: CT-10.

[DOĞRULANDI] Phase9: reviewed_partial_targeted_browser_contracts_green_hosted_ci_unverified: T-01; reviewed_partial_historical_coverage: T-02; blocked_no_complete_detector_fixture_mapping: T-03; blocked_no_hosted_ci_proof: T-04; blocked_no_flaky_rate: T-05; reviewed_partial: T-06, T-07, T-08; blocked_owner_process: T-09; blocked_disclosure_policy_proof: T-10.


[DOĞRULANDI] Current total10 findings: P0=3/P1=4/P2=1/P3=2. Eight local tested implementations retained (seven product fixes plus AUD-0009 grouped fixture repair); fix_proposed8, needs_human2 (AUD-0005 provenance and new AUD-0011), verified_closed0, ordinary open0, blocked0. AUD-0011 is unimplemented. Formal release acceptance remains incomplete.

[DOĞRULANDI] This round changes audit records/lab artifacts only. Non-audit dirty-baseline SHA comparison shows0 changed files; no production/test/GT expectation/dependency alteration. Selected reading139/1241 original files;1102 unread, per-file reasons in artifacts/round5-20261113/reading-scope.json. Latest source-bound selected suite48 distinct pass/0 fail/1 ignored; prior full3126/0/87 plus dev5 and quality results are historical Round4, not rerun here. Commands/results: artifacts/round5-20261113/checks.json.


## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Earlier counts/results below are historical; the Round5 record above supersedes aggregate status. Raw evidence is preserved.

# Round5 in progress — 2026-11-13

[DOĞRULANDI] Continuing subprocess/filesystem selected controls plus a new owned SQLite application benchmark. No product change. Source/status hashes saved under artifacts/round5-20261113/. New lab source/manual SQL ground truth must be fixed before scanner predictions. Prior9 findings/8 local implementations retained; no full-acceptance claim.

# Round4 current audit status — 2026-11-13

[DOĞRULANDI] **9 confirmed audit findings: P0=3/P1=3/P2=1/P3=2. Eight tested local implementations: seven product fixes plus one grouped fixture repair.** Lifecycle fix_proposed8, needs_human1 (dictionary provenance), verified_closed0, ordinary open0, blocked0. All9 remain unresolved for formal release acceptance. New AUD-0010 P1: provider API key disclosed in report/task export configuration, now blanked only at those output boundaries.

[DOĞRULANDI] Final complete isolated offline Rust run **3126 product passed/0 failed/87 ignored; dev5/5 passed**, after all current source changes. Fresh fixture peer built and explicitly bound. Clippy all-targets -D warnings, fmt/diff pass. Three permanent export/schema/runtime-preservation tests pass; identical valid tests on original sources fail3/3. Actual PDF creation + local text extraction gives original RED1/fixed GREEN1, with ordinary text and live credential controls. This is a separate method in the same session, not external verification. [Commands/raw results](artifacts/round4-20261113/checks.json), [finding](remediation/AUD-0010/finding.md).

[DOĞRULANDI] Current-source synthetic SQL oracle10 fixtures×5:50/50 expected decisions, positive/negative controls active,0 transport failures; narrow TPR/FPR/precision deltas0. Original GT/fixture SHA256 preserved. Baseline already contained two early fixes; not an all-findings pristine baseline. CSV10 actual encoding variants plus real inventory download pass; UI183 empty/populated view contract pass. These are not class exploit precision, real spreadsheet evaluation or WCAG acceptance.

[DOĞRULANDI] Only src/advanced.rs, src/api.rs and src/report.rs changed this round, including their regression tests. User edits preserved against dirty snapshots; live credentials/persistence/backup/auth/scope/GT/dependencies unchanged. Known secret field shape remains a string, blank in exports; every other option remains identical. Source proof/diff: [artifacts/round4-20261113/source-preservation.json](artifacts/round4-20261113/source-preservation.json). No real target, provider request, user export deletion/key rotation, commit, merge or deployment.

[DOĞRULANDI] Read scope **135/1241 original files**, selected excerpts/metadata; **1106 unread**, reasons [artifacts/round4-20261113/reading-scope.json](artifacts/round4-20261113/reading-scope.json). Six previously authored source/test files excluded from original denominator. Earlier targeted frontend fixture failures remain resolved with original assertions intact. Global source Gitleaks still3 identical masked alerts (one fixture/two recovered constants requiring triage), narrow Semgrep3 rules56 hints; no suppression or clean global SAST/SCA claim. Historical four Samba fixture setup failures/seven unrun optional tests remain recorded.

[DOĞRULANAMADI] Full independent V1–V9, hosted CI, license terms, fresh advisory data, pinned application class benchmark/replay/audit-chain, full human tasks/WCAG/scale/soak/fault tests and two fresh full audits remain incomplete. Existing exported files were not retroactively scrubbed; authorized storage/state/backup policies outside this boundary remain unassessed in full. Earlier rejected AUD-0004 verifier activity was not retried/relabelled; no current separate-verifier result is fabricated.

## Phase control ID dispositions

[DOĞRULANDI] Phase0: completed with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10; open/partial: none; blocked: none; N/A: none.

[DOĞRULANDI] Phase1: completed with limits: none; open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17; blocked: S-12; N/A: S-13, S-18.

[DOĞRULANDI] Phase2: completed with limits: none; open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04; blocked: none; N/A: none.

[DOĞRULANDI] Phase3: completed with limits: none; open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5; blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6; N/A: none.

[DOĞRULANDI] Phase4: completed with limits: none; open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09; N/A: none.

[DOĞRULANDI] Phase5: completed with limits: none; open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36; N/A: none.

[DOĞRULANDI] Phase6: completed with limits: 10.1, 10.2, 10.3, 10.5; open/partial: none; blocked: 10.4, 10.6, 10.7, 10.8; N/A: none.

[DOĞRULANDI] Phase7: completed with limits: none; open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11; blocked: P-03, P-06, P-09; N/A: P-08.

[DOĞRULANDI] Phase8: completed with limits: none; open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10; blocked: CT-09; N/A: none.

[DOĞRULANDI] Phase9: completed with limits: none; open/partial: T-01, T-02, T-06, T-07, T-08; blocked: T-03, T-04, T-05, T-09, T-10; N/A: none.



## Previous delivery retained — aggregate status superseded

[DOĞRULANDI] Prior counts/results below are historical; the current round above supersedes aggregate status. Raw previous evidence remains intact.

# Round4 in progress — 2026-11-13

[DOĞRULANDI] Continuing S-03/S-07 report/export review. Dirty source hashes/status saved in artifacts/round4-20261113/. Investigating whether declared provider API keys reach exported configuration; no new finding before actual RED. Existing eight findings/seven local implementations retained.

# Round3 current audit status — 2026-11-13

[DOĞRULANDI] **8 findings: P0=3/P1=2/P2=1/P3=2. Seven local tested implementations: six product fixes plus one grouped test-fixture repair (AUD-0009).** Formal lifecycle fix_proposed7, needs_human1, verified_closed0, ordinary open0, blocked0. All8 remain unresolved for formal release acceptance; dictionary license provenance AUD-0005 remains needs_human. This round did not add a product vulnerability or alter product code.

[DOĞRULANDI] The previously failing planner contract and a nearby inventory-options contract are now **RED→GREEN** with **every original assertion line preserved byte-for-byte and in relative order**. Setup uses required audit/custom-account/UDP prerequisites and production serialization. Planner adds8 absent/revoked-audit checks; inventory adds4 audit-enabled positive checks while retaining rejected-invalid-factory/default and no-task-POST checks. Existing scan-selection and scan-focus tests pass, so **all four targeted browser scripts passed**. Original source/test bytes and failed logs remain; replay of the original planner bytes still fails. This is not a claim that every frontend script passes. [Commands/results](artifacts/round3-20261113/checks.json), [assertion preservation](artifacts/round3-20261113/assertion-preservation.json).

[DOĞRULANDI] Only tests/native_target_planner_browser.cjs and tests/native_inventory_options_browser.cjs changed against this round's dirty baseline. **Product/Rust code, dependencies, GT, user changes and prior six fixes unchanged.** No production consent gate was disabled. No scans, real task worker, external service call, commit, merge or deployment. Relevant syntax, diff and focused secret scans pass. Source comparison: [artifacts/round3-20261113/source-preservation.json](artifacts/round3-20261113/source-preservation.json).

[DOĞRULANDI] Prior complete offline Rust3123 passed/0 failed/87 ignored +dev5/5, Clippy and bounded benchmark evidence remain valid historical results for unchanged product code; **they were not rerun in this fixture-only round**. Earlier four Samba setup failures/seven unrun optional fixtures, global3 secret-scan alerts, advisory freshness and broad benchmark/a11y/soak limitations remain. Current original inspection scope **133/1241 selected excerpts/metadata;1108 unread**, reasons in [artifacts/round3-20261113/reading-scope.json](artifacts/round3-20261113/reading-scope.json). Six authored source/regression files are outside the original denominator.

[DOĞRULANAMADI] Complete T-01/hosted CI, independent V1–V9 closure, full pinned class benchmark and replay/audit-chain, human tasks/WCAG, large-scale/soak/fault tests and two fresh complete audits remain outstanding. Reviewer completed the planner diagnosis/proposal; its adjacent inventory review ended at a usage limit without a final verdict. Parent-completed testing is not external verification. The earlier rejected AUD-0004 verifier action was not retried or reclassified as successful.

## Current phase control dispositions

[DOĞRULANDI] Phase0: completed with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10; open/partial: none; blocked: none; N/A: none.

[DOĞRULANDI] Phase1: completed with limits: none; open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17; blocked: S-12; N/A: S-13, S-18.

[DOĞRULANDI] Phase2: completed with limits: none; open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04; blocked: none; N/A: none.

[DOĞRULANDI] Phase3: completed with limits: none; open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5; blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6; N/A: none.

[DOĞRULANDI] Phase4: completed with limits: none; open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09; N/A: none.

[DOĞRULANDI] Phase5: completed with limits: none; open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36; N/A: none.

[DOĞRULANDI] Phase6: completed with limits: 10.1, 10.2, 10.3, 10.5; open/partial: none; blocked: 10.4, 10.6, 10.7, 10.8; N/A: none.

[DOĞRULANDI] Phase7: completed with limits: none; open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11; blocked: P-03, P-06, P-09; N/A: P-08.

[DOĞRULANDI] Phase8: completed with limits: none; open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10; blocked: CT-09; N/A: none.

[DOĞRULANDI] Phase9: completed with limits: none; open/partial: T-01, T-02, T-06, T-07, T-08; blocked: T-03, T-04, T-05, T-09, T-10; N/A: none.



## Preserved previous delivery — superseded aggregate status

[DOĞRULANDI] Earlier failures/counts below are historical. This round supplies the corrected fixture evidence above; prior raw failures are retained.

# Round3 in progress — 2026-11-13

[DOĞRULANDI] User requested continued audit. Investigating unchanged native-target-planner test failure, its setup prerequisites and actual production serialization. No product/test changes yet; pre-round dirty hashes/status saved under artifacts/round3-20261113/. Seven existing findings/six tested fixes retained; no formal closure assumed.

# Follow-up audit results — 2026-11-13

[DOĞRULANDI] **7 confirmed findings: P0=3, P1=2, P2=1, P3=1. Six fixes implemented with RED→GREEN; license provenance AUD-0005 unchanged. Formal lifecycle: fix_proposed6, needs_human1, verified_closed0, ordinary open0, blocked0.** All7 remain unresolved for formal release acceptance. This follow-up added AUD-0007 (P1 ambient curl config) and AUD-0008 (P3 wizard focus); source/test changes limited to those proven defects.

[DOĞRULANDI] Latest complete offline isolated Rust run **3123 passed/0 failed/87 ignored; dev5/5**; Clippy all targets -D warnings, cargo fmt and git diff checks pass. All semantic changes are included in that full run. A subsequent single whitespace-only array formatting change has its own exact-diff proof, passing targeted curl tests and Clippy; the full suite was not needlessly repeated for formatting. Original four code fixes retain their evidence. New curl probes2/2 real-transport regressions and optional constructors3/3 hermetic argument/response tests pass. GUI focus3 cases and existing scan-selection contract pass. Product-design sample110 screenshots has0 overflow/errors. **The existing native-target-planner browser contract still fails at line37, identically on saved pre-follow-up UI; a separate change-event variant also fails. It was not modified, weakened or counted as passing.** Its intended native-option contract needs further owner/developer review; no new product defect is asserted without valid interaction/root cause proof.

[DOĞRULANDI] New scope entry tests replay RED0/3 on original policy, GREEN3/3 on fixed policy for HTML aliases, redirects and sitemap entries, all with live public requests and0 transport failures. Separate API fixture9 tests pass, including23 negative HTTP variants and5 live positives; no scan workers started. GUI keyboard samples cover108 modal Tab operations/3 dialogs,168 Tab operations/7 routes and5 reflow widths; full keyboard tasks/WCAG/SUS remain unmeasured. Raw outputs: [artifacts/followup-20261113/checks.json](artifacts/followup-20261113/checks.json), [API](artifacts/followup-20261113/api/report.md), [GUI](artifacts/followup-20261113/gui/report.md).

[DOĞRULANDI] Final current-source synthetic oracle predictions50/50 match unchanged10 fixtures×5: boolean TP5/TN25, timing TP5/TN15, FP0/FN0, narrow TPR/FPR/precision deltas0. This is not general class/exploit precision. Continuation baseline already had two earlier fixes; it is not a pristine pre-audit baseline. A bounded10000-service state benchmark used2GiB address-space/60CPU-second/120-second wall limits and3 samples; it is not100k findings or soak acceptance.

[DOĞRULANDI] Read scope **132/1241 original files**, selected excerpts/metadata; **1109 unreviewed**, per-file reasons [artifacts/followup-20261113/reading-scope.json](artifacts/followup-20261113/reading-scope.json). Six authored source/regression files excluded from the original denominator. Existing user edits preserved against saved dirty hashes/snapshots; [source mapping/diff](artifacts/followup-20261113/source-preservation.json). No dependency/fixture/ground-truth change, removed assertion, suppression, commit, merge or deployment.

[DOĞRULANAMADI] Formal closure/hosted CI/current advisory freshness, full pinned class benchmark, replay/audit-chain, human tasks/WCAG, larger scale/soak/fault tests and two fresh complete audits remain outstanding. Dictionary license terms are still absent. The earlier AUD-0004 separate-verifier action was rejected automatically for possible cybersecurity risk; that action was not retried or represented as an independent PASS. New AUD-0007 separate verification is a different finding with local/mock transport only; no final release approval is inferred.

## Control ID dispositions by phase

[DOĞRULANDI] Phase0: completed with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10; open/partial: none; blocked: none; N/A: none.

[DOĞRULANDI] Phase1: completed with limits: none; open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17; blocked: S-12; N/A: S-13, S-18.

[DOĞRULANDI] Phase2: completed with limits: none; open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04; blocked: none; N/A: none.

[DOĞRULANDI] Phase3: completed with limits: none; open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5; blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6; N/A: none.

[DOĞRULANDI] Phase4: completed with limits: none; open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09; N/A: none.

[DOĞRULANDI] Phase5: completed with limits: none; open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, G-20, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36; N/A: none.

[DOĞRULANDI] Phase6: completed with limits: 10.1, 10.2, 10.3, 10.5; open/partial: none; blocked: 10.4, 10.6, 10.7, 10.8; N/A: none.

[DOĞRULANDI] Phase7: completed with limits: none; open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11; blocked: P-03, P-06, P-09; N/A: P-08.

[DOĞRULANDI] Phase8: completed with limits: none; open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10; blocked: CT-09; N/A: none.

[DOĞRULANDI] Phase9: completed with limits: none; open/partial: T-01, T-02, T-06, T-07, T-08; blocked: T-03, T-04, T-05, T-09, T-10; N/A: none.



## Historical results retained from the previous delivery

[DOĞRULANDI] Prior statuses and counts below are historical; the current follow-up above supersedes them. Prior raw evidence is retained.

# Follow-up in progress — 2026-11-13

[DOĞRULANDI] User requested further work after the tested implementation delivery. Dirty source hashes/status recorded in artifacts/followup-20261113/. Continuing new boundary/keyboard/scope-entry checks using owned fixtures only. Previous four fixes and all user changes retained; no closures assumed. Prior complete results follow.

# Current audit disposition — 2026-11-13

[DOĞRULANDI] Five confirmed findings: **P0=3, P1=1, P2=1, P3=0**. **Four code fixes have executed RED→GREEN evidence** (AUD-0001/0002/0004/0006); AUD-0005 requires supplied dictionary license/provenance information. Formal statuses: **fix_proposed=4, needs_human=1, verified_closed=0, ordinary open=0, blocked=0**. All five remain open for formal release acceptance. A tested implementation is distinguished from Section17 independent closure.

[DOĞRULANDI] Final complete offline isolated run: **3118 product tests passed, 0 failed, 87 ignored; developer tool 5/5 passed**. This is a single green full run after the final redaction patch, not an aggregate of failed runs. Clippy all-targets with warnings denied, cargo fmt check and git diff check pass. Additional ignored tests: **80 distinct attempted, 76 passed, 4 fixture setup failures; 7 not run**. Four signed Samba fixtures remain blocked by private passdb/user-namespace setup; a root-mapped representative retry also failed setup. No assertions or ground truth were weakened. Logs and actual child statuses: [artifacts/continuation-20261112/checks.json](artifacts/continuation-20261112/checks.json).

[DOĞRULANDI] Final synthetic differential-decision benchmark: unchanged10 SQL fixtures ×5 repeats/version, boolean TP5/TN25/FP0/FN0 and timing TP5/TN15/FP0/FN0 in both versions; TPR/FPR/precision deltas0 **only for these synthetic decisions**. Confirmed exploit/class-level precision is not measured. Five-route CDP accessible-name sample:156 interactive-node observations,0 unnamed; this is not WCAG conformance or human SUS. Small production-path state benchmark covers100/1000 services,3 samples, not100k findings or soak.

[DOĞRULANDI] Original inspection denominator retained: **119/1241 files** received selected excerpts/metadata review; **1122 not manually inspected**, with per-file reasons in [artifacts/continuation-20261112/reading-scope.json](artifacts/continuation-20261112/reading-scope.json). Three authored regression/broker files are separately listed, excluded from the original denominator. Automated inventory/hash coverage is not manual audit coverage. Existing user changes preserved; changes limited to verified remediation, regression tests and requested reports. No commit, merge, publish or deployment.

[DOĞRULANAMADI] Complete fresh verifier V1–V9 decisions, hosted CI, broad GT benchmark, full WCAG/human tasks, scale/soak/fault tests, current advisory freshness and two fresh full re-audits remain outstanding. Scope verifier produced independent RED/GREEN logs but ended at usage limit without a V9 verdict; parent-executed verifier-authored variants are explicitly identified. AUD-0004 separate-verifier action was automatically rejected for possible cybersecurity risk. Neither is an external completed verification.

## Current phase control dispositions

[DOĞRULANDI] Phase0: completed with limits: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10; open/partial: none; blocked: none; N/A: none.

[DOĞRULANDI] Phase1: completed with limits: none; open/partial: S-01, S-02, S-03, S-04, S-05, S-06, S-07, S-08, S-09, S-10, S-11, S-14, S-15, S-16, S-17; blocked: S-12; N/A: S-13, S-18.

[DOĞRULANDI] Phase2: completed with limits: none; open/partial: L-01, L-02, L-03, L-04, L-05, C-01, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04; blocked: none; N/A: none.

[DOĞRULANDI] Phase3: completed with limits: none; open/partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5; blocked: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6; N/A: none.

[DOĞRULANDI] Phase4: completed with limits: none; open/partial: E-01, E-02, E-05, E-06, E-08, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: E-03, E-04, E-07, ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09; N/A: none.

[DOĞRULANDI] Phase5: completed with limits: none; open/partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30, ER-01, ER-02, ER-03, ER-04, ER-05, ER-06; blocked: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, G-20, UP-01, UP-02, UP-03, UP-04, UP-05, F-31, F-32, F-33, F-34, F-35, F-36; N/A: none.

[DOĞRULANDI] Phase6: completed with limits: 10.1, 10.2, 10.3, 10.5; open/partial: none; blocked: 10.4, 10.6, 10.7, 10.8; N/A: none.

[DOĞRULANDI] Phase7: completed with limits: none; open/partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11; blocked: P-03, P-06, P-09; N/A: P-08.

[DOĞRULANDI] Phase8: completed with limits: none; open/partial: CT-01, CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08, CT-10; blocked: CT-09; N/A: none.

[DOĞRULANDI] Phase9: completed with limits: none; open/partial: T-01, T-02, T-06, T-07, T-08; blocked: T-03, T-04, T-05, T-09, T-10; N/A: none.



## Historical record — superseded status, retained evidence

[DOĞRULANDI] The text below records earlier work. Current disposition and test results are above; earlier statements of missing fixes/tests are historical.

# Current audit status — 2026-11-12

[DOĞRULANDI] Phases0–9 and requested reports were handled sequentially in this work session, with explicit partial/blocked/not-applicable controls. **This is a bounded audit, not complete plan acceptance or release approval.** Five confirmed records: **P0=3, P1=1, P2=1, P3=0**. Two local fixes applied/tested (AUD-0002/AUD-0004); three unimplemented (AUD-0001/AUD-0005/AUD-0006). **Verified closures0; lifecycle needs_human5; ordinary open0; blocked0.** All five remain unresolved for release; blocked verifier activity is recorded separately.

[DOĞRULANDI] Permanent source changes: fresh per-capture Chromium context + regression; anonymous retained wire assignment masking + regression. Existing user changes retained; only two originally dirty source files changed versus session baseline, plus one new test file. No commit/merge/publish/deploy; no dependency, ground truth, old assertion or suppression change.

[DOĞRULANDI] Final validation: freshly rebuilt direct-product full run **3113 passed / 1 failed / 87 ignored**. The one failure was missing `cumo-dev` fixture peer after the /tmp environment transition. `cargo build --offline --locked --bin cumo-dev --target-dir /tmp/cumo-audit-final` rebuilt the peer; the **same failed HTTPS test then passed 1/1** with CUMO_DEV_BINARY explicitly bound. Thus **3114 distinct active product tests were observed passing across the full run and exact recheck**, not in one all-green full run. Fresh `cargo test --offline --locked --bin cumo-dev ...` passed **5/5**. The earlier direct hashed dev-binary selection chose a normal CLI and returned exit1; it was a runner setup error, preserved and not counted as a failed/passed unit test. Logs: product-final.log, fixture-peer-rebuild.log, https-fixture-recheck.log, dev-final-recheck.log, dev-cargo-final.log. No existing test was skipped or weakened to resolve these setup failures.

[DOĞRULANDI] Final Clippy/rustfmt/Node syntax, seven Node contracts, three browser scripts, five SQL fixture repeats and four bounded resilience samples passed. 87 ignored product tests remain unexecuted with fixture reasons. Secret scan3 alerts: one synthetic fixture and two unverified recovered constants; no universal clean secret/SAST gate claim. Separate AUD-0004 verifier action was automatically rejected for possible cybersecurity risk; no independent result was fabricated.

[DOĞRULANDI] Read scope **119/1241 selected excerpts/metadata**, not full-file audits; unread1122 with per-file reasons. Original Phase0 reports/artifacts and original user diff preserved. AUD-0003 helper-only candidate was withdrawn; actual-engine deny-prefix bypass is AUD-0006. [DOĞRULANAMADI] Full class metrics, a11y/SUS, long-run/fault/scale, audit-chain/replay and fresh-session closure are outstanding; scorecard provisional, final total unmeasured.

Reports: [roadmap/scorecard/gates](10-consolidated-roadmap.md), [ledger](11-remediation-ledger.md), [findings](findings.json), [commands/results](artifacts/session-20261112/checks.json), [control dispositions](artifacts/session-20261112/control-checklist.json), [artifact index](artifacts/session-20261112/README.md). Next action: owner-approved scope canonicalization/egress design, fresh verification of two tested patches, license provenance decision, then full pinned GT benchmark and two fresh audits. No remaining decision was silently accepted.

## Preserved chronological progress

# Denetim ilerlemesi

Son güncelleme: 2026-11-12 · Proje: Cumo 0.1.0 · Kaynak: [AUDIT_PLAN.md](AUDIT_PLAN.md).

## Son oturum — Faz 0

Durum: **Faz 0 yürütüldü; keşif/envanter raporu ve ölçüm kanıtları hazır.** Tamamlanan kontrol çalışmaları: **0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10**. Kontrol bazındaki kapsam/sınırlamalar [faz raporunda](00-architecture-and-inventory.md#kontrol-teslimleri).

- [DOĞRULANDI] Mimari, giriş noktaları, güven sınırları, config/env/risk ve modül envanterleri üretildi.
- [DOĞRULANDI] 1241 dosya otomatik ölçüldü/hash'lendi; 90 dosyada seçili alıntı/sembol/metadata incelemesi yapıldı. Tam dosya/satır satır güvenlik incelemesi iddia edilmiyor.
- [DOĞRULANDI] CycloneDX 1.5 SBOM: 72 component; uygulama + 11 Rust bağımlılığı, fixture kökü + 59 npm paketi. Sistem/opsiyonel araçlar raporda ayrıca listeli.
- [DOĞRULANDI] Güncel ürün ve cumo-dev derlendi. Gerçek ürün stdio/API başlangıcı, CLI smoke all ve loopback web motoru smoke testi geçti.
- [DOĞRULANDI] İlk ana Rust koşusu: 3110 geçti / 2 düşük port fixture permission hatası / 87 ignored. İki test doğru namespace sysctl ayarıyla ayrı tekrar koşularında geçti. Toplam 3112 farklı etkin ürün testinin geçtiği gözlendi; tek tam koşuda sıfır hata sonucu yok. Dev paketinde ayrıca 5/5 geçti.
- [DOĞRULANDI] Yedi Node sözleşme kontrolü ve dört Chromium test betiği geçti. Sekiz görsel saklandı.
- [DOĞRULANDI] LLVM satır coverage: repo %85.04, src %86.46, web_scanner %93.65. Test kodu dahildir; production-only/kritik yol kapsamı veya JS coverage değildir. CLI smoke normal binary kullandığından oranlara dahil değildir.
- [DOĞRULANDI] Yeni kanıtlanmış denetim bulgusu kaydedilmedi; `findings.json` boş listeyle başlatıldı. Bu bir güvenlik onayı değildir.

## Çıktılar

- [Faz 0 raporu](00-architecture-and-inventory.md)
- [Makine okunur bulgular](findings.json)
- [Komut sonuçları ve ham log referansları](artifacts/checks.json)
- [SBOM](artifacts/sbom.json), [bağımlılık/lisans tablosu](artifacts/dependency-inventory.md)
- [Dedektör/native modül tablosu](artifacts/detector-inventory.md)
- [Yapılandırma/env/risk tablosu](artifacts/configuration-inventory.md)
- [Coverage özeti](artifacts/coverage-summary.json), [tam LLVM özeti](artifacts/coverage.json)
- [Okuma kapsamı / okunmayan dosyalar](artifacts/reading-scope.json)
- [Atlanan 87 test ve gerekçeleri](artifacts/ignored-tests.json)
- [Kaynak değişmezliği ve artefakt doğrulaması](artifacts/verification.json)

## Sınırlamalar ve kalan işler

[DOĞRULANAMADI] 87 ignored test, bütün Node/browser dosyaları, özel daemon/DC/Juice Shop fixture'ları, normal HTTP sunucusu → queue → worker canlı taraması, release build ve production-only coverage bu oturumda tamamlanmış kontroller olarak sayılmadı. Stdio başlangıcı ve motor smoke testi ayrı ayrı doğrulandı. CI hizmetinin repo dışı tanımı incelenmedi. Raporun 0.10 bölümünde ürün kapsamı, Confirmed semantiği, retention/lisans/sahiplik ve katalog sayısı soruları var.

Faz 0 için çözülmemiş yürütme bloklayıcısı yok. İlk sandbox netlink engeli, izinli özel ağ koşusuyla aşıldı; düşük port fixture kurulumu ayrı doğrulandı. Kaynak değişikliği veya güvenlik açığı düzeltmesi yapılmadı.

**Sıradaki oturum: Faz 1 — Tarayıcının kendi güvenliği, S-01…S-18.** Önce bu dosya ve faz raporunu oku. Özellikle LAN ürün kapsamıyla S-09'un nasıl uygulanacağını, tüm request yollarının scope gate'ini ve target-data → GUI/report sink'lerini doğrula. Yalnızca yerel yetkili lab; normal sunucu startup'ının background NVD güncellemesini göz önünde bulundur. Düzeltme gerekiyorsa Bölüm 17 protokolü ayrı oturumda uygulanmalı.

Faz 1–9 ve konsolidasyon henüz yürütülmedi. Puan kartı ve yayın kapıları değerlendirilmedi.

## Yeniden çalıştırma

Audit helper'ları `artifacts/` altındadır; ürün runtime bağımlılığı değildir. Python 3 yalnızca bu oturumun ölçüm/rapor üretiminde kullanıldı. Ürün/geliştirme aracının Rust mimarisi değiştirilmedi.

```sh
cargo metadata --offline --locked --format-version 1 > docs/audit/artifacts/cargo-metadata.json
cargo build --offline --locked --bins --target-dir /tmp/cumo-phase0-target
python3 docs/audit/artifacts/run-phase0-checks.py test-build
python3 docs/audit/artifacts/run-phase0-checks.py tests
python3 docs/audit/artifacts/run-phase0-checks.py contracts
python3 docs/audit/artifacts/run-phase0-checks.py smoke
python3 docs/audit/artifacts/run-phase0-checks.py browser
python3 docs/audit/artifacts/coverage-phase0.py
```

Private network namespace için unshare/netlink izni, ip/setpriv/sysctl; browser için mevcut Playwright/Chromium gerekir. Helper `lab()` yalnızca yeni namespace'in loopback ve düşük port ayarını yapar; ardından capability'leri düşürür. Önceki ham kanıtları saklamak için yeniden koşudan önce ayrı artefakt dizini/snapshot kullanılmalı: log isimleri sabittir, `checks.json` ise kayıt ekler. `inventory-phase0.py` sonraki çalışma ağacını yeniden ölçer; bu oturumun hash baseline'ı yerine sessizce geçirilmemeli.

## 2026-11-12 — Same-session continuation baseline

[DOĞRULANDI] Plan read; previous Phase 0 artifacts preserved. Working tree has 24 modified tracked files; baseline hashes, status and user diff are preserved in `artifacts/session-20261112/`. No commit/merge/deploy authorized. Phases 1–9 will run sequentially; incomplete controls remain explicitly open/blocked, never inferred passed. Browser screenshots use a different transport from isolated web discovery and require separate checks.

### Phase 1 checkpoint

[DOĞRULANDI] Reviewed S-01…S-18 with explicit partial/blocked coverage in `01-self-security-report.md`. Failed/open: S-01, S-05, S-15. Sampled: S-02/03/04/06/07/08/10/11/14/16/17. Blocked: fresh SCA S-12; exhaustive runtime variants. Not applicable: workspace SQL S-13, Docker S-18; S-09 private-address ban conflicts with documented LAN purpose. Two P0 findings reproduced locally. AUD-0002 RED exit 101 recorded; one minimal context-isolation fix being tested. AUD-0001 requires transport design review. No control is marked fully passed from sampling.

[DOĞRULANDI] Phase 1 exit: AUD-0002 RED 101 → GREEN 0. Await independent variants/full gates; no verified closure. S-12 offline cached Rust audit executed, freshness blocked. Proceeding to Phase 2 L/C/A/H/D/M/ST and edge cases.

### Phase 2 checkpoint

[DOĞRULANDI] Report: `02-engine-logic-report.md`.
- failed: L-01, L-02, C-01.
- reviewed_partial: L-03, L-04, L-05, C-02, C-03, C-04, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-12, A-01, A-02, A-03, A-04, A-05, A-06, H-01, H-02, H-03, H-04, H-05, H-06, H-07, D-01, D-02, D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-10, D-11, D-12, D-13, D-14, D-15, D-16, M-01, M-02, M-03, M-04, ST-01, ST-02, ST-03, ST-04.

### Phase 3 checkpoint

[DOĞRULANDI] Report: `03-coverage-matrix.md`.
- reviewed_partial: A1, A2, A3, A4, A5, A6, A7, B1, B2, B3, B6, B7, B8, B9, B10, C1, C2, C3, C4, C5, C8, D1, D2, D4, D8, D9, D12, D13, D14, E1, E2, E3, E4, E5.
- blocked_no_capability_proof: A8, B4, B5, C6, C7, C9, D3, D5, D6, D7, D10, D11, E6.

### Phase 4 checkpoint

[DOĞRULANDI] Report: `04-evidence-and-logging-report.md`.
- reviewed_partial: E-01, E-02, E-05, E-06, E-09, E-10, E-11, E-12, E-13, E-14, E-15, E-16, E-17, E-18, ET-04, ET-07.
- blocked_no_full_replay_measurement: E-03.
- blocked_no_second_machine: E-04.
- blocked_no_chain_verifier: E-07.
- failed_fix_pending_full_verification: E-08.
- blocked_missing_scenario_proof: ET-01, ET-02, ET-03, ET-05, ET-06, ET-08, ET-09.

### Phase 5 checkpoint

[DOĞRULANDI] Report: `05-gui-ux-report.md`.
- blocked_no_complete_task_measurement: G-01, G-02, G-03, G-04, G-08, G-09, G-10, G-11, G-14, G-17, G-18, G-19, G-20.
- reviewed_partial: G-05, G-06, G-07, G-12, G-13, G-15, G-16, F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10, F-11, F-12, F-13, F-14, F-15, F-16, F-17, F-18, F-19, F-20, F-21, F-22, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-30.
- blocked_no_scale_or_timing_measurement: UP-01, UP-02, UP-03, UP-04, UP-05.

### Phase 6 checkpoint

[DOĞRULANDI] Report: `06-detection-benchmark-report.md`.

[DOĞRULANDI] Phase 6 has no explicit control IDs in the plan: Sections 10.1–10.8 evaluated. Completed execution: five local SQL fixture suite repeats. Open/blocked: full pinned app lab, class metrics, reference comparison, mutation campaign and final benchmark eligibility. Not applicable: no unauthorized external training/production target used.

### Phase 7 checkpoint

[DOĞRULANDI] Report: `07-performance-resilience-report.md`.
- reviewed_partial: P-01, P-02, P-04, P-05, P-07, P-10, P-11.
- blocked_no_soak: P-03.
- blocked_no_safe_fault_harness: P-06.
- not_applicable_relational_db: P-08.
- blocked_no_scale_fixture: P-09.

### Phase 8 checkpoint

[DOĞRULANDI] Report: `08-content-report.md`.
- reviewed_partial_raw_records_only: CT-01.
- reviewed_partial: CT-02, CT-03, CT-04, CT-05, CT-06, CT-07, CT-08.
- blocked_product_legal_review: CT-09.
- failed_needs_human: CT-10.

[DOĞRULANAMADI] The first full-suite rerun was interrupted around an environment/permission host transition and has no terminal AUDIT_RESULT. Its partial log is preserved; it is not counted as a pass. A fresh bounded isolated full-final run follows on user continuation.

### Phase 9 checkpoint

[DOĞRULANDI] Report: `09-test-ci-docs-report.md`.
- reviewed_partial: T-01, T-06, T-07, T-08.
- reviewed_partial_historical_coverage: T-02.
- blocked_no_complete_detector_fixture_mapping: T-03.
- blocked_no_hosted_ci_proof: T-04.
- blocked_no_flaky_rate: T-05.
- blocked_owner_process: T-09.
- blocked_disclosure_policy_proof: T-10.

[DOĞRULANDI] Supplementary controls: ER-01…ER-06 reviewed partially in Phases4/5; F-31…F-36 blocked pending feature acceptance. Phase6 Section10.1–10.8 references recorded (the plan provides no separate benchmark control IDs). Phase0 execution status retained as historical evidence with original limitations.

[DOĞRULANDI] Final call-chain review withdrew AUD-0003: full-site explicitly removes subtree restriction. Its helper-only RED is not proof of a reachable runtime subtree bypass. Candidate/artifacts preserved separately, excluded from verified totals. Actual engine deny-prefix handling is being tested separately.

[DOĞRULANDI] AUD-0006 replaces the withdrawn helper-only hypothesis with a **real engine** deny-path bypass: /private literal denied, /public healthy, /%70rivate requested and denied-resource fixture served, requests3, RED exit101. Five confirmed records now comprise AUD-0001/0002/0004/0005/0006; AUD-0003 not counted. No policy code change; canonicalization review needs_human.
