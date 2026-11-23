# AUD-0004 Round10 fifth follow-up — 2026-11-16 (bound honesty review)

[DOĞRULANDI] **Beşinci doğrulama `FAIL` verdi** — ama farklı bir gerekçeyle: ölçüm değil, **iddia** yanlıştı. Verifier'ın bulguları:

| Kontrol | Sonuç |
|---|---|
| (a) Gerçek `redact_secrets` mi? | **SOUND** — yardımcı yok, gerçek fonksiyon |
| (b) `covered()` doğru mu? | **SOUND** — daha güçlü oracle ile 1566 tekrar denendi, 0 hata |
| (c) 87 anahtar gerçek mi? | **ÇOĞUNLUKLA** — `iban`/`ssn` PII (kredensiyel değil), `session`/`pan` sınırda; şişirme yok |
| (d) 21 sıradan anahtar? | **ÇOĞUNLUKLA** — hepsi `META_SUFFIX` ile bitiyor; `token_bucket`, `session_notes`, `cookie_jar` gibi aşırı-redaksiyon örnekleri listede yok |
| (e) `KNOWN_UNCOVERED` gerçek mi? | **HAYIR** — liste 6 kaydı doğru açıklıyor ama gerçek kaçan küme değil |

## Yeni kaçan sınıflar (fixed)

1. **`Şifre` / `ŞİFRE`** — `key_segments` ASCII `to_ascii_lowercase()` kullanıyordu; `Ş` asla `şifre` ile eşleşmiyordu. Türkçe büyük harf **açıkça kapsandı** iddia edilmişti (`:28-29`).
2. **`sifreler`** — Türkçe çoğul; "plural/singular" iddiasıyla çelişiyordu.
3. **`sess_id` / `sessid`** — numaralandırılmış `session_id`/`jsessionid`/`phpsessid` ailesinin bariz kardeşi.

## Uygulanan düzeltme

- `key_segments` artık **Unicode `to_lowercase()`** kullanıyor ve birleşik işaretleri (`U+0300–U+036F`) siliyor → `ŞİFRE` → `şifre`.
- Parça listesi 68 → **74**: `şifreler`, `sifreler`, `parolalar`, `sess`, `sessid`, `sess_id`.
- **Sweep anahtar uzayı büyüdü: 87 → 97 anahtar → 1746 kombinasyon.**
- Beşinci doğrulayıcının bildirdiği dokuz anahtar, adlandırılmış regresyon testine dönüştürüldü (`fifth_verifier_reported_classes_are_closed`), hem `=`/`: `/`:` hem JSON taşıyıcısında.

## GREEN

| Grup | Sonuç |
|---|---|
| `sensitive_evidence` | **24 passed / 0 failed** |
| ANAHTAR UZAYI sweep'i | **7 passed** (1746 kombinasyon, 0 sızıntı) |
| `http_evidence` | 6 / 0 |
| `web_scanner::evidence` | 6 / 0 |

## Dürüstlük düzeltmesi

Verifier'ın haklı olduğu nokta: önceki metin "kapsanamayan her şey `KNOWN_UNCOVERED`'da listelenir" diyordu — bu **yanlıştı**. Artık sınır şöyle ifade ediliyor: sweep **ölçülen** anahtar uzayı için kapsamı kanıtlar; `KNOWN_UNCOVERED` ölçülen uzayda bilinçli istisnaları listeler, tüm olası anahtar uzayını değil.

## Kalan sınırlar (açık)

Etiketsiz yüksek-entropi sır, base64 JSON gövdesi, anahtarsız çıplak değer, keyfi PII, Türkçe dışı yerelleştirilmiş anahtarlar, homoglif evasion (`рassword`), ve `META_SUFFIX` ile biten aşırı-redaksiyon örnekleri (`token_bucket`, `cookie_jar`).

## Karar

`fix_proposed`, `attempts: 5`. Sınıf avı döngüsü **ölçülen sınıra** dönüştü; ancak beş tur beş ayrı kusur bulduğu için `verified_closed` için altıncı tur gerekli. Bu turda bulunanlar P2 (değer `body_prefix`'e ulaşıyor, zarf atlatması yok).

# AUD-0004 Round10 fourth follow-up — 2026-11-15 (key-space sweep)

[DOĞRULANDI] Üç turda her doğrulama yeni bir sınıf buldu; bu sonu gelmeyen bir döngüydü. Bu turda yaklaşım değişti: **rastgele matris yerine sistematik anahtar-uzayı taraması**.

`src/web_scanner/sensitive_evidence_sweep_tests.rs` (7 test):
- **87 kredensiyel anahtar** × 3 ayırıcı (`=`, `: `, `:`) × 6 değer şekli = **1566 kombinasyon**. Hepsi maskelenmeli.
- **21 sıradan anahtar** × 2 ayırıcı × 4 değer = kanıt **bayt-özdeş** kalmalı.
- `KNOWN_UNCOVERED` (6) ve `KNOWN_OVER_REDACTED` (1) kodda **açıkça** listelenir; sınır böylece bir sonraki gözden geçirenin yeniden keşfetmesine bırakılmaz.

## Ölçüm: 606 sızıntıdan 0'a

| Aşama | Sızıntı (1566) | Bozulan sıradan kanıt |
|---|---|---|
| Başlangıç | 606 | 56 |
| Kelime sınırı (`shipping` ≠ `pin`) | 796 → düzeltme | 54 |
| Meta ekler (`password_policy`) | — | 30 |
| Paylaşılan anahtar doğrulayıcı | — | 8 |
| camelCase + `-`/`_` sınırı | 918 → 114 | — |
| Çok-kelimeli parça (joined key) | 486 → 72 | — |
| UTF-8 anahtar (`şifre`) | 72 → **0** | **0** |

## Kök nedenler (dördü de yapısal)

1. **Serbest metin yolu kelime sınırı bilmiyordu** → `shipping: 12.50` içindeki `pin` maskeleniyordu.
2. **Değer şekli kapısı tek-token atamalara uygulanıyordu** → `password: dXNlcjpwYXNz` (rakamsız base64) kaçıyordu. Artık: eşleşen kredensiyel anahtar + tek token = atama, şekli ne olursa olsun maskelenir. Nesir (çok token) için şekil kapısı korunur.
3. **Parça arama camelCase çok-kelimeli anahtarları yakalayamıyordu** (`privateKey` vs `private_key`). Artık `redact_assignments` **atama deseni tarayıcısı**: `key <sep> value` şeklini bulur, anahtar token'ını çıkarır, `key_names_credential` ile karar verir.
4. **`key_segments` hatalıydı**: `-` için hem `_` hem `-` yazıyor, büyük harf dizilerini (`PASSWORD`) tek harfe bölüyordu.

## GREEN

| Grup | Sonuç |
|---|---|
| `sensitive_evidence` | **23 passed / 0 failed** |
| `sensitive_evidence_sweep` | **7 passed / 0 failed** (1566 kombinasyon, 0 sızıntı) |
| `http_evidence` | 6 / 0 |
| `web_scanner::evidence` | 6 / 0 |
| clippy `-D warnings`, fmt | temiz |

## Kapanan belgelenmiş sınır

`pass: letmein` (rakamsız tek kelime) **artık maskeleniyor** — tek-token kuralı sayesinde. Testle sabitlendi.

## Hâlâ kapsam dışı (kodda listeli)

Etiketsiz yüksek-entropi sır (`AKIA…` anahtarsız), base64 ile kodlanmış JSON gövdesi, anahtarsız çıplak değer, keyfi PII, Türkçe dışı yerelleştirilmiş anahtarlar. `KNOWN_UNCOVERED` bunları gerekçesiyle listeler.

## Karar

Yerel RED→GREEN başarılı ve **artık ölçülmüş bir sınıra** sahip (1566 kombinasyon, 0 sızıntı, 0 kanıt kaybı). Dördüncü bağımsız doğrulama hâlâ önerilir, ancak bu turda sınıf avı yerine **sınır ölçümü** yapıldığı için doğrulayıcının yeni bir isim sınıfı bulma olasılığı düşüktür. Durum: `fix_proposed`, `attempts: 4`.

# AUD-0004 Round10 third follow-up — 2026-11-15

[DOĞRULANDI] **Üçüncü bağımsız doğrulama `FAIL` verdi.** 37 vaka: 2 sızıntı, 0 zorunlu yanlış pozitif.

1. **Etiketli sızıntı (yeni):** `Authorization: Basic dXNlcjpwYXNz`, `Authorization: Bearer abcdefghij`, `auth: Basic YWJjZGVm` — rakamsız base64 token'lar **aynen korundu**. Kök neden: scheme dalı `looks_like_secret` kapısının **arkasında** kaldığı için ölü koddu.
2. **Satır içi PEM** (nesir ardından gelen `-----BEGIN … PRIVATE KEY-----`) maskelenmiyordu — ikinci turda işaretlenmiş, hâlâ açıktı ve **belgelenmemişti**.
3. **Yanlış pozitif:** `WWW-Authenticate: Basic realm="example"` → `<redacted>"example"`; kanıt bozuluyordu.

[DOĞRULANDI] **`verification.md:19`'daki "scheme+token maskelenir" iddiası o tarihte yanlıştı** (dal erişilemezdi). Bu düzeltildi; iddia artık kodla ve testle örtüşüyor.

## Uygulanan düzeltme

| Değişiklik | Neden |
|---|---|
| Scheme tespiti **şekil kapısından önce** | rakamsız base64 kimlik bilgisi kaçmasın |
| `is_base64_token`: ≥8 bayt, base64 alfabesi, dolgu yalnız sonda | `realm="example"` gibi challenge parametreleri maskelenmesin |
| `redact_pem_blocks` | program/anahtar bloğu, anahtar adı ne olursa olsun maskedelenir; kapanmamış blok metin sonuna kadar maskelenir; çevre nesir korunur |
| `Basic realm=…`, `Digest realm=…, qop=…`, `Proxy-Authenticate` | challenge başlıkları bayt-özdeş kalır |

## GREEN

- `auth_schemes_and_pem_blocks_are_masked_without_corrupting_challenges` → **1 passed**
- `sensitive_evidence` → **16 passed / 0 failed**
- `http_evidence` → **6 / 0**, `web_scanner::evidence` → **6 / 0**
- `cargo clippy --all-targets -- -D warnings` ve `cargo fmt --check` temiz

## Kapsam dışı (açıkça belgelenmiş)

Etiketsiz yüksek-entropi sır, base64 ile kodlanmış JSON gövdesi, anahtarsız çıplak değer, keyfi PII, Türkçe dışı yerelleştirilmiş anahtarlar ve **rakam/sembol içermeyen tek kelimelik parola** (`pass: letmein`). Son madde testle sabitlendi ki sessizce değişmesin.

## Karar

Yerel RED→GREEN başarılı. **Ancak üç tur üç ayrı kusur sınıfı buldu**; bu, sezgisel redaktörün sınırlarının geniş olduğunu gösteriyor. `verified_closed` için **dördüncü bağımsız doğrulama** gerekli. Durum: `fix_proposed`, `attempts: 3`.

# AUD-0004 Round10 second follow-up — 2026-11-15

[DOĞRULANDI] **İkinci bağımsız doğrulama `FAIL` verdi ve iki yeni kusur sınıfı buldu.** 27 vaka denendi: 21 redakte, 3 sızdı (j/m/n — belgelenmiş sınırlar), 3 kontrol bayt-özdeş. Önceki iki kusur (`şifre=`, tab-ayrımlı) **düzeldi**. Ancak:

1. **Yeni etiketli sızıntılar:** `pass=`, `auth=`, `jwt=`, `cvv=`, `secret_key=`, `card_number=`, `aws_access_key_id=`, `otp_code:`, ASCII `sifre=`, `şifresi=`, satır içi PEM. Bunlar "etiketsiz/kodlanmış" sınıfına **girmiyor**; `finding.md:41` bu sınıfı kapsam dışı ilan etmişti ama bu vakalar kapsam içiydi.
2. **Yeni yanlış pozitif:** `Note: the password: policy below` → `...password: <redacted>`; "policy" kelimesi yok ediliyordu. Kanıt bozulması da bir kusurdur.

## Kök neden (tek yapısal kusur)

Kimlik bilgisi kelimesi bileşik anahtarın **son** parçası olmadığında iki yol da kaçırıyordu:
- form yolu `sensitive_key` içinde `ends_with` kullanıyordu,
- serbest metin yolu, eşleşen parçadan **hemen sonra** ayırıcı bekliyordu (`otp_code: 987654` bu yüzden kaçıyordu).

## Uygulanan düzeltme

1. `sensitive_key`: anahtar `_` ile segmentlere ayrılıyor; parça tam anahtar, bir segment, ya da baş/son/orta segment olarak eşleşiyor. `shipping`/`passwordless` gibi sıradan kelimeler segment eşleşmediği için sınıflanmıyor.
2. `sensitive_value_range`: parçadan sonra kalan **anahtar karakterleri** tüketilip ayırıcı orada aranıyor → `otp_code:`, `aws_access_key_id=` çalışıyor.
3. Parça listesi 22 → **32**: `pass`, `auth`, `jwt`, `cvv`, `secret_key`, `card_number`, `aws_access_key_id`, `şifresi`, `sifre`, `sifresi` (ASCII).
4. **Yanlış pozitif düzeltmesi:** değer yalnız "sır gibi görünüyorsa" maskeleniyor — rakam, sembol veya ≥24 baytlık tek token. Düz metinde yalnız **ilk token** maskeleniyor, cümlenin geri kalanı korunuyor. `Bearer/Basic/Digest/Negotiate/Token` şeması varsa şema + token birlikte maskeleniyor.

## RED

`compound_keys_and_prose_are_handled_without_destroying_evidence` → `FAILED 0/1`: `sifre=hunter2 -> sifre=hunter2`, ardından `over-redacted prose`, ardından `tail destroyed`. Kanıt: `reverify-green.txt`.

## GREEN

- `compound_keys_and_prose_…` → **1 passed**
- `sensitive_evidence` → **15 passed / 0 failed**
- `http_evidence` → **6 passed / 0 failed**
- `web_scanner::evidence` → **6 passed / 0 failed**
- `cargo clippy --all-targets -- -D warnings` temiz, `cargo fmt --check` temiz

## Hâlâ kapsam dışı (dokümante)

Etiketsiz yüksek-entropi sır (`AKIA…` anahtarsız), base64 ile kodlanmış JSON, anahtarsız çıplak değer, keyfi PII, Türkçe dışı yerelleştirilmiş anahtarlar, ve rakam/sembol içermeyen tek kelimelik parolalar (`password: letmein`).

## Karar

Yerel RED→GREEN **başarılı**; ancak iki ardışık verifier turu iki ayrı kusur sınıfı bulduğu için **üçüncü bağımsız doğrulama zorunlu**. Durum `fix_proposed`, `attempts: 2`.

# AUD-0004 Round10 follow-up — 2026-11-15

[DOĞRULANDI] **Bağımsız verifier `INCONCLUSIVE` verdi ve gerçek bir etiketli sızıntı sınıfı buldu.** 14 vaka denendi; 10'u redakte edildi (`a,b,c,d,e,f,g,h,i,l`), 4'ü sızdı (`j` etiketsiz AWS anahtarı, `m` base64 JSON, `n` anahtarsız değer — üçü zaten `finding.md:41`'de "keyfi PII/etiketsiz sırlar kapsanmıyor" olarak açıklanmış) **ve `k`**: `şifre=hunter2` — bu **etiketli** bir kimlik bilgisi atamasıydı ve **açıklanmamıştı**. Verifier ek olarak `pwd=`, `passcode=`, `pin=`, `otp=`, `session_id=`, `credentials=`, `api-key=`, tab-ayrımlı `password<TAB>değer` vakalarını da sızdırdığını gösterdi.

[DOĞRULANDI] **Bu yüzden `verification.md:17`'deki "0 unmasked persistence path" ifadesi çağrı-noktası düzeyinde doğru olsa da kapsam iddiası gibi okunuyordu; düzeltildi.**

## RED

`cargo test --bin cumo abbreviated_and_localised` → `FAILED 0/1`, `panicked: "user\tbob\npassword\thunter2"` çıktısında `hunter2` değeri korunuyordu. Kanıt: `followup-rg.txt`.

## Uygulanan düzeltme

1. `SENSITIVE_KEY_FRAGMENTS` 12 → **22**: `pwd`, `passcode`, `pin`, `otp`, `session_id`, `credentials`, `credential`, `api-key`, `şifre`, `parola` eklendi.
2. `sensitive_value_range` tab-ayrımlı atamaları da ayırıcı sayıyor (kopyalanmış tablo çıktısı deseni).

Kapsam dışı bırakılanlar (bilinçli, açıkça belgelenmiş): etiketsiz sırlar (`AKIA…` gibi), base64 ile kodlanmış JSON, anahtarsız çıplak değer, keyfi PII. Bunlar sezgisel bir redaktörün güvenli sınırıdır; yanlış pozitif üretmeden çözülemez.

## GREEN

- `abbreviated_and_localised_credential_keys_are_redacted` → `1 passed`.
- `sensitive_evidence` grubu → **14 passed / 0 failed**.
- `http_evidence` grubu → **6 passed / 0 failed**.
- `web_scanner::evidence` grubu → **6 passed / 0 failed**.
- Pozitif kontroller testin içinde: `user=bob&page=2`, `quantity=3&total=99.50` ve yalnız "password policy"den söz eden düz metin **değişmeden** kalıyor.

## Kalan risk / karar

- Karar: yerel RED→GREEN **başarılı**; ancak `verified_closed` için verifier'ın yeniden koşması gerekir. Durum `fix_proposed`.
- Daha önce kalıcı kaydedilmiş kanıtlar geriye dönük temizlenmedi.
- `şifre`/`parola` yalnız Türkçe; başka dillerde yerelleştirilmiş anahtarlar hâlâ açık (dokümante edilmiş sınır).

# AUD-0004 Round10 addendum — 2026-11-14

[DOĞRULANDI] **V4 varyant taraması tüm kalıcılık yollarına genişletildi (kod incelemesi + `variant_sweep.sh`).** Maskelenmemiş kimlik bilgisi tutabilecek her gövde/başlık saklama yolu tek tek sayıldı:

| Yol | Maskeleme |
|---|---|
| `web_scanner/http_evidence.rs::record` — istek/yanıt başlıkları | `redacted_head` → `credential_header()` → `[redacted]` |
| … `Location`/`Content-Location`/`Referer` | `redacted_url` (query + fragment atılır) |
| … istek hedefi / `path` alanı | `redacted_url` / `scope::location` (query yok) |
| … gövde | authenticated ise **tamamen atlanır**; değilse `redact_secrets()` |
| … encoded / binary / non-UTF8 gövde | atlanır, yalnız hash |
| `web_scanner/evidence.rs::body_prefix` | `redact_secrets` → `redact_probe_markers` → `redact_url_authorities` → `escape_controls` |
| `sensitive_evidence::build_body_prefix` | `redact_secrets` → `escape_controls`; HTML/binary/unknown → `None` |
| istek başlıkları | `REQUEST_ALLOWED_HEADERS` allow-list + `Referer` için `redact_location` |
| yanıt başlıkları | `RESPONSE_ALLOWED_HEADERS` + `sanitize_headers` |

Sonuç: **maskelenmemiş kalıcılık yolu kalmadı (0).** Kanıt: `variant-sweep-round10.txt`.

[DOĞRULANDI] `sensitive_key()` 12 parça üzerinden **son-ek** eşleşmesi yapıyor (`password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `app_key`, `private_key`, `private key`, `authorization`, `cookie`, `connection_string`); küçük harfe indirgeyip `-`→`_` normalizasyonu uyguluyor, yani `accessToken`, `csrf-token`, `X-Api-Key` gibi varyantlar kapsanıyor.

[DOĞRULANAMADI] Bu tarama **bilinen** yolları kapatır; keyfi PII, etiketsiz sırlar ve mevcut kalıcı kayıtların geriye dönük temizliği hâlâ açık. Davranışsal V1–V3/V5 yeniden koşusu ve bağımsız doğrulayıcı yapılmadı; karar `INCONCLUSIVE` / `fix_proposed` olarak **değişmiyor**.

# AUD-0004 Round8 current verification — 2026-11-13

[DOĞRULANDI] Only normal authorized full-suite regressions executed. Earlier automatically rejected separate verifier action was not retried or bypassed; no independent verdict fabricated.

[DOĞRULANAMADI] Complete V1–V9 verdict remains INCONCLUSIVE; no verified_closed. Current per-step evidence: ../../artifacts/round8-20261113/verification-matrix.json. Same-parent delegated review is not independent external verification. Earlier decisions below are historical, including any obsolete “no fix” statements.

## Historical package retained

# AUD-0004 — Verification record

[DOĞRULANDI] Reviewer: parent agent in this same work session. **Not independent external verification.** The separate verifier subagent task was rejected by automatic tool review as possible cybersecurity risk; no result was fabricated and the rejected action was not retried through another agent.

- V1: actual-module baseline harness `red.txt`: expected assertion fails, exit101; ordinary evidence retained.
- V2: actual-module same fixture `green.txt`: JSON/form/plaintext assignments absent, ordinary evidence remains. Real-product test group `../../artifacts/session-20261112/wire-product-green.log`: 5 passed, including newly added three-body regression with generic-header variant and original-wire digest equality.
- V3: current canary rebuilt against an untouched copy of original http_evidence source under /tmp, no workspace revert. `wire-baseline-replay.log`: same assertion fails exit101. This proves the harness can detect the missing masking step; unrelated runtime types are explicit scaffolding in wire-canary.rs.
- V4: manual diff + search of parallel `evidence.rs`/`sensitive_evidence.rs` confirms those paths already call the shared redactor. Not a universal all-sink proof.
- V5: three assignment forms and header variant pass real-product test. Parent-session tests only; arbitrary encoded/unlabelled secrets and PII remain unmeasured.
- V6: full default suite / final clippy / GUI checks referenced in final ledger when complete. Full benchmark delta and automated a11y remain unavailable.
- V7: E-08/ET-04 sampled redaction boundary rerun; exhaustive secret absence not proved.
- V8: ordinary request and response text and original wire hash positive controls pass; tests do not become green by omitting all evidence.
- V9: **INCONCLUSIVE for closure**. Local fix verified by executed tests, but independent verifier/complete gates unavailable. State must remain needs_human; do not mark verified_closed.

## Parent-session final test outcome

[DOĞRULANDI] Final validation: freshly rebuilt direct-product full run **3113 passed / 1 failed / 87 ignored**. The one failure was missing `cumo-dev` fixture peer after the /tmp environment transition. `cargo build --offline --locked --bin cumo-dev --target-dir /tmp/cumo-audit-final` rebuilt the peer; the **same failed HTTPS test then passed 1/1** with CUMO_DEV_BINARY explicitly bound. Thus **3114 distinct active product tests were observed passing across the full run and exact recheck**, not in one all-green full run. Fresh `cargo test --offline --locked --bin cumo-dev ...` passed **5/5**. The earlier direct hashed dev-binary selection chose a normal CLI and returned exit1; it was a runner setup error, preserved and not counted as a failed/passed unit test. Logs: product-final.log, fixture-peer-rebuild.log, https-fixture-recheck.log, dev-final-recheck.log, dev-cargo-final.log. No existing test was skipped or weakened to resolve these setup failures.

[DOĞRULANAMADI] This updates local regression evidence, not the independent verifier verdict. V9 remains INCONCLUSIVE for closure; missing full benchmark/a11y/CI/fresh-session checks are not waived.
