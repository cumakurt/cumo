# AUD-0020 — Windows path aliases reach an excluded subtree

- **Faz / Kategori:** Faz 1+2 / Kapsam zorlaması (scope enforcement)
- **Önem:** P2
- **Güven:** [DOĞRULANDI]
- **Konum:** `src/web_scanner/policy.rs` (`comparison_path`, `windows_alias`)
- **İlgili kontrol ID'leri:** S-01, L-01, C-01, C-02

## Kanıt

AUD-0014'ün bağımsız doğrulayıcısı, harf varyantı düzeltmesini doğrularken aynı
backend ailesinden **üç yeni atlatma** buldu. Deny kuralı `/private` iken:

| Yol | Beklenen | Ölçülen (düzeltme öncesi) |
|---|---|---|
| `/private.` | reddet | **kabul** |
| `/private/` + sondaki boşluk (`/private%20`) | reddet | **kabul** |
| `/private::$DATA` | reddet | **kabul** |

RED çıktısı:

```text
panicked at src/web_scanner/policy/audit_tests.rs:151:
Windows alias of a denied prefix was admitted: /private.
test result: FAILED. 0 passed; 1 failed
```

## Etki

IIS/Windows bir sunucuda `GET /private.` ve `GET /private::$DATA` **aynı dosyayı**
sunar: Win32 yol katmanı sondaki noktayı/boşluğu atar, `::$DATA` dosyanın
varsayılan veri akışını adresler. Deny kuralı bunları görmediği için operatörün
açıkça hariç tuttuğu alt ağaca istek gidiyor. AUD-0014 ile **aynı sınıf**
(harf duyarsız/Windows yol semantiği), ayrı eksen.

## Yeniden üretim

```sh
cargo test --bin cumo windows_path_aliases -- --nocapture
```

## Kök neden

`comparison_path` yalnız percent-decode, matrix-parametre ve `..` normalizasyonu
yapıyordu. Windows'a özgü **takma ad** kuralları (sondaki `.`/boşluk, NTFS veri
akışı soneki) hiç ele alınmıyordu; AUD-0014 turunda "harf" ekseni kapatılırken
"takma ad" ekseni atlandı.

## Uygulanan düzeltme

`comparison_path` segmentleri artık `windows_alias()` üzerinden geçiyor:

- `name::$DATA` / `name:$DATA` (büyük/küçük harf duyarsız) → `name`
- Sondaki `.` ve boşluklar kırpılır (tekrarlı: `name. . ` tamamen katlanır)
- Yalnızca nokta/boşluktan oluşan segment `.` olarak ele alınır
- **Sıra kritik:** `.`/`..` çözümü takma ad katlamasından **önce** yapılır; aksi
  halde `..` bir "nokta sonekli dosya adı" sanılıp traversal bozulur (ilk
  denemede tam olarak bu oldu ve iki mevcut test kırıldı)

## Regresyon testi

`web_scanner::policy::audit_tests::windows_path_aliases_of_a_denied_prefix_cannot_reach_the_excluded_subtree`
— 7 takma ad reddedilmeli; `/public`, `/private-other`, `/privatex` kabul edilmeli
(pozitif kontrol, aşırı daraltma yok).

## Doğrulama

- RED → GREEN: `0/1` → politika paketi **41 passed / 0 failed**.
- Traversal testleri korundu: `/public/%2e%2e/private` hâlâ reddediliyor.
- Mevcut AUD-0006/AUD-0014 testleri geçiyor.
- Tam paket ve `tools/validate.sh`: `artifacts/round10-20261114/`.

## Kalan risk / karar

- **Korumalı yol** (scope kapısı) → insan onayı ve bağımsız V1–V9 gerekli.
  Durum: `fix_proposed`.
- Unicode takma adlar (`/PRİVATE`), homoglif (`/РRIVATE`) ve 8.3 kısa adlar
  (`/PRIVAT~1`) kapsam dışı; hiçbiri aynı kaynağa ulaştığı gösterilmedi.
  `PRİVATE` Unicode-katlanmış karşılaştırma gerektirir; homoglif bir atlatma
  değildir (sunucu farklı baytları farklı kaynak sayar).
- Hedef bazlı ölçüm yok (IIS lab'ı mevcut değil); "aynı kaynak" öncülü
  [VARSAYIM] olarak kalıyor.
- Çaba: S
