# AUD-0014 — Case-variant deny prefixes bypass an excluded subtree

- **Faz / Kategori:** Faz 1+2 / Kapsam zorlaması (scope enforcement)
- **Önem:** P2
- **Güven:** [DOĞRULANDI] (yerel motor/politika testi ile) · backend koşulluluğu [VARSAYIM]
- **Konum:** `src/web_scanner/policy.rs:37` (`prefix` / `allows`)
- **İlgili kontrol ID'leri:** S-01, L-01, C-01, C-02

## Kanıt

Düzeltme öncesi `admitted` yalnız bayt-eşit önek karşılaştırması yapıyordu:

```rust
// src/web_scanner/policy.rs (düzeltme öncesi)
let admitted = |path: &str| {
    !config.deny_paths.iter().any(|rule| prefix(path, rule))
        && (config.allow_paths.is_empty()
            || config.allow_paths.iter().any(|rule| prefix(path, rule)))
};
```

`prefix("/PRIVATE", "/private")` → `false`, yani **deny kuralı eşleşmiyor**.

RED çıktısı (`remediation/AUD-0014/red.txt`):

```text
panicked at src/web_scanner/policy/audit_tests.rs:116:9:
case variant of a denied prefix was admitted: /PRIVATE
test result: FAILED. 0 passed; 1 failed
```

## Etki

Operatör `deny_paths = ["/private"]` ile bir alt ağacı tarama dışı bıraktığında,
büyük/küçük harf duyarsız yönlendirme yapan hedeflerde (IIS/Windows, birçok ters
vekil ve bazı CDN kuralları) `GET /PRIVATE` **aynı kaynağa** ulaşır. Bu, açıkça
hariç tutulan bir kaynağa istek göndermek demektir — S-01/L-01'in ihlali.

[VARSAYIM] Etkinin gerçekleşmesi hedefin yol eşlemesinin harf duyarsız olmasına
bağlıdır. Linux/case-sensitive bir sunucuda `/PRIVATE` ayrı bir kaynaktır ve
sızma olmaz. Bu nedenle P0 değil **P2**: koşullu, ama tarayıcı tarafında
fail-closed olması gereken bir kural.

## Yeniden üretim

```sh
cargo test --bin cumo deny_prefixes_match_case_insensitively -- --nocapture
```

Düzeltme öncesi kırmızı, sonrası yeşil.

## Kök neden

Beş neden zinciri:

1. `prefix()` ham `==`/`starts_with` kullanıyor; yol normalizasyonu (percent-decode,
   `..`, matrix param) AUD-0006'da eklendi ama **harf katlama** eklenmedi.
2. Deny ve allow aynı yardımcıyı paylaşıyor; ikisinin farklı semantiği olması
   gerektiği (deny fail-closed, allow tam) hiç yazılmadı.
3. Yol normalizasyonu "kodlama" eksenini kapattı; "harf" ekseni ayrı bir atlatma
   vektörü olarak değerlendirilmedi (plan C-01'de anılır).
4. AUD-0006 doğrulayıcısı bunu **kalan risk** olarak işaretledi; kapanış için
   ayrı bulgu gerekti.
5. Fail-closed test yoktu: mevcut testler yalnız kodlama varyantlarını deniyordu.

## Uygulanan düzeltme

Yalnız **deny** tarafına ASCII harf-katlamalı eşleşme eklendi:

```rust
fn prefix_folded(path: &str, rule: &str) -> bool { /* ascii lowercase, segment-bounded */ }
let denied = |path: &str| config.deny_paths.iter()
    .any(|rule| prefix(path, rule) || prefix_folded(path, rule));
```

- Yalnız ASCII katlama: Unicode case mapping (ör. `İ`/`ı`) kuralı genişletemez.
- Allow listesi **harf duyarlı kalır** → düzeltme erişimi genişletmez, yalnız daraltır.
- Segment sınırı korunur: `/Private-other` hâlâ reddedilmez (pozitif kontrol testte).

## Regresyon testi

`web_scanner::policy::audit_tests::deny_prefixes_match_case_insensitively_so_excluded_subtrees_cannot_be_reached_by_case_variants`

- 5 saldırı varyantı: `/PRIVATE`, `/Private`, `/pRiVaTe/report`, `/%50RIVATE`,
  `/PUBLIC/../PRIVATE` → hepsi reddedilmeli.
- Pozitif kontroller: `/public`, `/Private-other`, `/public/%C3%A7elik` → hâlâ kabul.
- Allow semantiği: allow=`/public` iken `/public/ok` kabul, `/PUBLIC/ok` red.

## Varyant taraması

```sh
grep -rn "starts_with(&format!(\"{}/\"\|fn prefix" src --include=*.rs
```

- `src/web_scanner/policy.rs` → düzeltildi (tek merkezi kapı).
- `src/web_scanner/scope.rs:136` (subtree root) → fail-closed, `full_site`'ta inert.
- `src/web_scanner/xss.rs` → girdi noktası filtresi, politika kapısı değil.
Kalan politika-kapısı örneği: **0**.

## Doğrulama

- RED → GREEN: `red.txt` (0/1) → `green.txt` (1/1).
- Policy paketi: `3 passed / 0 failed` (önceki iki AUD-0006 testi dâhil).
- Tam paket ve `tools/validate.sh` sonucu: `artifacts/round10-20261114/`.

## Kalan risk / karar

- **Korumalı yol** (scope kapısı) → plan 17.11 gereği en az Seviye B: insan onayı
  olmadan merge edilmemeli. Durum: `fix_proposed`, bağımsız Verifier bekliyor.
- Harf duyarsız **allow** listesi hâlâ desteklenmiyor; operatör harf duyarsız
  hedefte allow kullanıyorsa alt yolları elle yazmalı. Bu bilinçli: genişletme
  riskini önlemek için.
- `/PRIVATE` varyantının gerçekten aynı kaynağa ulaştığı **hedef bazlı** olarak
  ölçülmedi (lab yok).
- Çaba: S
