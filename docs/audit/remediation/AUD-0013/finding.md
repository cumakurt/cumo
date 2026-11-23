# AUD-0013 — Built-in vulnerability cards lack five required fields

- **Faz / Kategori:** Faz 8 / İçerik (bilgi tabanı kartları)
- **Önem:** P2
- **Güven:** [DOĞRULANDI]
- **Konum:** `src/vulnerability.rs:9-19` (`ExposureRule` tanımı), `src/builtin_rules.rs` (68 kural), `resources/exposure-rules.json`
- **İlgili kontrol ID'leri:** CT-01, CT-02, CT-05, CT-07

## Kanıt

`ExposureRule` yalnız dokuz alan taşıyor:

```rust
// src/vulnerability.rs:9-19
pub struct ExposureRule {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub category: String,
    pub description: String,
    pub recommendation: String,
    pub matcher: Matcher,
    pub evidence_basis: String,
    pub default_enabled: bool,
}
```

Sayım (`resources/exposure-rules.json`, 68 kural, tümü aynı anahtar kümesi):

```text
union keys: ['category','default_enabled','description','evidence_basis',
             'id','matcher','name','recommendation','severity']
absent required card fields: ['impact','verification',
             'references(cwe/owasp/capec)','cvss_note','false_positive_notes']
```

`grep -ic "cwe\|owasp\|cvss\|false positive" src/builtin_rules.rs` → **0**.

## Plan gereksinimi vs mevcut

| # | Zorunlu alan (Bölüm 12.1) | Alan | Durum |
|---|---|---|---|
| 1 | Ad | `name` | ✅ |
| 2 | Kısa açıklama | `description` | ✅ |
| 3 | Etki | — | ❌ |
| 4 | Nasıl tespit edildi | `evidence_basis` | ✅ |
| 5 | Nasıl doğrulanır | — | ❌ |
| 6 | Düzeltme | `recommendation` | ✅ |
| 7 | Referanslar (CWE/OWASP/CAPEC) | — | ❌ |
| 8 | CVSS notu | — | ❌ |
| 9 | Yanlış pozitif notları | — | ❌ (serbest metinde değişken ifadeler var) |

Doluluk: **4/9 zorunlu alan yapısal olarak dolu (%44)**, 5 alan yok.
Serbest metinde uyarılar mevcut ama yapısal değil — örn. `tls-cert-expired`
"not a confirmed CVE", `exposure-ftp` "does not prove the named service or a
vulnerability". Bu, CT-04 (dil kalibrasyonu) için iyi bir taban; CT-01'in
istediği **aranabilir/sıralanabilir** alan değil.

## Etki

- Kullanıcı bir karttan "bu neden önemli?" (etki) ve "nasıl doğrularım?"
  (doğrulama) sorularının yanıtını alamıyor; F-03/F-31 özellikleri bu veriye
  dayanamaz.
- CWE/OWASP eşlemesi olmadığı için rapor ve SARIF çıktısı standart
  sınıflandırmalara bağlanamıyor (plan hedefi: CWE Top 25 / OWASP eşlemesi).
- CVSS notu yok; önem yalnız `severity` etiketiyle taşınıyor (E-11 ile aynı kök).

## Neden düzeltilmedi — needs_human

Yapısal düzeltme **68 kuralın tamamı için içerik yazımı** demektir: her CVE
sınıfına doğru CWE/OWASP/CAPEC kimliği, CVSS vektörü ve FP notu atamak uzman
güvenlik içeriği kararıdır. Yanlış CWE eşlemesi mevcut boşluktan **daha kötü**
bir sonuç üretir (CT-02 teknik doğruluk ihlali). Bu nedenle:

- Kod değişikliği yapılmadı; `G3`/`G6` kapılarına etkisi raporlandı.
- Önerilen sıra: (1) `ExposureRule`'a `cwe: Vec<String>`, `impact: String`,
  `verification: String`, `cvss_note: String`, `false_positive_notes: String`
  ekle (geriye dönük uyumlu, `#[serde(default)]`); (2) eşlemeleri yalnız
  **doğrulanabilir** sınıflar için doldur, kalanını boş bırakıp UI'da "kayıt yok"
  göster; (3) CT-01 doluluk testi ekle; (4) rapor/SARIF eşlemesini güncelle.
- Her kural için doğru CWE ataması gerektiğinden bu bir içerik sprintidir, tek
  oturumluk denetim düzeltmesi değildir.

## Regresyon testi önerisi

```rust
#[test]
fn every_builtin_card_declares_the_required_structured_fields() {
    for rule in crate::vulnerability::catalog() {
        assert!(!rule.name.is_empty());
        assert!(!rule.description.is_empty());
        assert!(!rule.evidence_basis.is_empty());
        assert!(!rule.recommendation.is_empty());
        // Yeni alanlar eklendiğinde:
        // assert!(!rule.impact.is_empty());
        // assert!(!rule.cwe.is_empty() || rule.cwe_exemption.is_some());
    }
}
```

## Çaba / kalan risk

Çaba: **L** (içerik yazımı baskın). Kalan risk: kartlar bugün kullanıcıyı
yanlış yönlendirmiyor (dil temkinli), ancak CT-01/CT-02/CT-05 ve G3 kapısı bu
boşluk kapanmadan geçemez.
