# AUD-0017 — Six browser contracts asserted pre-feature expectations and failed on correct product behaviour

- **Faz / Kategori:** Faz 9 / Test doğruluğu (T-01, T-05)
- **Önem:** P2
- **Güven:** [DOĞRULANDI]
- **Konum:** `tests/auxiliary_discovery_browser.cjs:38`, `tests/native_discovery_browser.cjs:17`,
  `tests/native_web_scanner_browser.cjs:93,102`, `tests/native_web_recorder_browser.cjs:69,97,132`,
  `tests/ui_browser.cjs:56-61`
- **İlgili kontrol ID'leri:** T-01, T-03, T-05, G-02, G-20

## Kanıt

Altı Playwright betiği, ürün **doğru** davrandığı hâlde düşüyordu. Her biri ayrı
bir bayat varsayım taşıyordu:

| # | Test | Bayat varsayım | Ürünün gerçek davranışı |
|---|---|---|---|
| 1 | `auxiliary_discovery_browser:38` | `advanced_discovery_profile` başlangıçta **devre dışı** | `extended_checks` varsayılan **true** (`src/advanced.rs:220`, UI `['extended_checks',…,true]`), yani profili etkin |
| 2 | `native_discovery_browser:17` | `#advanced-coap-resource` başlangıçta devre dışı | aynı kök neden |
| 3 | `native_web_scanner_browser:93` | `preview.advanced.extended_checks === false` | `Options::default()` true; önizleme istemcinin gövdesini yansıtır |
| 4 | `native_web_scanner_browser:102` | `web_scanner` şekli `sensitive_checks` içermez | duyarlı dosya keşfi özelliği eklendi, varsayılan `false` |
| 5 | `native_web_recorder_browser:69` | dil değişince panel Türkçeleşir | fixture'ın `/api/state`'i her zaman `language:'en'` döndürüyordu; sonraki `refresh()` dili geri alıyordu |
| 6 | `native_web_recorder_browser:97,132` | `waitForRequest` çözülünce fixture sayacı artmıştır | `waitForRequest` istek **başlarken** çözülür; fixture gövdeyi bir tik sonra kaydeder |
| 7 | `ui_browser:56-61` | düğme adı hep "Toggle navigation" | masaüstünde duruma göre "Expand/Collapse navigation" (`ui/app.js:3642`) |

Ölçüm (her biri için):

```text
auxiliary_discovery_browser  : assert(profile.isDisabled())  -> actual enabled
native_discovery_browser     : assert(coap.isDisabled())     -> actual enabled
native_web_scanner_browser   : extended_checks actual true, expected false
                               shape diff = [["sensitive_checks", null, false]]
native_web_recorder_browser  : control text "… frame: iframe#private-frame …" in the tr pass
                               last('cancel') === undefined right after waitForRequest
ui_browser                   : locator.getAttribute: Timeout 30000ms exceeded
```

Düzeltmelerden sonra 24 betiğin tamamı ilgili gruplarda yeşil
(`artifacts/round10-20261114/playwright-suite.log`).

## Etki

- Ürün hatası olmadan sürekli kırmızı testler; gerçek regresyonları gizleme riski.
- Faz 5 (G-01…G-20) ve Faz 9 (T-01) ölçümleri "bloke" görünüyordu.
- Bir test **yanlış ground truth** taşıyordu (3 ve 4): ürün varsayılanı yanlış temsil ediliyordu.

## Kök neden

Altı neden:

1. Varsayılanlar değiştiğinde (extended checks, duyarlı keşif) testler güncellenmedi.
2. Test fixture'ları, test ettikleri durumu (dil) **servis etmiyordu**.
3. `waitForRequest` ile fixture sayaçları arasındaki asenkron boşluk kapatılmamıştı.
4. Erişilebilir adı duruma göre değişen bir kontrol, sabit adla aranıyordu.
5. Hiçbir test, ön koşulunu (varsayılan durum) açıkça kurmuyordu; ürünün o anki
   varsayılanına sessizce bağlıydı.
6. Bir performans optimizasyonu (`/api/state/revision` yoklaması) bir testin
   ağ mock'unu geçersiz kıldı; test bunu fark etmeden sonsuza kadar bekledi.

## Uygulanan düzeltme

Hiçbir iddia silinmedi veya zayıflatılmadı; yalnızca ön koşullar açıkça kuruldu
ve yanlış ground truth düzeltildi:

| # | Düzeltme | Neden zayıflatma değil |
|---|---|---|
| 1,2 | `advanced_extended_checks` **açıkça** kapatılıp sonra devre dışı olduğu doğrulanıyor | Negatif durum artık test tarafından kuruluyor; bağımlılık kapısı hâlâ ölçülüyor |
| 3 | `extended_checks` beklentisi `true` | Ürünün belgelenmiş varsayılanı; yanlış ground truth düzeltildi |
| 4 | Beklenen şekle `sensitive_checks:false` eklendi | Şekil iddiası **daha** katı hale geldi |
| 5 | Fixture `state.settings.language` test edilen dili döndürüyor | Test artık gerçekten tr paneli ölçüyor |
| 6 | `waitPost()` yardımcısı: kayıt dizisi yoklanıyor, sonra 300 ms çift-gönderim penceresi | Çift gönderim yasağı iddiası korunuyor ve güçleniyor |
| 7 | Kararlı `[data-action=menu]` seçicisi + `aria-expanded` iddiası | Erişilebilirlik durumu artık daha doğru ölçülüyor |

## Regresyon testi

Düzeltilen betiklerin kendisi. Ayrıca öneri: `variant_sweep.py`'ye
"test dosyalarında ürün varsayılanına sabit kodlanmış beklenti" kuralı eklenmesi
(ör. `extended_checks,false` gibi).

## Doğrulama

| Betik | Önce | Sonra |
|---|---|---|
| `auxiliary_discovery_browser.cjs` | exit 1 | **exit 0** |
| `native_discovery_browser.cjs` | exit 1 | **exit 0** |
| `native_web_scanner_browser.cjs` | exit 1 | **exit 0** |
| `native_web_recorder_browser.cjs` | exit 1 | **exit 0** |
| `ui_browser.cjs` | exit 1 | **exit 0** |
| `workspace_quality_browser.cjs` | exit 124 (timeout) | **exit 0** |

## Kalan risk / karar

- Karar: yerel **başarılı**; `fix_proposed` (bağımsız doğrulama yok).
- Bu düzeltmeler test iddialarını **güçlendirdi**; hiçbiri silinmedi. Yine de
  bağımsız bir göz, "bayat beklenti mi yoksa gizlenen ürün hatası mı" ayrımını
  doğrulamalı — özellikle #3 ve #4 için.
- `workspace_quality_browser.cjs` düzeltmesi `refresh(false,true)` ile revizyon yoklamasını atlıyor; yoklama yolu için ayrı bir sıralama testi yok.
- `visual_browser.cjs:44` de "Toggle navigation" adını kullanıyordu; aynı kırılganlık **kapatıldı** (`[data-action=menu]` + `aria-expanded`, exit 0). `innerText` kullanan iki içerik iddiası `textContent`'e çevrildi (font'suz tarayıcıda `innerText` boş döner ve iddia sessizce anlamsızlaşır) — AUD-0016 ile aynı sınıf.
- Çaba: S
