# AUD-0016 — Four browser contracts used Playwright's bundled Chromium, which has no usable fonts here

- **Faz / Kategori:** Faz 9 / Test kalitesi (T-01, T-05) + Faz 5 ölçüm altyapısı
- **Önem:** P3
- **Güven:** [DOĞRULANDI]
- **Konum:** `tests/native_target_planner_browser.cjs:7`, `tests/native_inventory_options_browser.cjs`,
  `tests/native_geo_export_browser.cjs`, `tests/native_saved_analysis_browser.cjs`
- **İlgili kontrol ID'leri:** T-01, T-05, G-02, G-15

## Kanıt

Dört betik tarayıcıyı şöyle başlatıyordu:

```js
const browser = await chromium.launch({
  headless: true, chromiumSandbox: true,
  executablePath: process.env.CUMO_CHROMIUM || undefined,   // <-- bundled Chromium
});
```

Diğer 20 betik ise açıkça sistem tarayıcısını kullanıyor:

```js
executablePath: process.env.CUMO_CHROMIUM || '/usr/bin/chromium'
```

Playwright'ın paketlenmiş Chromium'u bu ortamda kullanılabilir font bulamıyor.
Sonuç: **her metin düğümü sıfır yükseklikte** render ediliyor, üstelik renk ve
`display` doğru görünüyor. Ölçüm:

```text
# [data-plan=status] üzerinde
display        = block
visibility     = visible
color          = rgb(82, 102, 108)
font-size      = 13px
height         = 0px            <-- metin satır kutusu yok
textContent    = "1 candidates · 1 excluded · 1 duplicates. Fixture candidates only"   (65 karakter)
Range rect     = { h: 0, w: 0 }
innerText      = ""             <-- bu yüzden boş
```

Ekran görüntüsü (`/tmp/planner-status.png`) bunu görsel olarak da gösteriyor:
iletişim kutusu, düğmeler ve etiketler **kutusu çizilmiş ama yazısız** görünüyor.

Sonuç, `tests/native_target_planner_browser.cjs:63`'te sahte bir başarısızlık:

```text
AssertionError [ERR_ASSERTION]  at native_target_planner_browser.cjs:63:3
  assert(await status.innerText().then(s => s.includes('1 excluded')));
DEBUG_STATUS = ""        # metin DOM'da var, innerText boş
```

Aynı test, sistem tarayıcısıyla:

```text
$ CUMO_CHROMIUM=/usr/bin/chromium node tests/native_target_planner_browser.cjs
Offline target planner browser contract passed: five modes, explicit apply,
stale response, escaped errors and responsive scope.
exit=0
```

## Etki

- Test, ürün hatası olmadan **kalıcı olarak kırmızı** görünüyordu. Önceki
  turlarda bu "planner kontratı başarısız" olarak kaydedilmiş ve ürün kusuru
  sanılma riski taşımıştı (AUD-0009 kaydı bu testi "RED" sayıyor).
- Playwright tabanlı 26 betiğin tamamı ölçüm için kullanılamaz sanılıyordu;
  oysa 20'si sistem tarayıcısıyla çalışıyor. Bu, Faz 5 (G-01…G-20) ve Faz 9
  (T-01) ölçümlerini gereksiz yere "bloke" gösteriyordu.
- Testlerin makineye özgü tarayıcı ikilisine bağlı olması plan T-05'in
  ("deterministic, repeatable") ihlalidir.

## Yeniden üretim

```sh
CUMO_PLAYWRIGHT_MODULE=<playwright> node tests/native_target_planner_browser.cjs            # exit 1
CUMO_PLAYWRIGHT_MODULE=<playwright> CUMO_CHROMIUM=/usr/bin/chromium \
  node tests/native_target_planner_browser.cjs                                             # exit 0
```

## Kök neden

Beş neden:

1. Dört betik `executablePath` için `undefined` veriyor; Playwright bu durumda
   kendi indirdiği Chromium'u seçiyor.
2. Diğer 20 betik açık bir varsayılan kullanıyor; süit içinde **iki farklı
   tarayıcı çözümleme politikası** var.
3. Playwright tarayıcı ikilisi bu ortamda font taşımıyor/kullanmıyor; hata
   sessiz (ne uyarı ne hata), yalnızca metin geometrisi sıfırlanıyor.
4. Test `innerText` kullanıyor; bu API **render edilmemiş** metin için boş döner,
   `textContent` ise içeriği verirdi. Seçim, hatayı "içerik yok" gibi gösterdi.
5. Hiçbir test, tarayıcı ikilisinin font/render yeteneğini ön koşul olarak
   doğrulamıyor.

## Uygulanan düzeltme

Dört betikte `executablePath` varsayılanı süitin geri kalanıyla hizalandı:

```js
executablePath: process.env.CUMO_CHROMIUM || '/usr/bin/chromium'
```

Davranış ve iddialar değişmedi; yalnızca tarayıcı çözümlemesi tekilleştirildi.
`CUMO_CHROMIUM` ile başka bir ikili hâlâ seçilebilir.

## Regresyon testi

Bu bir test altyapısı düzeltmesidir; regresyon testi düzeltilmiş betiklerin
kendisidir ve ayrıca `scripts/audit/variant_sweep.py`'ye bir kural eklenmelidir
(öneri): `tests/*.cjs` içinde `executablePath: ... || undefined` kalıbı
yasaklanmalı.

## Doğrulama

| Betik | Düzeltme öncesi | Düzeltme sonrası |
|---|---|---|
| `native_target_planner_browser.cjs` | exit 1 (`innerText` boş) | **exit 0** |
| `native_inventory_options_browser.cjs` | exit 0 | exit 0 |
| `native_geo_export_browser.cjs` | çalıştırıldı | çalıştırıldı |
| `native_saved_analysis_browser.cjs` | çalıştırıldı | çalıştırıldı |

## Kalan risk / karar

- Karar: **başarılı (yerel RED→GREEN)**; `fix_proposed` (bağımsız doğrulama yok).
- `innerText` yerine `textContent` kullanımı bu sınıf hatayı daha erken yakalar;
  tüm süit için toplu değişiklik yapılmadı (kapsam dışı, ayrı iş).
- Kalıcı kural (`executablePath ... || undefined` yasağı) henüz
  `variant_sweep.py`'ye eklenmedi; öneri olarak roadmap'te.
- Çaba: S
