# GUI insan kullanılabilirlik test paketi — uygulama kılavuzu

> **Durum:** hazır, **çalıştırılmadı**. Bu dosya Bölüm 9.11'in istediği betiği,
> görev kartlarını, SUS anketini ve sonuç tablosu şablonunu içerir.
> Hiçbir insan katılımcı bu denetimde yer almadı; **görev başarı oranı ve SUS
> skoru ölçülmemiştir**. G4 kapısı bu nedenle açıktır.

## 1. Katılımcı planı

| Öğe | Değer |
|---|---|
| Katılımcı sayısı | 5 (2× P1 pentester, 2× P2 geliştirici, 1× P3 yönetici) |
| Oturum süresi | 45 dakika/kişi |
| Yöntem | Think-aloud, moderatör müdahalesiz |
| Ortam | Yerel kurulum, `--data-dir` boş, `examples/sample-tasks.json` içe aktarılmış |
| Kayıt | Ekran + ses (onaylı), moderatör notları |
| Etik | Katılımcı onayı, kişisel veri toplanmaz, kayıt 30 gün sonra silinir |

## 2. Görev kartları (10 görev)

Her kart tek sayfa; katılımcıya sırayla verilir. Sıra sabit (öğrenme etkisini
izlemek için), fakat ısınma görevi her zaman ilk.

| Kart | Görev | Kaynak G-ID | Başarı kriteri | Ölçüm |
|---|---|---|---|---|
| K0 | Uygulamayı aç ve bir taramanın bittiğini doğrula (ısınma) | — | Görev listesinde tamamlanmış tarama görünür | Süre |
| K1 | Yeni tarama başlat: hedef `192.0.2.10`, varsayılan güvenli profil | G-01 | Görev oluşur, ≤3 adım, ≤60 sn | Adım, süre |
| K2 | Kapsam tanımla: `/app` dahil, `/app/private` hariç; dışarıda kalan bir URL önizle | G-02 | Hariç tutulan yol önizlemede görünür | Hata sayısı |
| K3 | İkinci bir kimlik bağlamı (kullanıcı B) ekle ve test-login sonucunu gör | G-03 | Bağlam eklenir, sonuç gösterilir | Başarı |
| K4 | Canlı taramayı duraklat, devam ettir, sonra durdur | G-04 | Durum her eylemde anında değişir | Gecikme (sn) |
| K5 | En yüksek önemli bulguyu filtrele ve aç | G-05 | ≤2 tıklama | Tıklama |
| K6 | Bir bulgunun **neden** bulunduğunu açıkla | G-06 | Gerekçe zinciri tek ekranda okunur | Süre, doğruluk |
| K7 | Ham istek/yanıtı aç, payload'ı bul | G-07 | İstek ve yanıt görünür, arama çalışır | Başarı |
| K8 | Bulguyu FP olarak işaretle, gerekçe yaz | G-11 | Durum değişir, gerekçe kaydedilir | Başarı |
| K9 | Yönetici özetli HTML rapor indir | G-13 | Rapor iner ve açılır | Başarı |

## 3. Moderator betiği

```text
Merhaba, teşekkürler. Bugün bir güvenlik tarama aracını deneyeceğiz.
Amacımız sizi değil arayüzü değerlendirmek; hata yapmanız normaldir.
Lütfen yüksek sesle düşünün: ne aradığınızı, neyi beklemediğinizi söyleyin.
Size yardım etmeyeceğim; takılırsanız bunu belirtin, bir sonraki karta geçeceğiz.
Süre tutuyorum. Başlayabilir miyiz?
```

Kurallar: (1) yardım etme, (2) her takılmayı not et, (3) 3 dakikada çözülmezse
"başarısız" işaretle ve geç, (4) görev sonunda "bunu nasıl buldunuz?" sor.

## 4. Sonuç tablosu şablonu

| Kart | P1-a | P1-b | P2-a | P2-b | P3 | Başarı | Ort. süre | Not |
|---|---|---|---|---|---|---|---|---|
| K0 | | | | | | /5 | | |
| K1 | | | | | | /5 | | |
| K2 | | | | | | /5 | | |
| K3 | | | | | | /5 | | |
| K4 | | | | | | /5 | | |
| K5 | | | | | | /5 | | |
| K6 | | | | | | /5 | | |
| K7 | | | | | | /5 | | |
| K8 | | | | | | /5 | | |
| K9 | | | | | | /5 | | |

**Görev başarı oranı** = toplam başarı / (10 kart × 5 katılımcı). G4 eşiği ≥ %90.

## 5. SUS anketi (10 madde, 1–5)

1. Bu sistemi sık kullanmak isterdim.
2. Sistemi gereksiz karmaşık buldum. (ters)
3. Sistemin kolay olduğunu düşündüm.
4. Bu sistemi kullanmak için teknik destek gerekir. (ters)
5. Sistemdeki işlevlerin iyi bütünleştiğini düşündüm.
6. Sistemde çok fazla tutarsızlık olduğunu düşündüm. (ters)
7. Çoğu insanın bu sistemi hızla öğreneceğini düşündüm.
8. Sistemi kullanırken çok hantal buldum. (ters)
9. Sistemi kullanırken kendimi güvende hissettim.
10. Devam etmeden önce çok şey öğrenmem gerekti. (ters)

**SUS = ((Σ tek maddeler − 5) + (25 − Σ ters maddeler)) × 2,5**. Hedef ≥ 80.

## 6. Bulgu işleme

Her gözlem Bölüm 9.12 formatında `05-gui-ux-report.md` Ek bölümüne işlenir:
**Ekran · Sorun · Heuristic/WCAG · Persona · Önem · Ekran görüntüsü · Öneri · Kabul kriteri**.

Tekrarlayan/görev-bazlı sorunlar P2, tek katılımcıya özgü kozmetik P3.

## 7. Otomatik ön koşullar (insan oturumundan önce)

İnsan testi **ancak** şunlar geçtikten sonra anlamlıdır:

- [ ] `node tests/ui_contract.cjs` geçiyor (şu an: geçiyor — 183 görünüm).
- [ ] Playwright E2E altın yol (G-01…G-20) koşuyor. **Şu an bloke:** `playwright`
      modülü kurulu değil, 26 betik çalışmıyor.
- [ ] axe-core kritik ihlal = 0. **Yapılmadı.**
- [ ] 100k bulgu / 1M log fixture'ı ile UP-02/UP-03 ölçüldü. **Yapılmadı.**

Bu koşullar sağlanmadan insan oturumu yapılırsa sonuçlar yayın kapısı G4 için
kullanılamaz; yalnızca nitel bulgu üretir.
