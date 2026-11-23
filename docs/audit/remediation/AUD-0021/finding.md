## Mevcut testin güncellenmesi (zayıflatma değil, güçlendirme)

`desktop_storage_tests::reopening_rejects_invalid_remote_capture_kind_duplicates_and_dimensions`
eski politikayı kodluyordu: "geçersiz yakalama → açılışı reddet". Yeni politika daha güçlü bir garanti veriyor, bu yüzden test **silinmedi, genişletildi**:

| Eski iddia | Yeni iddia |
|---|---|
| `Store::open` hata döner | açılır **ve** geçersiz yakalama **servisten kaldırılmış** olur |
| — | **karantina kaydı** vardır (`kind`, `reason`, boş olmayan `payload`) |
| — | **olay günlüğünde** "set aside" kaydı vardır |
| — | **geçerli** yakalama listesi değişmeden geri açılır ve karantina birikmez |

Yani test artık "süreç başlamadı" demiyor; "geçersiz kanıt aktif olmadı **ve** hesabı soruldu" diyor — daha katı.

# AUD-0021 — One invalid persisted record blocks the whole application from starting

- **Faz / Kategori:** Faz 2 / Durum yönetimi ve kurtarma (ST-02) + Faz 4 (kanıt bütünlüğü)
- **Önem:** **P1**
- **Güven:** [DOĞRULANDI] (iki operatör raporu + release ikilisiyle uçtan uca yeniden üretim)
- **Konum:** `src/store.rs` (yükleme doğrulaması), `src/web_scanner/browser.rs:884`,
  `src/web_scanner.rs:1704` (`Invalid native web page evidence`)
- **İlgili kontrol ID'leri:** ST-02, E-05, E-10

## İkinci operatör raporu — aynı sınıf, farklı kapı

```text
# cumo --open
Cumo: Invalid native web page evidence
```

İkinci rapor, tek tek kapı avlamanın doğru olmadığını gösterdi. Bu yüzden **genel karantina politikası** uygulandı:

| Katman | Davranış |
|---|---|
| İstemci-gözlem sayısı | Yüklemede kırpılır, kayıp limitation olarak yazılır, `complete`→`limited` |
| `web_scan_report` | Doğrulanamazsa **karantinaya** alınır; kalan raporlar korunur |
| `discovery_ledger` | Karantinaya alınır, varsayılana döner |
| `fingerprint` | Karantinaya alınır, gerekçe kaydedilir |
| `desktop_capture` | Karantinaya alınır |

Karantina kaydı `workspace.quarantine[]` içinde: `at`, `task_id`, `location`, `kind`, `reason` ve **64 KiB'a sınırlı JSON payload** (elle kurtarma için). `/api/state`'te yayınlanır ve **dashboard'da uyarı bandı** olarak görünür. Hiçbir kayıt sessizce silinmez.

**Satır bazlı bütünlük kontrolleri korunuyor:** uydurulmuş `evidence_hash` hâlâ reddedilir; karantina yalnız şema/sınır uyumsuzluğu içindir.

### Uçtan uca doğrulama (release ikilisi)

```text
fixture: page.status = 99 (geçersiz)
öncesi : Cumo: Invalid native web page evidence   (exit 1)
sonrası: Cumo is ready: http://127.0.0.1:8413     (HTTP 200)
         /api/state quarantine: 1 entry
           kind=web_scan_report location=192.0.2.10:22
           reason="Invalid native web report envelope" payload=880 bytes
```

GUI kanıtı: `docs/audit/screenshots/10-quarantine-banner.png` — bant, konum, tür ve gerekçe görünüyor.

### Hâlâ açık

- **Görev düzeyi** şema uyumsuzluğu ve **okunamayan `workspace.json`** hâlâ açılışı düşürür; bir görevi karantinaya almak "çalışma alanı" kavramının yeniden tanımlanmasını gerektirir → insan kararı.
- Karantinaya alınan kayıt ürün içinde geri getirilemez; payload elle kurtarma içindir.
- Diskteki dosya bir sonraki meşru kayda kadar değişmez.

## Kullanıcı raporu

```text
# cumo --open
Cumo: Invalid browser client-observation envelope
```

Süreç `exit 1` ile çıkıyor: GUI yok, API yok, çalışma alanı listesi yok. Tek bir
veri alanı yüzünden **uygulamanın tamamı** açılmıyor.

## Kanıt

`Store::open` → `identification::validate_fingerprint` → `Report::validate` zinciri,
`browser.rs:884`:

```rust
if self.postmessage.len() > MAX_POSTMESSAGE || self.storage.len() > MAX_STORAGE {
    return Err("Invalid browser client-observation envelope".into());
}
```

`MAX_POSTMESSAGE = 32`, `MAX_STORAGE = 32`. Daha eski bir sürümle (veya bir hatayla)
yazılmış bir çalışma alanında bu diziler 32'yi aştığında yükleme reddediliyor.

Yeniden üretim (gerçek release ikilisi, sahipli fixture):

```text
fixture: 40 geçerli postMessage satırı (5 durum × 8), diğer her şey geçerli
öncesi : Cumo: Invalid browser client-observation envelope   (exit 1)
sonrası: Cumo is ready: http://127.0.0.1:8402               (HTTP 200)
         rows: 32   status: limited
         limitation: "…dropped 8 postMessage row(s)…"
         events: 1 ("…the excess postMessage/storage rows were dropped on load…")
```

## Etki

- Operatör uygulamayı hiç açamıyor; ne tarama geçmişine ne de dışa aktarmaya
  erişebiliyor. Hata mesajı bir doğrulama dizesi; ne yapılacağını söylemiyor.
- Veri kaybı **yok**: dosya yerinde kalıyor. Ama kullanıcı bunu bilemiyor.
- Bir güvenlik tarayıcısı için "tek bozuk kayıt tüm aracı kilitler" davranışı,
  ST-02 (çökme sonrası kurtarma) ile doğrudan çelişir.

## Kök neden

Beş neden:

1. **Yazma kapısı ile okuma kapısı aynı katılıkta.** 32 satır sınırı yeni yazımlar
   için doğru; **yükleme** için aynı sınırı uygulamak, geçmiş veriyi reddetmek
   demek.
2. **Tek bir kayıt tüm çalışma alanını düşürüyor.** `?` zinciri en dıştaki
   `Store::open`'a kadar çıkıyor ve süreç ölüyor.
3. **Kurtarma yolu yok.** Hata metni dosyayı korumayı söylüyor (`preserve the file
   before recovery`) ama elde dosyayı düzenleyecek bir araç/GUI yok.
4. Sınırlar (`MAX_POSTMESSAGE`) zamanla değişebilir; eski veri yeni sınıra uymayabilir.
5. Hiçbir test "eski/eksik veri yüklenebilir mi" senaryosunu ölçmüyordu; tüm testler
   geçerli veri üretiyordu.

## Uygulanan düzeltme

`browser.rs`'e yükleme-zamanı onarımı eklendi:

```rust
pub fn bound_client_observations(report: &mut Report) -> Option<String>
```

- `postmessage`/`storage` dizileri sınıra kırpılır.
- Rapora **açık bir limitation** yazılır: kaç satır düştüğü ve kanıtın **eksik**
  olduğu.
- `status == "complete"` ise **`limited`** yapılır — kanıt kaybeden bir koşu
  "tam" görünemez.
- `store.rs` yükleme yolunda `validate_fingerprint`'ten **önce** çağrılır;
  çalışma alanı olay günlüğüne tek satır kayıt düşülür.

**Önemli:** satır bazlı bütünlük kontrolleri (`evidence_hash`, `known_state`,
`origin_shape`, …) **hâlâ çalışıyor**. Yani bu düzeltme yalnız *sayı* aşımını
sınırlar; uydurulmuş/bozuk bir satır hâlâ reddedilir. Sessizce veri kabul etmiyor.

## Regresyon testleri

| Test | Ne ölçer |
|---|---|
| `bounding_client_observations_drops_the_excess_and_discloses_it` | kırpma + limitation + `limited` durumu; uyumlu raporda no-op |
| `storage_rows_are_bounded_the_same_way` | aynı kural storage için |
| `valid_but_excessive_client_observations_open_and_are_bounded` | **gerçekçi** vaka: geçerli satırlar, sadece fazla → açılır, 32'ye iner, olay yazılır |
| `oversized_client_observations_no_longer_abort_startup_with_the_envelope_error` | kullanıcının gördüğü hata dizesi artık üretilmiyor |

## Doğrulama

- `legacy_evidence` **4/0**, `web_scanner::browser` **9/0**, `store` **71/0**.
- Release ikilisi ile uçtan uca: 40 geçerli satır → **HTTP 200**, 32 satır,
  `limited`, limitation + olay.
- clippy `-D warnings`, fmt temiz.

## Kalan risk / karar

- Yalnız **bu** sınıf (istemci-gözlem sayısı) onarılıyor. Aynı şekilde katı olan
  başka yükleme kapıları (ör. `web_pages` sayısı, `finding` metin uzunlukları)
  hâlâ tüm açılışı düşürebilir. Genel bir "karantinaya al ve devam et" politikası
  ayrı bir mimari karar → `10-consolidated-roadmap.md`.
- Kırpılan satırlar geri getirilemez; yeniden tarama gerekir. Bu, raporda açıkça
  yazıyor.
- Korunan veri dosyası değiştirilmedi; kırpma yalnız bellekte, bir sonraki meşru
  kayıtta kalıcılaşır.
- Çaba: S
