# Cumo · Saldırı Yüzeyi Haritalama

[English](README.md)

Yerel ağ keşfi, kanıta dayalı servis tanımlama, web ekran görüntüleri, zafiyet triyajı ve etkileşimli port analizi — Linux üzerinde aynı kullanıcıya ait loopback çalışma alanı olarak çalışır.

**Geliştirici:** Cuma KURT · [E-posta](mailto:cumakurt@gmail.com) · [GitHub](https://github.com/cumakurt/cumo) · [LinkedIn](https://www.linkedin.com/in/cuma-kurt-34414917/)

**Lisans:** GNU Affero General Public License, **yalnızca sürüm 3** (`AGPL-3.0-only`). Telif © 2026 Cuma KURT. Ayrıntılar için [LICENSE](LICENSE) ve [NOTICE](NOTICE). Hakkında ekranı tam lisansı gösterir. Üçüncü taraf bağımlılıkların kendi lisansları geçerlidir.

Ayrıntılı ürün referansı [README.md](README.md) dosyasındadır: her ekran, port profili, keşif seçeneği, yerel denetim ailesi, kimlik doğrulama bağdaştırıcısı, Active Directory, operasyon, güvence ve rapor. Bu dosya kısa Türkçe yol arkadaşıdır.

---

## İçindekiler

1. [Cumo ne yapar?](#cumo-ne-yapar)
2. [Hızlı başlangıç](#hizli-baslangic)
3. [Gereksinimler](#gereksinimler)
4. [Kurulum](#kurulum)
5. [Çalıştırma ve CLI](#calistirma-ve-cli)
6. [Tipik iş akışı](#tipik-is-akisi)
7. [Ürün yetenekleri](#urun-yetenekleri)
8. [Güvenlik ve güven modeli](#guvenlik-ve-guven-modeli)
9. [Sınırlar ve amaç dışı konular](#sinirlar-ve-amac-disi-konular)
10. [Doğrulama](#dogrulama)
11. [Dokümantasyon haritası](#dokumantasyon-haritasi)
12. [Uygulama notları](#uygulama-notlari)

---

<a id="cumo-ne-yapar"></a>
## Cumo ne yapar?

Cumo, yetkili saldırı yüzeyini **yerel bir Linux motoru** ile haritalar; gömülü web arayüzünü varsayılan olarak `http://127.0.0.1:8362` adresinde sunar.

| Alan | Davranış |
|------|----------|
| Keşif | IPv4/IPv6 hedefler, CIDR/aralık/joker, TCP (Pcap veya Socket), isteğe bağlı UDP/ICMP/gelişmiş sondalar |
| Tanımlama | Banner’lar, HTTP(S) kanıtı, TLS sertifikaları, satıcı/ürün/teknoloji ipuçları |
| Web | Sınırlı HTTP/HTTPS sondaları ve korumalı Chromium ekran görüntüleri |
| Bulgular | 62 yerleşik maruziyet kontrolü, NVD/KEV/EPSS/OSV adayları, isteğe bağlı Nuclei eşleşmeleri |
| Kimlik bilgisi | Açıkça etkinleştirilen protokol bağdaştırıcıları (SSH, RDP, veritabanları, HTTP Basic/form, …) — varsayılan kapalı |
| Operasyon | Yinelenen izleyiciler, iş kuyruğu, şifreli yedek, güvence politikası |

Cumo bir çok kullanıcılı SaaS, uzak tarayıcı çiftliği veya “açık port / sürüm dizesi = doğrulanmış sömürülebilir CVE” iddiası değildir. Bulgular, açık güven düzeyleriyle envanter ve triyaj sinyalleridir.

---

<a id="hizli-baslangic"></a>
## Hızlı başlangıç

```sh
./install.sh
cumo --open
```

Yazdırılan adresi açın (genelde **http://127.0.0.1:8362**), adlı bir tarama oluşturun, terminal sürecini açık tutun ve **Varlıklar** / **Bulgular** üzerinden inceleyin.

Araç zinciri zaten kuruluysa:

```sh
cargo build --release --locked
./target/release/cumo --open
```

Kurulum önizlemesi (değişiklik yok):

```sh
./install.sh --dry-run
```

---

<a id="gereksinimler"></a>
## Gereksinimler

| Öğe | Notlar |
|-----|--------|
| İşletim sistemi | Linux |
| Derleme | Rust/Cargo **1.94+**, C bağlayıcı, OpenSSL, curl, gzip |
| Arayüz / raporlar | Chromium (`CUMO_CHROMIUM` yürütülebilir dosyayı geçersiz kılar) |
| SSH denetimi | OpenSSH `ssh` istemcisi |
| RDP denetimi | `xfreerdp3` veya stdin / yalnızca-kimlik-doğrulama destekli uyumlu `xfreerdp` |
| Pcap keşfi | Ham TCP soketi izni (`CAP_NET_RAW` veya root); yoksa Socket modu |

Ekran görüntüleri ve PDF raporları Chromium’u doğrudan başlatır. Chromium’u normal kullanıcı olarak çalıştırın; yakalama korumalı alanı korur ve başlangıç hatalarını açıkça gösterir.

---

<a id="kurulum"></a>
## Kurulum

### Otomatik Linux kurulumu

Proje dizininden, kendi kullanıcınızla:

```sh
./install.sh
cumo --open
```

Kurulum betiği:

- `/etc/os-release`, mimari ve eksik derleme/tarayıcı bileşenlerini algılar
- APT, DNF/YUM, Pacman, Zypper ve APK ailelerini destekler (paketler depo yapılandırmasına bağlıdır)
- Gerekirse Rust kurar, `cargo build --release --locked` ile derler
- İkiliyi `/usr/local/bin/cumo` altına, varsayılan veri dizinini `/usr/local/cumo` altına kurar (kuran kullanıcıya ait)
- Kısmi kurulumu başarı saymak yerine hatalarda durur
- Yeniden çalıştırmada: içerik değiştiyse ikiliyi günceller; çalışma alanı verisini korur; Nuclei motor/şablonlarını sürüm değişince yeniler
- Sistem paketleri ve kurulum yolları için sudo kullanır; uygulama normal kullanıcı olarak çalışır

Kurulumdaki derleme yüzdesi **yaklaşık, zamana dayalıdır** (Cargo toplam yüzde vermez). %100 yalnızca Cargo başarılı olduktan sonra gösterilir.

```sh
./install.sh --dry-run                  # Önizleme; hiçbir şey değiştirmez
./install.sh --no-system-packages       # Önkoşullar zaten kurulu
./install.sh --prefix /opt/cumo         # Alternatif kurulum öneki
```

### Elle derleme

```sh
cd cumo
cargo build --release --locked
./target/release/cumo --open
```

---

<a id="calistirma-ve-cli"></a>
## Çalıştırma ve CLI

```sh
cumo --open
cumo --port 8400 --data-dir ./my-workspace
cumo --port 0 --data-dir ./temporary-workspace   # Gerçek port başlangıçta yazdırılır
cumo --data-dir ./my-workspace --update-nvd      # Sunucusuz NVD ayna güncellemesi
cumo --build-vendor-catalog ./vendor-data        # Gömülü üretici kataloğunu yeniden üret
cumo --check-vendor-catalog ./vendor-data        # Gömülü üretici kataloğunun güncelliğini doğrula
cumo --help
```

| Bayrak / davranış | Ayrıntı |
|-------------------|---------|
| Bağlama adresi | Her zaman `127.0.0.1`; Host doğrulaması alternatif hostları reddeder |
| `--open` | `xdg-open` kullanır |
| `--data-dir` | Varsayılan `/usr/local/cumo`; çalışma alanları `workspaces/<slug>/` altında |
| `--stdio` | Doğrulama için çevrimdışı JSON API (soket/zamanlayıcı yok) |

```sh
printf '%s\n' '{"method":"GET","path":"/api/state"}' | cumo --stdio --data-dir ./offline-workspace
```

Arayüzü kullanırken ve kuyruklu/zamanlanmış görevleri beklerken motor sürecini çalışır durumda tutun.

NVD arşivleri ve doğrulanmış indeksleri, `--data-dir` seçiminden bağımsız olarak `/usr/local/cumo/nvd` altında paylaşılır. Başlangıçta yerel önbellek yüklenir; resmi metadata SHA-256 değeri değişmeyen yılların arşivi yeniden indirilmez. Besleme indirmeleri taramayı bekletmez; tarama mevcut katalog anlık görüntüsünü kullanır ve eksik katalog kapsamını olay günlüğüne yazar.

---

<a id="tipik-is-akisi"></a>
## Tipik iş akışı

1. **Tarama oluşturun** — IPv4/IPv6, alan adları, CIDR, noktalı maskeler, aralıklar, jokerler ve isteğe bağlı dışlamalar ([hedef biçimleri](docs/TARGET-FORMATS.md)).
2. **Port seçin** — Tümü (1–65535), Minimal, Web, Veritabanı, Kurumsal veya özel. Geniş aralıklar bellekte tembel kalır.
3. **Seçenekler** — Zafiyet taraması varsayılan **açık** (desteklenen tüm yerleşik kontroller birlikte). Kimlik bilgisi denetimi varsayılan **kapalı**. Nuclei, keşfedilen web uygulamaları için varsayılan **açık**.
4. **Çalıştırın** — Canlılık (önce ICMP, sonra yalnızca açık TCP) → keşif → web için ekran görüntüsü → tanımlama → bulgular/Nuclei. Duraklat / sürdür / durdur ve tek seferlik zamanlama vardır. Çalışma alanı başına en fazla **sekiz** eşzamanlı görev.
5. **İnceleyin** — Varlıklar (port sekmeleri), Bulgular triyajı, Web bulucu, Hesaplar (kabul edilen kimlik bilgileri), gerekirse Operasyonlar / Güvence.
6. **Dışa aktarın** — Kapsamlı CSV, JSON, HTML veya PDF (parolalar yok). Ekle/birleştir taramalar önceki kanıtı korur ve eşleşen `host:port` gözlemlerini günceller.

İçe aktarılan JSON asla taramayı kendiliğinden başlatmaz. `examples/sample-tasks.json` sentetik çevrimdışı bir fikstürdür; gerçek bir değerlendirme değildir.

Arayüz dili: **Ayarlar → Görünüm** (İngilizce / Türkçe). Tema: açık / koyu / sistem.

---

<a id="urun-yetenekleri"></a>
## Ürün yetenekleri

### Keşif ve kanıt

- Seçili her açık TCP portuna sınırlı **HTTP ve HTTPS** sondası (401/405 dahil tüm durumlar saklanır)
- Chromium yakalama: taze bağlam, JS çalıştırma, 1280×800 PNG; kendi imzalı/süresi dolmuş sertifikalar yalnızca **envanter** için kabul edilir; farklı host’a üst düzey yönlendirme engellenir
- Servis kanıtı: HTTP başlık/meta/çerez (değerler karartılır), SSH/SMTP/FTP/RDP/TLS gözlemleri; varsa yerel komşu önbelleğinden MAC/OUI
- Gelişmiş keşif (UDP, ICMP, NetBIOS/LLMNR, mDNS/UPnP, …): [ADVANCED-DISCOVERY.md](docs/ADVANCED-DISCOVERY.md)
- İsteğe bağlı: Linux arayüz bağlama, curl/Nuclei için HTTP(S) vekil (ekran görüntüleri doğrudan kalır), yazıcı dışlama

### Zafiyet ve istihbarat

- Zafiyet taraması açıkken **62** tipli yerleşik maruziyet kontrolü (`src/builtin_rules.rs`)
- NVD CVE 2.0 tam ayna (açılışta arka plan + **NVD kataloğu** arayüzü); triyaj için CISA KEV ve FIRST EPSS; sürümlü ekosistem kanıtında sınırlı OSV paket adayları
- Sürüm/platform eşleşmeleri platform/dağıtım çakışmasında düşürülmüş **adaylardır** — sömürü kanıtı değildir
- Gömülü üretici kataloğu: 4.676 uygulamanın tamamı aktarıldı ve her satırın benzersiz bir eşleştirme anahtarı var. Tarayıcının bugün adlandırabildiği küme daha dar: 116 gözlenebilir ürün adı 90 katalog uygulamasını çözüyor; yol/özet tablosu olan 69 uygulamanın tamamı adıyla eşleşiyor. Eklenti satırları yalnızca tam görünen adla eşleşir, kısa iç adla asla. Katalog yalnızca Rust ile yazılmış salt-okunur bir SQLite okuyucusuyla `Vulnerabilities.db` ve `*-acx.json` dosyalarından üretilen uygulama/sürüm aralığı ve yol/özet metadata’sı. Taramada yalnızca bağımsız parmak izi kanıtıyla adı belirlenmiş uygulamalar değerlendirilir; banner sürümü katalog sürüm adıyla tam eşleşmezse bilinmeyen kalır. Yol/özet eşleşmesi sürümü destekler, uyumsuzluk adayı düşürür. Bulgular `vendor_version_candidate` tipindedir; çalıştırılmış kontrol veya doğrulanmış zafiyet değildir. Salt-okunur sorgular: `GET /api/vendor-catalog`, `/search?q=`, `/lookup?app=&version=`
- Nuclei: kurulumla `/usr/local/cumo/nuclei` altında sağlama toplamı doğrulanmış motor/şablonlar; Dengeli/Hızlı önayarlar; güvenli varsayılanlar (OAST/imzasız/DAST/headless açıkça etkinleştirilmedikçe kapalı). [NUCLEI.md](docs/NUCLEI.md)
- Kural tezgâhı: özel pasif kurallar, birleşik katalog (**1.522** envanter kaydı / **1.096** yapılandırılmış PoC), yalnızca açık loopback fikstürleri için **571** taşınabilir tarama + **56** sömürü aşaması — keşifte otomatik sömürü çalıştırılmaz. [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md)

Yerel web motoru ayrıca tamamlanmış yanıtlarda anonim JSON API kimlik/kimlik bilgisi alanlarını, veritabanı istisnası sızıntılarını ve HTML bağlantılarında gözlenen OAuth implicit flow / S256 PKCE eksikliği işaretlerini değerlendirir. Hassas alan değerleri rapora yazılmaz. OAuth işaretleri sunucuda doğrulanmış açık anlamına gelmez; rol/nesne erişim kontrolü ve iş mantığı değerlendirmesi için test oturumları ve beklenen yetkilerin tanımlanması gerekir.

### Kimlik bilgisi denetimi (yalnızca yetkili kullanım)

Bağdaştırıcılar: SMTP STARTTLS/SMTPS, RDP NLA, SSH, FTP/FTPS, HTTP(S) Basic, HTTP(S) form girişi, MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT, VNC.

- Varsayılan olarak paketlenmiş protokol sözlükleri; çalışma alanında düzenle/değiştir/geri yükle
- Deneme/gecikme sert sınırları; parolalar stdin ile, dışa aktarımda saklanmaz (yalnızca kullanıcı adı + parola listesi **indeksi**)
- TLS/SSH host anahtarları için güven gerekir; eksik bağımlılık ve protokol hataları asla “kabul edildi” olmaz
- Ayrıntılar: [CREDENTIAL-VALIDATION.md](docs/CREDENTIAL-VALIDATION.md)

### Operasyonlar, güvence ve raporlama

- Genel bakış, Analiz grafikleri/kayıtları, Operasyon merkezi (izleyiciler, kuyruk, TLS envanteri, şifreli yedek, isteğe bağlı webhook)
- Güvence: merkezi tarama politikası, kapsama, soruşturmalar, SLA’lar, sapma, envanter mutabakatı ([ASSURANCE.md](docs/ASSURANCE.md), [OPERATIONS.md](docs/OPERATIONS.md))
- HTML/PDF şablonları: `technical` / `executive` / `remediation`; isteğe bağlı markalı kapak
- İsteğe bağlı FOFA zenginleştirmesi host’ları incelemeye alır ve kendi başına tarama başlatmaz ([INTEGRATIONS.md](docs/INTEGRATIONS.md))

---

<a id="guvenlik-ve-guven-modeli"></a>
## Güvenlik ve güven modeli

| Konu | Davranış |
|------|----------|
| Bağlama | Yalnızca `127.0.0.1` |
| Tarayıcı CSRF | Host / Origin / `Sec-Fetch-Site` kontrolleri |
| Değişiklikler | JSON POST’lar ve sözlük içeriği GET’leri için `X-Cumo-Token` gerekir |
| Ekran görüntüleri / yollar | Yalnızca bir görevde referans verilen güvenli PNG adları |
| Çalışma alanı | Aynı kullanıcılı yerel süreç güveni — **çok kullanıcılı kimlik doğrulama değildir** |
| Depolama | Çalışma alanı JSON’u diskte şifreli değildir (şifreli yedek ayrı ve isteğe bağlıdır) |

Yalnızca **değerlendirme yetkiniz olan** ağları ve sistemleri tarayın. Kimlik bilgisi denetimi ve Nuclei gürültülü veya hassas trafik üretebilir; kapsamı dar tutun.

---

<a id="sinirlar-ve-amac-disi-konular"></a>
## Sınırlar ve amaç dışı konular

- Tam tescilli CVE/PoC ürün veritabanı veya otomatik sömürü çalışma zamanı değildir
- CSRF / SPA / captcha form girişleri desteklenmez
- NVD adayları geri taşıma veya hatalı banner’larda yanlış pozitif üretebilir
- İşletim sistemi etiketleri banner ipuçlarıdır; doğrulanmış parmak izi değildir
- Pcap modu IPv4 SYN keşfidir; tam paket yakalama yığını değildir
- Bulut pazaryeri, uzak Cumo sunucuları, DOCX Word şablonları ve tescilli üçüncü taraf görev ikilileri kapsam dışıdır

Tam kapsam ve boşluklar: [FEATURES.md](docs/FEATURES.md).

### Depolama ve kapasite (özet)

- Görev başına en fazla **65.536** genişletilmiş hedef kimliği ve **65.535** TCP portu; **200** saklanan görev
- Keşif/analiz sırasında kontrol noktaları; ani kesmede kaydedilmemiş iş kaybolabilir; yeniden başlatma etkin görevleri **Kesintiye uğradı** yapar
- Varsayılanlar ve ayarlar: Pcap hız önayarları, Socket eşzamanlılığı 16–1024, analiz işçileri 1–32 — ayrıntılar için [FEATURES.md](docs/FEATURES.md) ve kaynak ayar doğrulaması

---

<a id="dogrulama"></a>
## Doğrulama

```sh
cargo fmt --check
cargo test --offline --bin cumo
cargo clippy --offline --bin cumo -- -D warnings
cargo build --release --locked
node --check ui/app.js
node --check ui/assurance.js
node tests/ui_contract.cjs
node tests/analysis_contract.cjs
python3 tests/installer_update.py
bash -n install.sh
shellcheck install.sh
./install.sh --dry-run
```

Node arayüz sözleşmeleri sistem `postcss` paketini kullanır (Debian’da `node-postcss`). Canlı fikstürler yalnızca loopback kullanır. Sonuçlar ve doğrulanmayan yollar: [VALIDATION.md](docs/VALIDATION.md).

---

<a id="dokumantasyon-haritasi"></a>
## Dokümantasyon haritası

| Belge | Konu |
|-------|------|
| [FEATURES.md](docs/FEATURES.md) | Uygulanan özellikler ve açık boşluklar |
| [INTERFACE.md](docs/INTERFACE.md) | Arayüz davranışı |
| [NUCLEI.md](docs/NUCLEI.md) | Nuclei entegrasyonu |
| [VULNERABILITY-INTELLIGENCE.md](docs/VULNERABILITY-INTELLIGENCE.md) | NVD / KEV / EPSS / OSV |
| [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md) | Kurallar ve PoC tezgâhı |
| [CREDENTIAL-VALIDATION.md](docs/CREDENTIAL-VALIDATION.md) | Kimlik bilgisi bağdaştırıcıları |
| [OPERATIONS.md](docs/OPERATIONS.md) / [ASSURANCE.md](docs/ASSURANCE.md) | Operasyon ve politika |
| [ADVANCED-DISCOVERY.md](docs/ADVANCED-DISCOVERY.md) | UDP/ICMP/IPv6 ve ilgili |
| [TARGET-FORMATS.md](docs/TARGET-FORMATS.md) | Hedef sözdizimi |
| [ANALYTICS.md](docs/ANALYTICS.md) | Analiz modülü |
| [INTEGRATIONS.md](docs/INTEGRATIONS.md) | FOFA ve bağlı hizmetler |
| [VALIDATION.md](docs/VALIDATION.md) | Test sonuçları |
| [TECHNOLOGY-ICONS.md](docs/TECHNOLOGY-ICONS.md) | İkon kataloğu |
| [README.md](README.md) | Bu kılavuzun İngilizcesi |

Teknik uygulama belgeleri (`docs/` altındaki çoğu dosya) İngilizce tutulur; ürün arayüzü Ayarlar’dan Türkçe seçilebilir.

---

<a id="uygulama-notlari"></a>
## Uygulama notları

Rust motoru gömülü anlamsal HTML/CSS/JavaScript sunar — ön yüz derleme sistemi, CDN veya Electron yoktur. Koordinasyon `src/scanner.rs` içindedir; analiz aşamaları `fingerprint.rs`, `auth.rs`, `vulnerability.rs`, `web.rs`; kalıcılık/yaşam döngüsü `store.rs` ve `api.rs`. Chromium, DevTools borusu üzerinden yönetilir. `build.rs` yeniden üretilebilir derleme için girdileri izler.

Birincil referanslar: [Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/), [curl](https://curl.se/docs/manpage.html), [FreeRDP](https://github.com/FreeRDP/FreeRDP/blob/master/client/common/cmdline.h), [RDP müzakeresi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/902b090b-9cb3-4efc-92bf-ee13373371e3).

Orijinal incelemede kullanılan çevrimdışı kaynak dağıtımı ayrı ve değişmeden kalır; Cumo çalışma zamanında onu yüklemez veya yürütmez.
