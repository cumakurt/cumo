# Cumo

Cumo, Linux üzerinde çalışan yerel ağ envanteri, güvenlik değerlendirmesi ve web testi uygulamasıdır. Tarama motoru, API, depolama, raporlama ve geliştirme araçları Rust ile yazılmıştır. HTML, CSS ve JavaScript arayüzü uygulamaya gömülüdür; ürünü çalıştırmak için ön yüz derleme hizmeti veya Python gerekmez.

[English](README.md) · [Lisans](LICENSE) · [Veri kaynakları ve köken bilgisi](resources/README.md)

Cumo tek yerel kullanıcı için tek süreç olarak çalışır, yalnızca loopback adresine bağlanır ve çalışma alanlarını yerelde saklar. Yalnızca değerlendirmeye yetkili olduğunuz sistemlerde kullanın. Bir gözlem, sürüm adayı veya tamamlanmamış kontrol tek başına zafiyet ya da güvenlik kanıtı değildir.

## Arayüz galerisi

Aşağıdaki ekran görüntüleri sentetik dokümantasyon verisi kullanır (`192.0.2.0/24` örnekleri). Canlı bir değerlendirme kanıtı değildir. Dosyalar [docs/readme/](docs/readme/) altındadır; `tools/readme-screenshots.cjs` ile yeniden üretilebilir.

![Sentetik varlık ve bulgularla operasyon özeti](docs/readme/overview-tr.png)

![Bulgular ve maruziyet incelemesi](docs/readme/findings.png)

![Varlık envanteri](docs/readme/assets.png)

![Web güvenlik kaydı](docs/readme/web-security.png)

![Raporlar ve dışa aktarım](docs/readme/reports.png)

![İngilizce genel bakış](docs/readme/overview.png) · ![Koyu tema](docs/readme/overview-dark.png)

Ayrıca: [Tarama görevleri](docs/readme/tasks.png), [Web scan başlatıcı](docs/readme/web-scan.png), [SMB scan](docs/readme/smb-scan.png).

## Kurulum ve çalıştırma

Gereksinimler: Linux, **Rust 1.94+**, Cargo, C bağlayıcısı, OpenSSL geliştirme dosyaları ve sistem OpenSSL TLS/kripto kütüphaneleri. Kurucu dağıtım paketlerini kontrol eder ve kurabilir. Web ekran görüntüsü, tarayıcı keşfi ve PDF için Chromium gerekir. İsteğe bağlı yeteneklerin ek araçları aşağıda açıklanmıştır.

```sh
./install.sh --dry-run
./install.sh
sudo cumo --open
```

Yönetilen kurulum `/usr/local/cumo` kullanır. Kurulum root yetkisi gerektirir ve kendini sudo ile yeniden çalıştırır; bu yüzden normal kabuğunuzdan başlatabilirsiniz. Cumo da root olarak çalışır ve `/usr/local/bin/cumo` ile `/usr/local/cumo` ağacının tamamı `root:root` sahipliğindedir (ikili `0755`, veri dizini `0750`). Yeniden çalıştırma, içeriğe dokunmadan mevcut kurulumun sahipliğini düzeltir. `--dry-run` hiçbir şey değiştirmediği için yetki istemez. Güncelleme çalışma alanlarını korur. Önce yapılacak işlemleri görüntüleyebilirsiniz:

```sh
./install.sh --no-system-packages --prefix /opt/cumo
```

Kaynaktan derleme:

```sh
cargo build --locked --release --bin cumo
./target/release/cumo --data-dir "$HOME/.local/share/cumo" --open
```

Cargo bağımlılıkları önbellekteyse `--offline` kullanılabilir. Ürünü derlemek veya çalıştırmak için Node paket kurulumu gerekmez.

Komut satırı seçenekleri:

- `--bind 127.0.0.1`: yalnızca loopback IPv4/IPv6.
- `--port 8362`: yerel arayüz/API portu; `0` boş port seçer.
- `--data-dir YOL`: çalışma alanı kökü; varsayılan `/usr/local/cumo`.
- `--open`: başlangıçta tarayıcıyı açar.
- `--stdio`: HTTP sunucusu, zamanlayıcı ve arka plan veri güncelleme işçileri olmadan satır başına JSON API.
- `--update-nvd`: NVD aynasını günceller.
- `--build-vendor-catalog DİZİN` / `--check-vendor-catalog DİZİN`: kullanıcının sağladığı üretici dizininden metaveri üretir/doğrular.
- `--help` / `--version`.

Ortak NVD aynası `--data-dir` seçeneğinden bağımsız olarak `/usr/local/cumo/nvd` altında bulunur. Normal sunucu başlangıcında ve altı saatte bir NVD güncellemesi denenir. Yıl arşivi yoksa 26 Kasım 2026 tarihli NVD kesitinden desteklenen ürün/sürüm kayıtları kullanılır. KEV içe aktarılmamışsa 25 Kasım 2026 tarihli 1.805 kimlik önceliklendirmeye katılır. İlk veri indirmesinin bitmesi tarama başlatmanın ön koşulu değildir. Her tarama mevcut istihbaratın sabit bir anlık görüntüsünü kullanır; eksik katalog kapsamını kaydeder.

## Gezinme ve günlük kullanım

Arayüz, göreve göre gruplanmış 23 bölüme sahiptir:

- **Çalışma alanı:** Genel Bakış, Görevler, Web Scan, Bulgular, Varlıklar.
- **İnceleme:** SMB Scan, Analiz, Ağ, Web Güvenliği, Web, Ekran Görüntüleri, Hesaplar.
- **İşletim:** Operasyonlar, Güvence, Raporlar, Etkinlik.
- **Başvuru:** Kurallar, NVD, İkonlar, Yetenekler, Servisler.
- **Ayarlar ve Hakkında**, yan menünün alt bölümündedir.

SMB Scan, kendi raporlarını ve kanıtlarını saklayan bağımsız bir paylaşım tarayıcısıdır; çalışma alanı görev veya varlığı oluşturmaz. Web Scan web değerlendirmesini başlatır. Her tarama türünün Workspace altında tek bir yeri vardır: Overview, Scan tasks, Network scan, Web scan, SMB scan ve Active Directory scan; Overview dört başlatıcıyı da tekrarlar. Analiz içinde kayıtlı protokol analizi, Active Directory kanıtları ve Active Directory’nin yanında sekmeler halinde Web Güvenliği ile Web manzarası yer alır. Mevcut görev/varlık kayıtlarına erişim, hash bağlantıları ve AD yol takma adı korunur.

Ortak tipografi, boşluklar, durum adları, formlar ve inceleme panelleri Cumo tasarım dilini ve uygulamaya özel devre sembollerini kullanır. Türkçe/İngilizce, açık/koyu/sistem teması, sıkı görünüm, daraltılabilir yan menü ve dar ekran menüsü desteklenir. Komut paleti Ctrl/Cmd+K ile açılır. Görev kapsamı görünür kalır; görünüm filtreleri oturum içi geri gezinmede, kayıtlı görünümler ve sütun tercihleri tarayıcı depolamasında korunur.

Servis kimlikleri nötr zeminlerde yerel SVG grafiklerle gösterilir; yaygın servislerin ayrı simgeleri, diğer protokollerin kısa kimlikleri vardır. Yapılandırılmış ürün tanımlaması katalog logosunu korur; yalnızca port numarasından marka seçilmez.

## Normal ağ taraması

Dört adımlı sihirbaz kapsam, keşif, değerlendirme ve son kontrolü düzenler. Normal taramada zafiyet değerlendirmesi, Nuclei ve salt okunur genişletilmiş protokol denetimleri varsayılan olarak açıktır. Kimlik bilgisi denetimi, AD devam taraması ve ileri düzey müdahaleci işlemler ayrıca seçilir. Genişletilmiş protokol denetimleri sınırlı salt okunur protokol değerlendirmesi ekler; değişiklik, sır çıkarma, komut çalıştırma, kesinti, fuzzing, exploit ve kaba kuvvet sınıfları açıkça seçilmeye devam eder ve anahtar olarak görünür. Servis tanıma keşfin parçasıdır; eski protokol tanıma kapatma alanlarıyla devre dışı bırakılamaz.

Hedefler IP, ana makine adı, aralık, CIDR ve HTTP(S) URL olabilir. URL şeması, açıkça belirtilen port ve yol korunur. Hariç tutmalar sonrasında görev başına en fazla **65.536 hedef kimliği** ve **65.535 TCP portu** seçilebilir. Ana makine adları çözümlenip adreslere sabitlenir; çözümlenen hariç adresler de uygulanır. IPv4-eşlemeli IPv6 adresleri (`::ffff:x.x.x.x`) IPv4 aralık listesine kanonikleştirilir; böylece bir IPv4 hariç tutması atlanamaz. Link-local IPv6 için arayüz gerekir; IPv6 alt ağı örtük olarak numaralandırılmaz.

Default profili yalnızca 1.000 TCP portu içerir; UDP keşfi hiçbir port profiliyle etkinleştirilmez. UDP taraması ayrı ve açık bir seçimdir, en fazla 128 seçili portla sınırlıdır ve yalnızca gönderilen protokol sorgusuyla eşleşen yanıt yanıt olarak raporlanır. Eşleşmeyen veya opak bir datagram **doğrulanmamış** gözlem olarak kalır ve bir hedefi asla canlı saymaz. Diğer profiller web, veritabanı, kurumsal/AD, Windows, uzaktan erişim, depolama, sanallaştırma, konteyner, posta, veri, gözlemlenebilirlik ve özel portları kapsar. UDP sessizliği **bilinmiyor** olarak kalır.

### TCP port taramasından önce canlılık keşfi

Canlılık açıkken Cumo önce hedefleri çözümler, yanıt verenleri doğrular, ardından olağan keşfi ve tam TCP port taramasını doğrulanan hedeflerde yürütür. ICMP ile seçili portlardan en fazla dört TCP örneği eşzamanlı denenir; URL’nin açık portu dikkate alınır. İlk geçerli olumlu yanıt diğer denemeleri ve hız sınırı kuyruğundaki beklemeleri iptal eder. Hedefler eşzamanlı işlenir, doğrulanamayanlara sınırlı yeniden deneme uygulanır.

TCP ret/reset yanıtı, ARP/komşu kaydı veya ilgisiz paket hedefi canlı saydırmaz. ICMP yanıtında kaynak, kimlik, sıra numarası ve yeni rastgele nonce eşleşmelidir; IPv4 sağlama toplamı kontrol edilir. Belirsiz, multicast ve genel broadcast adresleri reddedilir. Ayrıntılar: [uygulama ve doğrulama](tasks/host-liveness-validation.md).

Sessizlik **doğrulanamadı** anlamına gelir; kapalı demek değildir. ICMP filtreleniyor ve servis örneklenen portlar dışında çalışıyorsa canlı hedef atlanabilir. Bütün hedeflere tam TCP taraması gerektiğinde canlılık kapısını kapatın. Proxy/SYN proxy davranışı nedeniyle mutlak sıfır yanlış pozitif kimlik garantisi verilemez. Açıkça seçilen ileri UDP/yol işlemleri, TCP canlılık kapısından ayrı olarak çözümlenmiş hedefleri inceleyebilir.

Pcap modu ham soket yetkisi varsa IPv4 SYN kullanır; yoksa Socket moduna geçilir. IPv6 soket kullanır. Görev hızı ve eşzamanlılık canlı değiştirilebilir. Duraklatma, sürdürme, durdurma, yeniden tarama, hedef ekleme ve zamanlama vardır. Çalışma alanı başına en fazla sekiz etkin görev, 200 kayıtlı görev ve toplam 16 çalışma alanı desteklenir. Yeniden başlatmada önceki etkin görevler kesintiye uğramış olarak yüklenir.

## Ayrı Web Scan akışı

Başlatıcı hedef seçimi, profil, yapılandırma, başlatma, gerçek ilerleme ve sonuç incelemesini bir araya getirir. 22 profil vardır: Full, Deep, Discovery, Headers, Passive, API, Quick, OWASP, XSS, SQL injection, SQL differential, SQL timing, Traversal, Template, NoSQL, SSRF, Browser XSS execution, Command, LDAP, XPath, CRLF ve Redirect.

Hem normal tarama sihirbazı hem Web Scan başlatıcısı her hedefi yazılırken doğrular. Web Scan başlatıcısı yalnızca IPv4/IPv6 adreslerini, alan adlarını ve HTTP(S) URL'lerini kabul eder; normal sihirbaz ek olarak CIDR, noktalı ağ maskesi, IP aralığı ve IPv4 jokerlerini kabul eder. URL içinde kimlik bilgisi, fragment, ters bölü, kontrol karakteri, geçersiz port, bozuk yüzde kodlaması ve Web Scan başlatıcısında joker ana bilgisayar adları gerekçesiyle birlikte anında reddedilir; geçersiz hedef Preview ve Başlat düğmelerini kapatır. Rust API aynı kuralları uyguladığı için reddedilen bir değer hiçbir zaman görev oluşturmaz.

Ayrı Web Scan başlatıcısında **Nuclei varsayılan olarak kapalıdır**; bağımsız açılabilir. Bu davranış normal tarama sihirbazından farklıdır. Hazırlanan görevler yerel web keşfini, yalıtılmış tarayıcı Workflow keşfini, yol keşfini ve sınırlı HTTP kanıt saklamayı açar.

Bütün site modu seçili origin’in kökünden ve verilen yollardan başlayarak uygun kaynakları izler. URL yolunun verilmesi tek başına alt ağaç sınırı oluşturmaz. Başka origin reklamları otomatik hedefe dönüştürülmez. Deep modu uygulanmış her aileyi yalnızca verilen yollarda çalıştırır ve hedef başına 256 sayfa, 8.192 istek, sekiz derinlik, 64 MiB ve 600 saniye sınırları kullanır; değerlendirilecek URL’leri bilen operatör her URL için bütün site taraması ödemez. Quick modu 32 sayfa, 256 istek, dört derinlik, 16 MiB ve 120 saniye sınırları kullanır; yol/sorgu keşfi azaltılır, zamanlama ve tarayıcıda çalıştırma aileleri kullanılmaz.

Bütün site modu sınırlı tarayıcının sayfa/istek/derinlik/şablon/sorgu kotalarını kaldırır. Eksiksiz kapsama garantisi değildir: zorunlu süreç kaynak zarfları sayfa, istek, saklanan yanıt baytları, bildirilen yüzeyler, frontier boyutu ve çalışma süresini sınırlar; bunlardan birine ulaşılması taramayı durdurur ve `limited` olarak işaretlenmiş kısmi bir rapor üretir. Aktarım, ayrıştırma, tarayıcı, çalışma süresi ve depolama korumaları geçerlidir; atlanan ve kısmi kapsam açıklanır. Genel API web tarayıcısının varsayılanları daha tutucudur ve ayrı başlatıcının varsayılanlarıyla aynı değildir. Sınırlı statik keşifte sonlandırılmış kontrol noktaları devam için kullanılabilir; tarayıcı/bütün site taramaları eski sınırlı kontrol noktalarını kullanmaz.

Açık yol izin/ret kuralları hem özgün hem kanonik karşılaştırma yoluna uygulanır; yüzde kodlamalı eşdeğer yollar yapılandırılan kapsamı genişletemez. İstek URL baytları korunur.

Yerel motor pasif politikaları ve açıkça yapılandırılmış yansıma/işaretleme, SQL hata/fark/zamanlama, traversal, şablon, NoSQL, SSRF, tarayıcı XSS, komut, LDAP, XPath, XXE, CRLF ve yönlendirme kontrollerini içerir. Pasif yanıt incelemesi olağan başlık ve çerez politikasını, CORS ve kimlik bilgisi ifşasını, debug/hata sayfalarını, sürüm bildiren başlıkları, reklam edilen metotları, eşitleyici token envanterini, form eylemlerini, gezilebilir dizin indekslerini, üretim dışı metin dosyalarını ve hassas ikili dosyaları (kasa veritabanları, erişim kayıtları, SQL dökümleri, arşivler, anahtar materyali ve yapılandırma yedekleri) kapsar; her satır kendi sınırını belirtir ve gövde değerlerini saklamaz. Statik JavaScript analizi ayrıca izin listesindeki GET istemci çağrılarını, enterpolasyonlu rota şablonlarını ve tanımlı `params` adlarını kod çalıştırmadan okur. Kalıcı XSS ve XXE için açık, gözden çıkarılabilir test ortamı sözleşmesi gerekir. Yetkilendirme, BOLA/BFLA, toplu alan ataması ve iş akışı kontrolleri doğrulanmış oturumlar ve tanımlı beklentiler gerektirir; uygulama hesap veya izin kuralı uydurmaz.

Oturumlu taramalarda, normal tarama sihirbazındaki **Kişisel JSON alan kuralları** alanına uygulamanın erişim politikasını girin. Örneğin aşağıdaki kural, finans rolünün tam olarak on basamaklı vergi numarasını görebildiğini belirtir. Farklı bir doğrulanmış rolde tam değer gözlenirse WebScan rolü ve JSON yolunu raporlar. Aynı kişisel alanı taşıyan ve paylaşımlı önbelleğe açıkça izin veren yanıt ayrıca işaretlenir. Kurallar yalnızca toplanmış tam GET yanıtlarına uygulanır. UUID alanlarında `digits` yerine `"uuid":true` kullanılır.

```json
[{"path":"/api/account","pointer":"/taxId","digits":10,"allowed_roles":["finance"]}]
```

Derleme çıktısını dağıtımdan önce `cumo --review-build-artifact dist/app.js.map` ile inceleyebilirsiniz. Komut yerel JavaScript, JSON ve düz v3 kaynak haritalarında OpenSSL ile okunabilen gömülü özel anahtarları kontrol eder. Eşleşen dosyanın `reviewed_build_sha256` değerini Web Scan gelişmiş seçeneklerindeki **İncelenmiş derleme özetleri** alanına ekleyin. WebScan topladığı tam yanıtın baytları eşleştiğinde dağıtılan dosyayı raporlar. GraphQL hata yanıtlarında istemciye dönen çağrı yığınları varsayılan pasif kontrole dahildir.

Debian paketlerinde kimliği doğrulanmış envanter toplaması ikili paketin yanı sıra kaynak paket adını ve revizyonunu saklar. OSV değerlendirmesi dağıtım sürümünü ve kaynak revizyonunu kullanır. Basit Debian sürüm aralıkları yerel `/usr/bin/dpkg` ile karşılaştırılır. Eski envanter kayıtlarına kaynak revizyonunu eklemek için envanteri yeniden toplayın.

OpenAPI 2/3 JSON, GraphQL alt kümesi, WSDL ve OpenRPC ile API envanteri hazırlanabilir. Çevrimdışı önizleme sunucuya bağlanmaz. Yalnızca açıkça uygun ve kapsama bağlı GET işlemleri keşfedilir; reklam edilen işlem keyfî değişiklik yetkisi vermez.

Tarayıcı keşfi Chromium’u sabitlenmiş yerel aktarım ve Linux ağ çıkış kısıtlarıyla kullanır. Dinamik yollar, fetch istekleri, çerçeveler ve desteklenen shadow-DOM etkinliği gözlenebilir. Yalıtım yeteneği yoksa değerlendirilmedi olarak gösterilir. Bu destek her SPA, CAPTCHA, MFA veya dış kimlik sağlayıcı akışının otomatik tamamlanacağı anlamına gelmez.

### Değerlendirme kapsamı

Web Scan genel görünümü görev durumunu yerel motorun değerlendirme kapsamından ayırır. Görev tamamlanmış olsa da motor raporu kısmi ise kapsam kısmi kalır; rapor veya yanıt yoksa değerlendirilmedi olarak gösterilir. Matris, kayıtlı ailelerden çalıştırıldı, kısmi, değerlendirilmedi, seçilmedi ve uygun girdi yok durumlarını; değerlendirilen/uygun/atlanan sayıları gösterir. Sıfır bulgu ve uygun girdi bulunamaması güvenli olunduğunu kanıtlamaz. SQL boolean/zamanlama şimdilik ortak fark kaydını kullanır; tarayıcı, türlenmiş girdi, hassas keşif ve haricî motor ayrıntıları kendi raporlarında kalır.

Ayrıntılı görev API görünümündeki `web_coverage` türetilmiştir; `web_execution` motor durumu, değerlendirme zamanı ve rol içerir. Hafif özet sorgusu ve kalıcı JSON aktarım şeması korunur. HTML/PDF aynı kapsam sınıflandırmasını kullanır; aile tablosu 256 satırla sınırlanır ve kesinti açıkça belirtilir. Geliştirme işleri ve kabul ölçütleri [plan dosyasında](tasks/development-roadmap.md) izlenir.

### Hassas dosya, yedek ve dizin keşfi

Hassas keşif açıkça isteğe bağlıdır (`sensitive_checks`, varsayılan kapalı). Yerel web taramasında açıldığında tarama kökü, tohum dizini ve yapılandırılmış yol önekleri altında yedek sonekleri, arşiv adları, yapılandırma/ortam dosyaları, veritabanı dökümleri, günlükler, VCS üst verisi ve dizin denemelerinden oluşan sınırlı ve belirlenimci bir aday kümesi üretir. Yalnızca GET istekleri gönderir; kapsam, hariç tutmalar, robots, yol politikası, gizleme, hız sınırı ve istek/gövde/süre bütçelerini bağlantı keşfiyle aynı şekilde uygular ve sınıflandırma için yönlendirmeleri izlemez.

Aday dizin başına iki nonce soft-404 kontrolü istenir. Kontrol imzasıyla eşleşen yanıtlar bastırılmış aday olarak kaydedilir, bulgulardan açıkça ayrılır ve ifşa sayılmaz; catch-all davranışı olan bir dizindeki gerçek dosyalar yine de bildirilebilir. Kanıt yalnızca HTTP durumu, içerik türü/uzunluğu, içerik imzası, SHA-256 özeti, izin listesindeki yanıt başlıkları ve sınırlı, gizlenmiş bir metin önekini saklar. Tam gövdeler, kimlik bilgileri, token’lar ve özel anahtar materyali hiçbir zaman saklanmaz veya gösterilmez.

Rapor bölümü yalnızca aday bütçesi tükenmediğinde ve kontroller kararlı olduğunda `complete` bildirir; aksi halde atlanan sayılarla birlikte `partial` olur ve atlanan adaylar temiz değil, değerlendirilmemiş sayılır. Bu keşif tanısaldır: bildirilen bir yol o yolun maruz kaldığını gösterir; istismar, içerik erişimi veya veri ifşası kanıtı değildir.

### Geçici doğrulanmış oturumlar ve kayıt aracı

Doğrulanmış web oturumları ve canlı tarayıcı giriş kayıt aracı uygulanmıştır. Tespit bakımı ve gözlenen varlık bağlamından erişilir. Oturum; gözlenen origin, açık görev/kök/rol kapsamı, 2xx yanıt ve boş olmayan kimlik işareti içeren korumalı GET doğrulaması, 1–1.800 saniyelik ömür gerektirir. Yerel keşifte en fazla üç ayrı rol referansı kullanılabilir.

Form/JSON girişi ve açık yenileme işlemi, kapsamdaki gizli alan/JSON/header değerlerini çıkarabilir. Tarayıcı girişi sonlu bir adım dizisi kullanır. Kayıt aracı önizleme, kontrol seçimi, doldurma, tıklama, gezinme, bitirme, tekrar oynatma ve iptal destekler. Durum değiştiren POST için tanımlı izin gerekir; keşfedilen yazma işlemleri otomatik oynatılmaz. Özel değerler geçicidir. Süreç yeniden başladığında canlı oturum sırları silinir, kuyruktaki referansların kullanılamadığı görünür kalır.

Bu akış klasik kimlik bilgisi denetimindeki basit HTTP form girişinden ayrıdır. Klasik denetim genel çok adımlı/CSRF/SPA giriş otomasyonu sağlamaz.

### Bulgu ayrıntısı ve HTTP kanıtı

Bulgu açıldığında kaynak, önem/güven, sayfa/kontrol bağlamı, öneri ve mevcut kapsam kanıtı gösterilir. **Gönderilen istek** ve **alınan yanıt** ayrı incelenir. HTML metni güvenli biçimde kaçırılarak gösterilir ve çalıştırılmaz. Origin/yol ilişkisi tek başına belirli bir alışverişin bulguya neden olduğunu kanıtlamaz.

Hazırlanan Web Scan görevleri en fazla **64 HTTP alışverişi**, **toplam 1 MiB** ve **istek/yanıt bölümü başına 16 KiB** saklar. Gönderilen baytlar, yanıt başlıkları, çözümlenmiş metin ve özgün aktarım SHA-256 değeri ayrılır. Kimlik bilgisi başlıkları ile saklanan istek hedefleri ve URL başlıklarındaki sorgu/fragment değerleri gizlenir. Anonim metindeki tanınan kimlik bilgisi alanları maskelenir; JSON/form alanları normalleştirilebilir ve eksik yapılandırılmış gövdeler atlanabilir. Etiketsiz sırlar ve kişisel veriler kapsamlı biçimde sınıflandırılmaz. API anahtarı dahil kimlik bilgisi başlığı taşıyan alışverişlerin gövdeleri atlanır. Bu işlem yeni toplanan kanıta uygulanır; önceki kayıtlar yeniden yazılmaz. Kimlik doğrulanmış, ikili, kodlanmış veya UTF-8 olmayan gövdeler atlanabilir; eksik/kesilmiş kanıt etiketlenir. Haricî Nuclei çıktısı ve her Chromium olayı otomatik tam ham kayıt içermez. Önceden saklanmamış tarihî gövdeler sonradan üretilemez.

## Ayrı SMB Scan akışı

SMB Scan görünümü guest, kullanıcı adı/parola, NT hash ve Kerberos kimlik doğrulamasını destekleyen bağımsız bir paylaşım tarayıcısıdır. Çalışma alanı görev, varlık ve bulgu modelinden bilinçli olarak ayrıdır: her tarama, raporu ve seçilen kanıtlar `<data-dir>/smb-scans` altında saklanır (varsayılan `/usr/local/cumo/smb-scans`).

Tarama paylaşım duyurularını listeler, isteğe bağlı açık paylaşım listesini izler, her paylaşımı sınırlı derinlik ve giriş bütçesiyle genişlik öncelikli gezer ve dosya adı/yolunu özel anahtarlar, bulut/DevOps kimlik dosyaları, kayıt defteri kovanları, `ntds.dit`, kurulum yanıt dosyaları, uygulama yapılandırması, parola veritabanları, VPN profilleri, yedekler ve veritabanı dışa aktarımları için sınıflandırır. Eşleşen dosyalar dosya ve tarama başına bayt sınırları içinde indirilir; içerik işaretleri değer olarak değil etiket olarak saklanır. Her indirilen dosya kurulum başına bir anahtarla AES-256-GCM ile mühürlenir, `0600` izniyle tutulur ve özgün baytların SHA-256 özetiyle doğrulanır; `Kanıtları buda` yaş/sayı tabanlı saklama ilkesi uygular; durdurulan bir tarama sürdürülebilir: yalnızca sonucu kayıtlı olmayan hedefler yeniden ziyaret edilir, kapsam/filtre/limitler kayıtlı taramadan kurulup yapılandırma parmak iziyle doğrulanır.

Seçilen bulgular, görev/varlık/bulgu modeline girmeden kalıcı Operations vakaları olarak açılabilir. Vaka kimliği dosyalar için sunucu/paylaşım/yol, erişim bulguları için sunucu/paylaşım/kuraldır; aynı bulgu yeniden tarandığında kopya yerine aynı vaka güncellenir. Vakalar önem, sorumlu, karar, SLA son tarihi ve düzeltme geçmişi taşır; tarama silinse veya budansa vakalar korunur ve kaynağı silinmiş olarak işaretlenir. Vakaya dosya içeriği, kimlik bilgisi veya indirilen kanıt kopyalanmaz. Tamamlanmış bir tarama, tekrarlanan bir Operations izlemesi olarak da zamanlanabilir: her çalışma aynı yapılandırmadan yeni bir tarama başlatır, önceki tamamlanmış taramayla karşılaştırır ve yalnızca yeni dosya bulguları ile yeni paylaşım erişimi bulguları için vaka açar. Kaldırılan dosyalar ve çözülen erişim bulguları raporlanır ancak vakaları otomatik kapatmaz; eksik (sınırlı) karşılaştırma silme olarak yorumlanmaz, uyarı olarak işaretlenir. Parola ve NT hash sırları hiçbir zaman saklanmadığı için yalnızca guest ve Kerberos taramaları zamanlanabilir.

Oturumlar zorunlu imza doğrulamasıyla SMB 2.0.2, 2.1 veya 3.1.1 üzerinden kurulur ve anlaşılan lehçe sunucu bazında kaydedilir. SMB 3.1.1, negotiate bağlamlarında pre-authentication hash'ini (SHA-512) ve imzalama algoritmasını (AES-128-CMAC) anlaşır, imzalama anahtarını oturum anahtarı ile pre-authentication transkriptinden türetir ve imzası doğrulanmayan her yanıtı reddeder; doğrulanan her imzalı yanıt transkriptin sunucuyla bayt bayt eşleştiğinin kanıtıdır. SMB 3.0.x, imzalama algoritmasını anlaşamadığı ve sunucuların farklı davrandığı için hâlâ sunulmaz; SMB3 ilan eden bir sunucu 2.1 üzerinden tam olarak kullanılabilir (bkz. docs/smb-scan.md). Paylaşım erişimi, oturumun aldığı haklar ile okunabiliyorsa paylaşım güvenlik tanımlayıcısı ve paylaşım kökünün NTFS DACL’i üzerinden incelenir. Geniş izinler yalnızca her iki katman da izin verdiğinde tam önemle raporlanır; tek katmanda görülen izin kaynağıyla birlikte daha düşük önemle etiketlenir. Yalnızca miras ACE’leri ve Users için dizin oluşturma varsayılanları dünya yazılabilir maruziyet sayılmaz. Guest ve null oturumlar anlaşılmış oturum bayraklarından tespit edilir. Reddedilen tanımlayıcı okuması temiz değil incelenmedi olarak raporlanır. Her hassas dosya kategorisi tek tek seçilebilir; sınıflara göre gruplanır (kimlik bilgileri, anahtarlar, kimlik, yapılandırma, veri) ve hazır profillerle yönetilir; varsayılan olarak hepsi açıktır. Önem eşiği, yol/uzantı hariç tutmaları ve indirme politikası (tümü, yalnızca sırlar veya yalnızca tespit) raporlanan ile yerel kopyalanan veriyi ayırır; özel kelime/uzantı jokerleri isteğe bağlı sınırlı içerik aramasıyla operatöre özel eşleştirme ekler. İnceleme; metin, sunucu, paylaşım, önem, kategori ve uzantıya göre sunucu tarafı filtreleme, dağılımlar, paylaşım ayrıntısı, HTML/PDF/SARIF raporları, JSON/CSV dışa aktarma ve bulgu başına kanıt indirmeyi kapsar. PDF raporları aynı HTML belgesinden Chromium ile üretilir; Chromium yoksa HTML ve SARIF raporları çalışmaya devam eder ve PDF isteği açık bir hata döndürür. Parolalar ve NT hash değerleri tek tarama boyunca bellekte kalır; raporlara, günlüklere veya dışa aktarımlara yazılmaz. Kerberos, `KRB5CCNAME` ile belirtilen `kinit` biletini kullanır (aes128/aes256), sunucunun AP-REP yanıtını doğrular ve oturumu anlaşılan GSS anahtarıyla imzalar; bu yolda NTLM geri dönüşü sunulmaz. Sınırlar 4.096 hedef, iki eşzamanlı tarama, derinlik 8, paylaşım başına 5.000 giriş ve 2.000 bulgudur; sınıra ulaşan rapor tamamlanmış değil sınırlı olarak işaretlenir. Ayrıntılar: [docs/smb-scan.md](docs/smb-scan.md).

## Raporlar ve dışa aktarma

Raporlar ekranındaki görev filtresi HTML/PDF değerlendirmelerinin, rapor paketlerinin, envanter ve düzeltme CSV’lerinin ve JSON aktarımındaki görev kayıtlarının kapsamını belirler. KML haritası girdiğiniz koordinatları kullanır.

HTML ve PDF ortak rapor modeliyle sızma testi düzeni kullanır: gizlilik kapak sayfası, bağlantılı içindekiler, yönetici özeti, kapsam/kapsama açıklaması, önem sıralı bulgular, düzeltme ve tekrar test önerileri. Teknik, Yönetici, Düzeltme ve Web şablonları farklı okurlara yöneliktir. Web raporu bulguları yinelenmeyen istek/yanıt ekine bağlar; eksik tarihî kanıtı belirtir. Yönetici şablonu teknik eki içermez.

PDF aynı HTML’den Chromium ve A4 baskı stilleriyle üretilir. Kurum, başlık, özet ve PNG logo kullanılabilir. Örnekler: [HTML](tasks/design-review/web-assessment.html), [PDF](tasks/design-review/web-assessment.pdf).

CSV envanter/düzeltme işlerine yöneliktir. Sürüm 1 JSON görev aktarımı ve uyumlu yalın görev dizisi içe aktarımı desteklenir; içe aktarma tarama başlatmaz. Türetilmiş görünüm metaverisi yeniden hesaplanır. Parolalar ve ekran görüntüsü baytları aktarılmaz; HTTP gövdeleri hassas uygulama verisi içerebilir. KML açıkça verilen koordinatları kullanır, örtük konum sorgusu yapmaz.

## Değerlendirme, istihbarat ve inceleme

- **Yerleşik kurallar:** 62 türlenmiş maruziyet kontrolü ve içe aktarılabilir pasif özel kurallar. Başvuru kataloğu 1.522 kaynak kaydı / 1.096 kural nesnesi içerir; katalog sayısı çalıştırılabilir/başarılı kontrol sayısı değildir. Kurallar ve Yetenekler desteklenen, kısmi ve değerlendirilmemiş davranışı ayırır. Yerel PoC testlerinin ayrı yürütme sözleşmesi vardır.
- **Protokol değerlendirmeleri:** altyapı, veritabanı, dizin, depolama, yönetim, posta ve cihaz protokolleri için yerel Rust adaptörleri. 619 kayıtlık başvuru envanteri sınırlı uygulama bağlarını ve çevrimdışı iş akışlarını gösterir; bütün özgün betiklerle tam eşdeğerlik veya her cihazda doğrulanmış uyumluluk iddiası değildir. İleri kimlik bilgisi/yazma/sır/çalıştırma/kesinti/fuzz/exploit işlemleri ayrıca açılır.
- **Zafiyet istihbaratı:** NVD anlık görüntüleri, CISA KEV, EPSS içe aktarma/güncelleme zamanlamaları ve OSV paket eşleştirme. Üretici metaverisi 4.676 uygulama, 60.012 sürüm ve 94.333 zafiyet kaydı; sürüm parmak izleri 69 uygulama, 18.880 sürüm ve 23.089 yol/hash çifti içerir. Bunlar aktarılmış bilgilerdir. Sürüm adayı için bağımsız uygulama tanımı ve tam sürüm veya destekleyici yol/hash gerekir; üretici çalıştırılabilir kontrolleri yürütülmez.
- **Tespit bakımı:** kayıtlı envanteri yeniden değerlendirme, CycloneDX/SPDX SBOM (8 MiB / 5.000 paket), sabit anahtarlı SSH üzerinden sınırlı paket toplama, güvenilen HTTPS/Kerberos WinRM ve PowerShell ile Windows toplama. İşlemler açıkça başlatılır. Veri zamanlaması 0–720 saat, normalde 24 saattir; geri yüklenen dış zamanlamalar gözden geçirilene kadar kapatılır.
- **Kimlik bilgisi denetimi:** isteğe bağlı SMTP STARTTLS/SMTPS, RDP NLA, SSH, FTP/FTPS, HTTP Basic/basit form, MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT, VNC. Tutucu profil üç deneme / 2.000 ms; dengeli on / 1.000 ms; özel sınırlar 100 deneme ve en az 250 ms’dir. Sözlük satır kimliği saklanır, parola saklanmaz. Gömülü üretici kataloğu, yalnızca gözlenen ürün kimliği eşleştiğinde üretici/ürün/model kapsamlı varsayılanları kullanır; açık port veya OUI kimlik bilgisi seçmez. SNMP denetimi kayıtlı uç nokta gerektirir; tek başına UDP-only ajan keşfetmez.
- **Active Directory:** ayrı keşif veya seçilmiş devam taraması; en fazla 4.096 açık IP, verilen domain/DC izin listesi, RootDSE ve salt okunur analiz ile sınırlı dizin kanıtından 193 kurallık kataloğu değerlendiren ve kapsam dışı kanıt gerektiren kuralları tek tek bildiren isteğe bağlı PingCastle uyumlu sağlık denetimi. Devam taraması gerekli portları ekler, canlılık kapısını atlar, kimlik bilgilerini kopyalamaz. Kimlik bilgisi taşıyan dizin işlemleri doğrulanmış LDAPS/StartTLS gerektirir. Analizde kaynak/güven/geçmiş, filtreler ve CSV/JSON bulunur.
- **Operasyonlar:** izleyiciler, değişiklik uyarıları, sahip/öncelik/son tarihli vakalar, varlık profilleri, hedef doğrulama, TLS sertifika takibi, şifreli yedek ve webhook. Sayfayı açmak tarama başlatmaz; geri yükleme dış işleri ve kimlik bilgilerini sessizce yeniden etkinleştirmez.
- **Güvence:** açık IP kapsamı, port/hız/eşzamanlılık/zaman politikaları, kapsama tanıları, incelemeler/SLA, başlangıç çizgileri, yapılandırma farkı ve açık alan eşlemeli beklenen envanter CSV incelemesi. Ret/sessizlik/hata/olumlu gözlem ayrı tutulur; kanıt yokluğu yokluk kanıtı değildir.

FOFA, açık kimlik bilgili HTTPS isteğiyle hedef hazırlayabilir. Uzak Cumo düğümleri, genel bulut pazar yerleri ve yapay zekâ sağlayıcıları bağlı ürün yetenekleri değildir.

## Depolama, erişim ve dış araçlar

Çalışma alanı JSON’u yereldir ve **diskte şifrelenmez**; şifreli yedek ayrı özelliktir. Bu uygulama aynı kullanıcıya ait loopback hizmetidir, çok kullanıcılı barındırılan servis değildir. Değişiklikler ve korumalı sözlük okumaları yerel oturum anahtarı ile Host/Origin/Fetch-Site denetimleri kullanır. Ekran görüntüsü sunumu kayıtlı güvenli PNG yollarını doğrular.

İsteğe bağlı bağımlılıklar:

- Chromium: web görüntüsü, tarayıcı keşfi, PDF. Chromium doğrudan Internet soketi açamaz; ekran görüntüleri sabitlenmiş, salt okunur GET aracısından geçer. İstekler seçilen ana makineyle sınırlıdır; açık URL hedeflerinde şema ve port da sınırlanır. WebSocket, UDP ve desteklenmeyen alt hedef istekleri engellenir. Her görüntü yeni oturumla alınır. Ad çözümlemesinden sonra görüntü başına en fazla 64 GET, toplam 8 MiB, yanıt başına 2 MiB ve 15 saniye sınırı vardır; desteklenmeyen veya haricî kaynaklar görüntüde bulunmayabilir.
- FreeRDP, Xvfb, X11 araçları: özel ekran üzerinden RDP görüntüsü. VNC görüntüsü kimlik doğrulanmamış framebuffer’ı girdi göndermeden okur.
- OpenSSH: sabitlenmiş sunucu anahtarıyla kimlik doğrulanmış işlemler/toplama.
- PowerShell: açıkça yapılandırılmış WinRM toplama.
- Nuclei: isteğe bağlı haricî motor; normalde `/usr/local/cumo/nuclei/nuclei` ve yerel şablon kataloğu. Güncelleyici yayın sağlama toplamını doğrular; değişmeyen/yeni sürümleri ve topluluk şablonlarını korur.
- `curl` / `gzip`: istihbarat indirme/açma.

Envanter ekran görüntüsündeki TLS toleransı, kimlik bilgisi taşıyan işlemler için sertifika güveni oluşturmaz. Araç durumu, ön koşullar ve desteklenmeyen sonuçlar arayüzde gösterilir.

Varlıklar, doğrulanmış canlı hedefin asıl kaydıdır. Canlılığı doğrulanan ana bilgisayar ve TCP bağlantısı kabul edilen her uç nokta, analiz, bulgu veya ekran görüntüsü ona başvurmadan önce görevin varlık kaydına yazılır; böylece bir adres yalnızca bulgularda görünmez. Saklanan her ekran görüntüsü sıfırdan büyük piksel alanına sahip, çözülebilir bir PNG olmalıdır; sunucu HEAD isteğini reddettiğinde sayfa durumu GET yoklamasından alınır, böylece kayıtlı durum kodu ile görüntü aynı yanıtı tanımlar.

## Geliştirme ve doğrulama

Projeye ait Python üreticileri, CLI testleri ve protokol yardımcıları [tools/dev](tools/dev/main.rs) altında Rust’a taşınmıştır. Ürün `cumo`, geliştirme aracı ayrı `cumo-dev` ikilisidir. Varsayılan `cargo run` ürünü açmaya devam eder.

```sh
cargo build --offline --bin cumo-dev
cargo test --offline --bin cumo-dev
cargo test --offline --bin cumo
cargo clippy --offline --bin cumo-dev -- -D warnings
node tests/ui_contract.cjs
node tests/web_findings_contract.cjs
./target/debug/cumo-dev generate-poc-rules --check
./target/debug/cumo-dev generate-brute-cohort --check
./target/debug/cumo-dev installer-test
./target/debug/cumo-dev process-contract
./target/debug/cumo-dev smoke all --binary ./target/release/cumo
```

`smoke` güncel derlenmiş ürün ister; stdio kullanır ve tarama işçisi başlatmaz. JSON sözleşmeleri durağan test verisidir; canlı oturum kontrolleri kontrollü loopback kimlik sunucusu kullanır. Kurucu testleri özel arşivler ve Rust komut taklitleriyle ağ/sudo olmadan çalışır.

`./tools/validate.sh` çevrimdışı kapıları yürütüp `VALIDATE_OK` / `VALIDATE_FAILED` üretir. `VALIDATE_SKIP_*` açık atlama, `VALIDATE_FORCE_FAIL` hata yayılımını kontrol içindir. `cumo-dev validate-native`, aşama günlükleri ve isteğe bağlı tam yerel test gruplarıyla (`--tls`, `--smb`, `--ssh` vb.) katı doğrulama yapar. Biçim/lint/test hatası toplu çalışmayı durdurur; atlanan kontrol geçmiş sayılmaz. Çalıştırıcı zaman aşımı/kesintide alt süreç gruplarını temizler.

```sh
./target/debug/cumo-dev validate-native --tls --smb --no-release --logs target/native-validation
./target/debug/cumo-dev build-work-plan --output tasks/native-remaining-work-plan.md
./target/debug/cumo-dev build-behavior-inventory --source /path/to/reviewed-619-scripts
```

Envanter üreticisi betiklerin yalnızca metaverisini okur, çalıştırmaz; farklı/eksik başvuru kümesini reddeder. İş planı üretimi işaretleri, Türkçe notları, tamamlanan/eski kayıtları ve dosya izinlerini atomik değiştirmeyle korur. Tam tarayıcı testleri için ayrı Node test bağımlılıkları vardır: `npm ci --prefix tests/fixtures/web-browser --ignore-scripts`, ardından `./tools/test-web-scanner.sh`. İsteğe bağlı protokol testleri ilgili gerçek yerel araçları, özel ağ ad alanlarını veya servisleri gerektirir; doğrulama çalıştırıcısı sistem servisi başlatmaz.

## Kaynak ve lisans

Başlangıç noktaları: [CLI/sunucu](src/main.rs), [API](src/api.rs), [tarayıcı](src/scanner.rs), [web motoru](src/web_scanner.rs), [geçici oturumlar](src/web_sessions.rs), [raporlar](src/report.rs), [arayüz](ui/app.js), [ortak tasarım](ui/design.css). [Örnek görevler](examples/sample-tasks.json) çevrimdışı inceleme içindir.

Cumo’nun özgün kodu AGPL-3.0-only lisanslıdır. Aktarılan katalog, sözlük, ikon ve başvuru verileri kendi yazarlık/lisans/ticari marka yükümlülüklerini korur. [NOTICE](NOTICE), [kaynak notları](resources/README.md), [sözlük köken bilgisi](resources/dictionaries/README.md) ve gömülü arayüz atıflarına bakın. Üçüncü taraf veriler Cumo kodu olarak yeniden lisanslanmaz.
