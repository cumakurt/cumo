// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const paths = {
  'scan-overview':'<path d="M18 4a9 9 0 1 0 3 11M12 7v5l3 2M18 2v6h-6"/><circle cx="12" cy="12" r="1"/>',
  'scan-structure':'<path d="M4 3v16h5M4 7h5m5 0h6M14 19h6"/><path d="M9 4h5v6H9zm0 12h5v6H9z"/>',
  'scan-start':'<path d="M18 4a9 9 0 1 0 3 11M18 2v6h-5M9 8l7 4-7 4z"/>',
  'scan-pause':'<path d="M18 4a9 9 0 1 0 3 11M18 2v6h-5M9 8v8m5-8v8"/>',
  'scan-stop':'<path d="M18 4a9 9 0 1 0 3 11M18 2v6h-5M8 8h7v8H8z"/>',
  'scan-restart':'<path d="M18 4a9 9 0 1 0 3 11M18 2v6h-5M8 13a4 4 0 0 1 7-3m-1-3 2 4-4 1"/>',
  'scan-speed':'<path d="M19 6a9 9 0 1 0 1 11M12 12l5-7M5 14h2m3 4v-2m-3-9 2 2"/><circle cx="12" cy="12" r="2"/><path d="M19 3v5h-5"/>',
  analysis:'<path d="M3 3v18h18M7 16v-4m5 4V6m5 10V9"/>',
  overview:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  assets:'<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M11 6.5h6M11 17.5h6"/>',
  shield:'<path d="M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
  findings:'<path d="m12 3 10 18H2z"/><path d="M12 9v5m0 3h.01"/>',
  tasks:'<rect x="5" y="4" width="15" height="17" rx="2"/><path d="M9 3h7v4H9zm0 9h7m-7 4h5"/>',
  network:'<rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/>',
  screenshots:'<rect x="2" y="4" width="20" height="15" rx="2"/><path d="m4 16 5-5 4 4 3-3 4 4M9 22h6m-3-3v3"/><circle cx="16" cy="8" r="1"/>',
  globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18M5 7h14M5 17h14"/>',
  rules:'<path d="M8 3v4m8-4v4M4 7h16v14H4zM8 12h8m-8 4h5"/>',
  reports:'<path d="M14 2H5v20h14V7zM14 2v6h5M8 13h8m-8 4h5"/>',
  activity:'<path d="M2 12h5l3-8 4 16 3-8h5"/>',
  settings:'<path d="M9 3h6l1 3 3 1 2 5-2 5-3 1-1 3H9l-1-3-3-1-2-5 2-5 3-1z"/><circle cx="12" cy="12" r="3"/>',
  plus:'<path d="M12 5v14M5 12h14"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  arrow:'<path d="M4 12h16m-5-5 5 5-5 5"/>',
  download:'<path d="M12 3v12m-4-4 4 4 4-4M4 16v5h16v-5"/>',
  upload:'<path d="M12 15V3m-4 4 4-4 4 4M4 16v5h16v-5"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  close:'<path d="m6 6 12 12M6 18 18 6"/>',
  play:'<path d="m8 4 12 8-12 8z"/>',
  pause:'<path d="M8 5v14M16 5v14"/>',
  stop:'<rect x="5" y="5" width="14" height="14" rx="2"/>',
  check:'<path d="m5 12 4 4L19 6"/>',
  refresh:'<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6 6a8 8 0 0 1 13 3M5 15a8 8 0 0 0 13 3"/>',
  trash:'<path d="M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
  menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
  layers:'<path d="m12 3 10 6-10 6L2 9zm-9 11 9 5 9-5M3 18l9 5 9-5"/>',
  focus:'<path d="M9 3H3v6M15 3h6v6M9 21H3v-6m12 6h6v-6"/><circle cx="12" cy="12" r="2.5"/>',
};

// Hand-drawn Cumo circuit symbols; familiar action icons remain unchanged.
const cumoSymbols = {"overview": "M8 7h7v4H8zM8 15h3m4 0h3m-7 0v3m4-3v3", "findings": "m9 8 4-2 4 2v5l-4 4-4-4zM13 9v3m0 2v.1", "tasks": "M9 6h8v12H9zM11 9h4m-4 3h4m-4 3h2", "assets": "M8 7h10v4H8zM8 14h10v4H8zM11 9h.1m0 7h.1", "web-scan": "M8 12h11m-6-5v10M9 8l8 8M17 8l-8 8", "web-security": "M8 9l5-3 5 3v5l-5 4-5-4zM11 12l2 2 3-4", "analysis": "M9 17V11m4 6V6m4 11v-7M8 18h11", "network": "M9 7h4v4H9zM7 15h4v4H7zM16 14h4v4h-4zM11 11v2H9v2m2-2h7v1", "web": "M8 8h11v9H8zM8 11h11M11 9.5h.1m2 4-2 2m3-2 2 2", "screenshots": "M8 7h11v11H8zM8 14l3-3 3 4 2-2 3 3M16 10h.1", "accounts": "M9 17v-2l4-2 4 2v2M13 7a2 2 0 1 0 0 4 2 2 0 0 0 0-4M17 10h3m-1-1v2", "operations": "M8 8h4v4H8zM15 13h4v4h-4zM12 10h5v3M10 12v5h5", "assurance": "M8 8l5-2 5 2v6l-5 4-5-4zM11 11h4m-4 3h4", "reports": "M9 6h6l3 3v9H9zM15 6v4h3M11 13h4m-4 3h3", "activity": "M8 8h3m3 0h4M8 12h7m2 0h2M8 16h2m3 0h5", "rules": "M9 6v12m8-12v12M7 9h4m4 6h4M13 8v8m-2-4h4", "nvd": "m13 6 5 3-5 3-5-3zM8 9v7l5 3 5-3V9M13 12v7", "icons": "M8 7h4v4H8zM15 7h4v4h-4zM8 14h4v4H8zm9 0 3 2-3 3-3-3z", "capabilities": "M8 8h3v3H8zM15 8h3v3h-3zM8 15h3v3H8zM15 16l2 2 3-5", "services": "M8 9h4v6H8zM16 9h4v6h-4zM12 12h4M10 7v2m8-2v2", "settings": "M8 8h11M8 16h11M11 6v4m5 4v4M8 12h11", "about": "M9 8l4-2 5 4-5 8-4-4zM13 10v4m0-6v.1"};
cumoSymbols['active-directory']='M13 7l5 2v5l-5 4-5-4V9zM11 12h4m-2-2v4';
cumoSymbols['smb-scan']='M5 7h6l2 2h6v8H5zM9 11h8';
cumoSymbols['remote-desktop']='M8 7h11v8H8zM11 18h5m-2-3v3';
for(const [name,drawing] of Object.entries(cumoSymbols)){
  paths["cumo-"+name]=`<path d="M20 4h-9L4 11v6l3 3h13"/><path d="${drawing}"/>`;
}
function icon(name){return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${paths[name]||paths.info}</svg>`;}
const trText={
 'Page and assessment context':'Sayfa ve değerlendirme bağlamı',
 'Web scans retain bounded HTTP evidence for review and reports. Credential headers are redacted; authenticated and binary bodies are omitted.':'Web taramaları inceleme ve raporlar için sınırlı HTTP kanıtı saklar. Kimlik bilgisi başlıkları maskelenir; oturumlu ve ikili gövdeler saklanmaz.',
 'HTTP request and response':'HTTP isteği ve yanıtı','HTTP exchange':'HTTP işlemi','Sent request':'Gönderilen istek','Received response':'Alınan yanıt','Response headers':'Yanıt başlıkları','Response body':'Yanıt gövdesi','Truncated evidence':'Kısaltılmış kanıt','Captured exchange':'Kaydedilen HTTP işlemi','Vulnerability description':'Zafiyet açıklaması','Sent request headers':'Gönderilen istek başlıkları','Request body prefix':'İstek gövdesi öneki','Response body prefix':'Yanıt gövdesi öneki','No text body retained.':'Metin gövdesi saklanmamış.','Download finding evidence':'Bulgu kanıtını indir','Source scan HTML':'Kaynak tarama HTML','Source scan PDF':'Kaynak tarama PDF','Recorded exchanges for this origin and path. Baseline and verification requests remain separate; path correlation does not prove which exchange confirmed the finding.':'Bu köken ve yol için kaydedilen HTTP işlemleri. Temel ve doğrulama istekleri ayrı tutulur; yol eşleşmesi bulguyu hangi işlemin doğruladığını kanıtlamaz.','No HTTP exchange was retained for this finding. Historical scans and external template observations may contain summary evidence only. A new authorized scan is needed for additional evidence.':'Bu bulgu için HTTP işlemi saklanmamış. Eski taramalarda ve harici şablon gözlemlerinde yalnızca özet kanıt bulunabilir. Ek kanıt için yeni bir yetkili tarama gerekir.',

 "Active filters":"Etkin filtreler","Clear filters":"Filtreleri temizle","Advanced discovery":"Gelişmiş keşif","Interface preferences":"Arayüz tercihleri","Network routing":"Ağ yönlendirme","Report branding":"Rapor kimliği",
"Local-link observations":"Yerel ağ gözlemleri","Interface advertisements are separate from hosts and open services.":"Arayüz ilanları, varlıklardan ve açık servislerden ayrı tutulur.","Identity evidence sources":"Kimlik kanıtı kaynakları","Server advertisement":"Sunucu ilanı","Additional discovery profiles":"Ek keşif profilleri","Protocol profile":"Protokol profili","Automatic by selected port":"Seçilen porta göre otomatik","Choose a profile for a nonstandard port. Server advertisements do not verify software identity.":"Standart dışı port için profil seçin. Sunucu ilanları yazılım kimliğini doğrulamaz.","DNS record types":"DNS kayıt türleri","Requires an explicit DNS zone. Returned names are not scanned.":"Açık bir DNS bölgesi gerektirir. Dönen adlar taranmaz.","Read SAPControl version, instance and process metadata":"SAPControl sürüm, instance ve süreç metadata bilgisini oku","Directed ARP discovery on the selected interface":"Seçilen arayüzde hedefe yönelik ARP keşfi","ARP requires an explicit Ethernet interface, an on-link IPv4 target and raw socket permission.":"ARP; açık bir Ethernet arayüzü, aynı bağlantıda IPv4 hedefi ve ham soket izni gerektirir.","Prepare SAP instance ports":"SAP instance portlarını hazırla","SAP instance numbers":"SAP instance numaraları","Include common static SAP ports":"Yaygın sabit SAP portlarını dahil et","Preview ports":"Portları önizle","Use these ports":"Bu portları kullan","Conventional SAP ports are hints; this preview sends no network requests.":"Geleneksel SAP portları ipucudur; bu önizleme ağ isteği göndermez.",
 'Engine connected':'Motor bağlı','Engine disconnected':'Motor bağlantısı kesildi','Connecting to workspace…':'Çalışma alanına bağlanıyor…','All data stays on this device':'Tüm veriler bu cihazda kalır','Scan in progress · updates every 2 seconds':'Tarama sürüyor · 2 saniyede bir güncellenir','Completed':'Tamamlandı','Queued':'Kuyrukta','Running':'Çalışıyor','Paused':'Duraklatıldı','Stopped':'Durduruldu','Overview':'Genel Bakış','Assets':'Varlıklar','Findings & exposure':'Bulgular ve maruziyet','Accounts':'Hesaplar','Scan tasks':'Tarama görevleri','Network map':'Ağ haritası','Web finder':'Web keşfi','Web landscape':'Web manzarası','Apply focus':'Odak uygula','in focus':'odakta','Verified HTTP(S) observations':'Doğrulanmış HTTP(S) gözlemleri','Serving discovered web URLs':'Keşfedilen web URL’lerini sunuyor','Exposure rules':'Maruziyet kuralları','Reports':'Raporlar','Activity log':'Etkinlik günlüğü','Capabilities':'Özellikler','Settings':'Ayarlar','About Cumo':'Cumo hakkında',
 'A clearer view of your network.':'Ağınızın daha anlaşılır görünümü.','Discover assets, understand exposure, and keep every assessment in one place.':'Varlıkları keşfedin, maruziyeti anlayın ve değerlendirmeleri tek yerde tutun.','Asset inventory':'Varlık envanteri','Target records, responding services, and scoped discovery evidence.':'Hedef kayıtları, yanıt veren servisler ve kapsam içi keşif kanıtları.','Review observations, inspect evidence, and track your decisions.':'Gözlemleri inceleyin, kanıtları görüntüleyin ve kararlarınızı takip edin.','Accepted credential audit results, separated from findings and exposure.':'Kabul edilen kimlik denetimi sonuçları, bulgu ve maruziyetten ayrı gösterilir.','Plan discoveries, follow progress, and revisit previous results.':'Keşifleri planlayın, ilerlemeyi izleyin ve önceki sonuçlara dönün.','A logical discovery map of the hosts in your workspace.':'Çalışma alanınızdaki sunucuların mantıksal keşif haritası.','HTTP and HTTPS interfaces discovered on any selected TCP port.':'Seçili tüm TCP portlarında keşfedilen HTTP ve HTTPS arayüzleri.','Reports & exports':'Raporlar ve dışa aktarma','Keep a portable record of your assessment, in the format you need.':'Değerlendirmenizi ihtiyacınız olan biçimde taşınabilir olarak saklayın.','A local record of task actions, imports and workspace changes.':'Görev işlemlerinin, içe aktarımların ve çalışma alanı değişikliklerinin yerel kaydı.','Make discovery work for your network and your preferences.':'Keşfi ağınıza ve tercihlerinize göre düzenleyin.','Network discovery, visual evidence and interactive port analysis.':'Ağ keşfi, görsel kanıt ve etkileşimli port analizi.','Feature coverage':'Özellik kapsamı','A transparent view of what this independent edition can do.':'Bu bağımsız sürümün sunduğu özelliklerin açık özeti.',
 'New scan':'Yeni tarama','Import tasks':'Görevleri içe aktar','Create a scan task':'Tarama görevi oluştur','Create scan task':'Tarama görevi oluştur','Start a new scan':'Yeni tarama başlat','Review assets':'Varlıkları incele','View all tasks':'Tüm görevleri gör','All scan tasks':'Tüm tarama görevleri','Filter by scan task':'Tarama görevine göre filtrele','All severities':'Tüm önem düzeyleri','All statuses':'Tüm durumlar','Finding':'Bulgu','Severity':'Önem','Affected endpoint':'Etkilenen uç nokta','Triage':'İnceleme','Host':'Sunucu','Service':'Servis','Protocol':'Protokol','Username':'Kullanıcı adı','Task':'Görev','Result':'Sonuç','Status':'Durum','Search':'Ara','Close':'Kapat','Cancel':'İptal','Save':'Kaydet','Save settings':'Ayarları kaydet','Workspace settings':'Çalışma alanı ayarları','Scan settings':'Tarama ayarları','Scan mode':'Tarama modu','Advanced settings':'Gelişmiş ayarlar','Appearance':'Görünüm','Theme':'Tema','Language':'Dil','English':'İngilizce','Turkish':'Türkçe','Light':'Açık','Dark':'Koyu','System':'Sistem','Choose a scheduled time in the future, or leave it empty':'Gelecekte bir zaman seçin veya boş bırakın','No findings in this view':'Bu görünümde bulgu yok','No accepted credentials':'Kabul edilen kimlik bilgisi yok','Passwords are never retained or displayed.':'Parolalar saklanmaz veya gösterilmez.','Review observations, inspect evidence, and track your decisions.':'Gözlemleri inceleyin, kanıtları görüntüleyin ve kararlarınızı takip edin.','Accepted credential audit results, separated from findings and exposure.':'Kabul edilen kimlik denetimi sonuçları; bulgu ve maruziyetten ayrı gösterilir.','Findings & exposure':'Bulgular ve maruziyet','When vulnerability scanning is enabled, all supported Rust checks run. All recovered source records share this searchable inventory.':'Her taramada zorunlu Rust kanıt kuralları çalışır. Kurtarılan tüm kayıtlar aranabilir ortak envanterde listelenir.',
 'Safe Rust PoC tooling is available: per-phase preflight, typed support/dependency details, offline response evaluation and bounded execution against an explicit loopback HTTP fixture (32 steps, 15 seconds). Unsupported source constructs are reported with reasons. Recovered Rust PoCs never run automatically during scans. Proprietary runtime behavior, reverse shells, native callbacks and extension execution are not available.':'Güvenli Rust PoC araçları kullanılabilir: faz ön denetimi, destek/bağımlılık ayrıntıları, çevrimdışı yanıt değerlendirmesi ve açıkça belirtilen yerel HTTP fixture üzerinde sınırlı çalıştırma (32 adım, 15 saniye). Desteklenmeyen kaynak yapıları nedenleriyle gösterilir. Kurtarılan Rust PoC’leri taramalarda otomatik çalışmaz. Özel çalışma zamanı, ters kabuk, yerel callback ve uzantı çalıştırma desteklenmez.',
 'Open Rust PoC workbench':'Rust PoC çalışma alanını aç','Partial':'Kısmi','Available':'Kullanılabilir','Not implemented':'Uygulanmadı','Feature coverage':'Özellik kapsamı','A transparent view of what this independent edition can do.':'Bu bağımsız sürümün sunduğu özelliklerin açık özeti.',
};
Object.assign(trText,{
 'Attack Surface Mapping':'Saldırı Yüzeyi Haritalama','Cumo · Attack Surface Mapping':'Cumo · Saldırı Yüzeyi Haritalama','NETWORK WORKSPACE':'AĞ ÇALIŞMA ALANI','DISCOVER. UNDERSTAND.':'KEŞFEDİN. ANLAYIN.','NETWORK COVERAGE':'AĞ KAPSAMI','SCOPE & TARGETS':'KAPSAM VE HEDEFLER','DISCOVERY SETTINGS':'KEŞİF AYARLARI','Skip to content':'İçeriğe geç','Primary navigation':'Ana gezinme','Cumo home':'Cumo ana sayfa','Local workspace':'Yerel çalışma alanı','Private · on this device':'Özel · bu cihazda','WORKSPACE':'ÇALIŞMA ALANI','Independent Rust engine':'Bağımsız Rust motoru','TCP discovery & exposure checks.':'TCP keşfi ve maruziyet kontrolleri.','Workspace':'Çalışma alanı','Search the current view':'Bu görünümde ara','Search this view…':'Bu görünümde ara…','Local':'Yerel','Opening your workspace':'Çalışma alanınız açılıyor','Connecting to the local Rust engine.':'Yerel Rust motoruna bağlanıyor.','By':'Geliştirici:',
 'Vulnerability scan':'Zafiyet taraması','Scan for vulnerabilities':'Zafiyetleri tara','When enabled, all supported built-in checks and workspace rules run automatically. Individual rules cannot be selected.':'Etkinleştirildiğinde desteklenen tüm yerleşik kontroller ve çalışma alanı kuralları otomatik çalışır. Kurallar tek tek seçilemez.','Vulnerability scan: enabled':'Zafiyet taraması: açık','Vulnerability scan: disabled':'Zafiyet taraması: kapalı','assessment_enabled_on_scan':'Zafiyet taraması seçildiğinde çalışır','When vulnerability scanning is enabled, all supported Rust checks run. All recovered source records share this searchable inventory.':'Zafiyet taraması etkinleştirildiğinde desteklenen tüm Rust kontrolleri çalışır. Kurtarılan kaynak kayıtları aranabilir ortak envanterde listelenir.','All supported evidence checks and passive workspace rules run on every scan.':'Tüm desteklenen kanıt kontrolleri ve pasif çalışma alanı kuralları her taramada çalışır.','All supported evidence checks and workspace rules will run.':'Tüm desteklenen kanıt kontrolleri ve çalışma alanı kuralları çalışır.','Individual rules cannot be selected.':'Kurallar tek tek seçilemez.',
 'WORKSPACE SETTINGS':'ÇALIŞMA ALANI AYARLARI','Task history & queue':'Görev geçmişi ve kuyruğu','Recent scan tasks':'Son tarama görevleri','Your latest discovery and assessment activity':'Son keşif ve değerlendirme etkinliğiniz','Exposure overview':'Maruziyet özeti','Open observations by severity':'Açık gözlemler önem düzeyine göre','Recommended follow-up':'Önerilen sonraki adım','Review guidance':'İnceleme rehberi','Connect the picture':'Ağı görün','Explore your assets':'Varlıklarınızı keşfedin','Share an assessment':'Değerlendirmeyi paylaşın','Export clear, portable reports.':'Anlaşılır ve taşınabilir raporları dışa aktarın.',
 'Create your first scan':'İlk taramanızı oluşturun','Your workspace starts here':'Çalışma alanınız burada başlıyor','No matching tasks':'Eşleşen görev yok','No matching assets':'Eşleşen varlık yok','No matching observations.':'Eşleşen gözlem yok.','No recorded events yet':'Henüz kaydedilmiş etkinlik yok','No task events yet.':'Henüz görev etkinliği yok.','No validation run yet.':'Henüz doğrulama çalıştırılmadı.','No requests sent.':'İstek gönderilmedi.','No password list loaded. Passwords are not stored in reports.':'Parola listesi yüklenmedi. Parolalar raporlarda saklanmaz.','No supported technology signature observed.':'Desteklenen bir teknoloji imzası gözlemlenmedi.','No explicit OS banner signature observed.':'Açık bir işletim sistemi başlık imzası gözlemlenmedi.','No supported edge signature observed.':'Desteklenen bir CDN/WAF imzası gözlemlenmedi.','No web feature ID recorded.':'Web özellik kimliği kaydedilmedi.','No HTTP/HTTPS response recorded':'HTTP/HTTPS yanıtı kaydedilmedi','No additional single-port analysis yet. Analyze this port again to create a separate task and preserve the current evidence.':'Henüz bu porta ait başka bir analiz yok. Ayrı bir görev oluşturup mevcut kanıtları korumak için portu yeniden analiz edin.',
 'OS estimate':'OS tahmini','responses':'yanıt','Unverified network-stack estimate; it does not identify an exact operating system.':'Doğrulanmamış ağ yığını tahminidir; kesin işletim sistemi sürümünü belirlemez.','Network stack evidence':'Ağ yığını kanıtı',
 'All scan tasks':'Tüm tarama görevleri','All severities':'Tüm önem düzeyleri','All statuses':'Tüm durumlar','All':'Tümü','Task / scope':'Görev / kapsam','Task history & queue':'Görev geçmişi ve kuyruğu','Task name':'Görev adı','Assets':'Varlıklar','Status':'Durum','Progress':'İlerleme','Actions':'İşlemler','Host':'Sunucu','Service':'Servis','Protocol':'Protokol','Finding':'Bulgu','Severity':'Önem','Affected endpoint':'Etkilenen uç nokta','Review status':'İnceleme durumu','Collected evidence':'Toplanan kanıt','Corresponding Cumo checks':'Eşleşen Cumo kontrolleri','Validation evidence':'Doğrulama kanıtı','Evidence host label':'Kanıttaki sunucu etiketi','Evidence required':'Kanıt gerekli','Recorded service JSON':'Kaydedilmiş servis JSON verisi','Source':'Kaynak','Source kind':'Kaynak türü','Source disabled':'Kaynakta devre dışı','Reference only':'Yalnızca referans','Unique rule structures':'Benzersiz kural yapıları','Recovered source records':'Kurtarılan kaynak kayıtları','Original examples verified as executed':'Örneklerin çalıştırıldığı özgün kaynakta doğrulandı','Original execution verified':'Özgün çalıştırma doğrulandı','Original runtime dependencies':'Özgün çalışma zamanı bağımlılıkları',
 'Scan mode':'Tarama modu','Scan settings':'Tarama ayarları','Advanced settings':'Gelişmiş ayarlar','Advanced discovery':'Gelişmiş keşif','TCP ports':'TCP portları','UDP ports':'UDP portları','Scheduled start':'Zamanlanmış başlangıç','Connection timeout (milliseconds)':'Bağlantı zaman aşımı (milisaniye)','Analysis workers':'Analiz iş parçacıkları','Pcap scanning rate (packets/second)':'Pcap tarama hızı (paket/saniye)','Socket concurrency':'Socket eşzamanlı bağlantı sayısı','Random scan IP':'Rastgele hedef sırası','Appearance':'Görünüm','Language':'Dil','Choose English or Turkish for the interface.':'Arayüz dili olarak İngilizce veya Türkçe seçin.','On by default. Scans targets in a random order. Turn this off to scan them in sorted order.':'Varsayılan olarak açıktır. Hedefleri karışık sırayla tarar. Kapatarak sıralı tarama yapabilirsiniz.','Service identification always runs. Vulnerability analysis is selected per scan.':'Servis tanımlama her taramada yapılır. Zafiyet kontrolleri tarama formundaki seçenekle açılıp kapatılır.','Pcap is the default. It sends SYN probes at the scanning rate and needs permission to open a raw TCP socket. Socket uses concurrent TCP connections. The scanning rate applies to Pcap only and is retained while Socket is selected.':'Varsayılan mod Pcap’tir. Belirlenen hızda SYN paketi gönderir ve ham TCP soketi izni gerektirir. Socket modu eşzamanlı TCP bağlantıları kurar. Tarama hızı yalnızca Pcap için geçerlidir ve Socket seçiliyken saklanır.','In-flight TCP connections for Socket mode, and the fallback when Pcap cannot open a raw socket.':'Socket modu ve Pcap ham soket açamadığında kullanılan eşzamanlı TCP bağlantı sayısı.','Applies to new scans and to the Pcap response wait. Banner reads have a separate 250 ms timeout.':'Yeni taramalara ve Pcap yanıt bekleme süresine uygulanır. Servis başlığı okuma zaman aşımı ayrıca 250 ms’dir.','Bounded pool for banner, fingerprint, exposure and credential work after open ports are found. One scan task runs at a time.':'Açık portlar bulunduktan sonra başlık, parmak izi, maruziyet ve kimlik denetimleri için sınırlı iş parçacığı havuzu. Aynı anda tek tarama çalışır.',
 'TCP discovery':'TCP keşfi','UDP discovery':'UDP keşfi','Confirm hosts are alive before port scanning':'Port taramasından önce canlı host doğrula','ICMP and selected TCP ports run in parallel. Only a correlated echo or completed TCP handshake confirms the host. Refused connections and ARP hints do not confirm it. Unconfirmed addresses skip the port scan.':'ICMP ve seçili TCP portları paralel kontrol edilir. Yalnızca eşleşen echo yanıtı veya tamamlanmış TCP bağlantısı canlılığı doğrular. Ret yanıtı ve ARP kaydı yeterli değildir. Doğrulanamayan adreslerde port taraması atlanır.','ICMP echo (IPv4 / IPv6)':'ICMP yankısı (IPv4 / IPv6)','Directed mDNS / DNS-SD':'Hedefli mDNS / DNS-SD','Directed SSDP / UPnP':'Hedefli SSDP / UPnP','OS and TCP/IP fingerprints (unverified hints)':'İşletim sistemi ve TCP/IP parmak izleri (doğrulanmamış ipuçları)','Cumo web feature ID (FID v1)':'Cumo web özellik kimliği (FID v1)','CDN / WAF header identification':'CDN / WAF başlık tanımlama','Comma-separated ports or ranges. All covers TCP ports 1–65535. Connections stay bounded by your worker setting.':'Virgülle ayrılmış portlar veya aralıklar. Tümü 1–65535 TCP portlarını kapsar. Bağlantı sayısı iş parçacığı ayarınızla sınırlıdır.','Network probes stay within the selected targets. UDP silence means unknown, never an open service. IPv6 uses Socket discovery.':'Ağ sorguları seçilen hedeflerle sınırlıdır. UDP yanıtı alınmaması portun açık olduğu anlamına gelmez; sonuç bilinmiyor olarak kalır. IPv6 keşfinde Socket kullanılır.','All-port scans can take significantly longer.':'Tüm portları taramak daha uzun sürebilir.','Use the same target syntax. Domain exclusions match names, not resolved IPs.':'Aynı hedef biçimlerini kullanın. Alan adı istisnaları çözümlenen IP’lerle değil adlarla eşleşir.','Leave empty to join the queue now. Keep this application running for scheduled tasks.':'Hemen kuyruğa eklemek için boş bırakın. Zamanlanmış görevler için uygulamayı açık tutun.','Choose a scheduled time in the future, or leave it empty':'İleri bir zaman seçin veya boş bırakın','Define your scope. The Rust engine takes care of discovery.':'Kapsamı belirleyin; keşfi Rust motoru yürütür.',
 'Credential auditing / brute force':'Kimlik bilgisi denetimi / kaba kuvvet denetimi','Check bundled protocol dictionaries or supplied credentials against supported services, independently of vulnerability analysis.':'Paketlenmiş protokol sözlüklerini veya verdiğiniz kimlik bilgilerini desteklenen servislerde deneyin. Bu işlem zafiyet taramasından bağımsızdır.','Credential source':'Kimlik bilgisi kaynağı','Default protocol dictionary, or supplied custom lists':'Varsayılan protokol sözlüğü veya özel listeleriniz','Bundled protocol dictionary':'Paketlenmiş protokol sözlüğü','Custom usernames and passwords':'Özel kullanıcı adları ve parolalar','Usernames · one per line':'Kullanıcı adları · her satıra bir tane','Password':'Parola','Enter your account list':'Hesap listenizi girin','Enter a password or load a list':'Parola girin veya liste yükleyin','Load username list':'Kullanıcı adı listesini yükle','Load password list':'Parola listesini yükle','Include an empty password':'Boş parolayı da dene','Protocols':'Protokoller','All selects every protocol and uses each adapter that matches a discovered service. Uncheck individual protocols to limit the audit. TLS authentication requires trusted certificates. SNMP checks the community over UDP on a port that TCP discovery already recorded; UDP-only SNMP is not discovered. HTTP form logins are not implemented.':'Tümü, keşfedilen servislerle eşleşen tüm protokolleri seçer. Denetimi sınırlamak için protokollerin işaretini kaldırın. TLS kimlik doğrulaması güvenilir sertifika gerektirir. SNMP, TCP keşfinde kaydedilmiş bir portta UDP üzerinden denenir; yalnızca UDP kullanan SNMP bulunmaz. HTTP form girişi desteklenmez.','Maximum attempts per service':'Servis başına en fazla deneme','Delay between attempts (ms)':'Denemeler arasındaki bekleme (ms)','HTTP Basic protected path':'HTTP Basic korumalı yolu','Used only by HTTP(S) Basic adapters; requests stay on the selected host and port.':'Yalnızca HTTP(S) Basic denetiminde kullanılır; istekler seçili sunucu ve portta kalır.','RDP domain · optional':'RDP etki alanı · isteğe bağlı','Passwords remain only in process memory during the task and are cleared when it finishes. A fresh list is required for a later audit.':'Parolalar görev süresince yalnızca bellekte tutulur ve tamamlanınca silinir. Sonraki denetim için listeyi yeniden girmeniz gerekir.','Passwords are never retained or displayed.':'Parolalar saklanmaz veya gösterilmez.','Bundled entries preserve the original username/password pairs and file order. Missing protocol dictionaries are reported explicitly. Attempt limits still apply.':'Paketlenmiş kayıtların kullanıcı adı/parola eşleşmeleri ve sırası korunur. Eksik protokol sözlükleri açıkça bildirilir. Deneme sınırları geçerlidir.',
 'Create scan task':'Tarama görevi oluştur','Create a scan task':'Tarama görevi oluştur','Cancel':'İptal','Close':'Kapat','Save':'Kaydet','Save context':'Bağlamı kaydet','Save review':'İncelemeyi kaydet','Save dictionary':'Sözlüğü kaydet','Save custom library':'Özel kütüphaneyi kaydet','Save settings':'Ayarları kaydet','Edit':'Düzenle','Back to editor':'Düzenleyiciye dön','Replace from file':'Dosyadan değiştir','Restore bundled':'Paketlenmiş varsayılana dön','Load text file':'Metin dosyası yükle','No':'Hayır','Yes':'Evet','Enabled':'Etkin','Disabled':'Devre dışı','Unknown':'Bilinmiyor','Verified':'Doğrulandı','Not recorded':'Kaydedilmedi','Not supplied':'Sağlanmadı','None reported':'Bildirilmedi','None':'Yok','Open':'Açık','Reviewed':'İncelendi','Accepted':'Kabul edildi','Resolved':'Çözüldü','High':'Yüksek','Medium':'Orta','Low':'Düşük','Info':'Bilgi','critical':'kritik','high':'yüksek','medium':'orta','low':'düşük','completed':'tamamlandı','running':'çalışıyor','queued':'kuyrukta','paused':'duraklatıldı','stopped':'durduruldu','failed':'başarısız','interrupted':'kesintiye uğradı','imported':'içe aktarıldı','responded':'yanıt verdi','unknown':'bilinmiyor','not_requested':'istenmedi','available':'kullanılabilir','partial':'kısmi',
 'Discovery task details and controls':'Tarama görevi ayrıntıları ve denetimleri','Scan scope':'Tarama kapsamı','Discovery mode':'Keşif modu','Phase':'Aşama','Mandatory service and rule analysis: on':'Servis tanımlama: açık','Mandatory evidence checks · Credential auditing ':'Zafiyet taraması · Kimlik bilgisi denetimi ','enabled':'açık','disabled':'kapalı','Show live task log':'Canlı görev günlüğünü göster','Live task log · updates every 2 seconds':'Canlı görev günlüğü · 2 saniyede bir güncellenir','Pause scan':'Taramayı duraklat','Resume scan':'Taramayı sürdür','Stop scan':'Taramayı durdur','Run again':'Yeniden çalıştır','Delete task':'Görevi sil','View assets':'Varlıkları görüntüle','Delete this scan task?':'Bu tarama görevi silinsin mi?','Run this scan again?':'Bu tarama yeniden çalıştırılsın mı?','This removes the task and its stored assets and findings. Export a backup first if you need to keep them.':'Görev, varlıklar ve bulgular silinir. Saklamak istiyorsanız önce yedek dışa aktarın.','This replaces the existing results, notes and reviews with a new discovery of the same scope. Export a backup first if you need the previous assessment.':'Aynı kapsam yeniden taranır; mevcut sonuçlar, notlar ve incelemeler değiştirilir. Önceki değerlendirmeyi saklamak için yedek alın.','Task deleted':'Görev silindi','Task added to the queue':'Görev kuyruğa eklendi','Task stopped':'Görev durduruldu','Task paused':'Görev duraklatıldı','Task resumed':'Görev sürdürüldü','Workspace settings saved':'Çalışma alanı ayarları kaydedildi','Finding triaged':'Bulgu durumu güncellendi','Asset context saved':'Varlık bağlamı kaydedildi','Custom rule library saved':'Özel kural kütüphanesi kaydedildi','Credential dictionary saved':'Kimlik bilgisi sözlüğü kaydedildi','Task backup downloaded':'Görev yedeği indirildi',
 'Assets in your workspace':'Çalışma alanınızdaki varlıklar','Target records, responding services, and scoped discovery evidence.':'Hedef kayıtları, yanıt veren servisler ve kapsam içi keşif kanıtları.','Asset inventory':'Varlık envanteri','Target records, responding services, and scoped discovery evidence.':'Hedef kayıtları, yanıt veren servisler ve kapsam içi keşif kanıtları.','Ports, service evidence, tags and notes.':'Portlar, servis kanıtları, etiketler ve notlar.','ASSET CONTEXT · SHARED ACROSS PORTS':'VARLIK BAĞLAMI · TÜM PORTLARDA ORTAK','Open TCP ports':'Açık TCP portları','TCP services':'TCP servisleri','Advanced discovery evidence':'Gelişmiş keşif kanıtı','Resolved IP:':'Çözümlenen IP:','ICMP echo was not requested.':'ICMP yankısı istenmedi.','UDP, mDNS and SSDP probes were not requested.':'UDP, mDNS ve SSDP sorguları istenmedi.','Unknown UDP results mean no usable reply; they do not establish an open port. Discovery metadata is untrusted. Advertised addresses and URLs are not automatically contacted.':'Bilinmeyen UDP sonucu kullanılabilir yanıt alınmadığını belirtir, portun açık olduğunu kanıtlamaz. Keşif verileri güvenilir kabul edilmez. Bildirilen adres ve URL’lerle otomatik bağlantı kurulmaz.','Observed technologies':'Gözlemlenen teknolojiler','Protocol identification':'Protokol tanımlama','Protocol & identification evidence':'Protokol ve tanımlama kanıtı','OS fingerprint hints':'İşletim sistemi parmak izi ipuçları','CDN / WAF':'CDN / WAF','Web feature IDs':'Web özellik kimlikleri','Find matching features':'Eşleşen özellikleri bul','Vendor & technologies':'Üretici ve teknolojiler','Web & screenshots':'Web ve ekran görüntüleri','Credential audit':'Kimlik bilgisi denetimi','Analysis history':'Analiz geçmişi','Discovery':'Keşif','Evidence':'Kanıt','Findings':'Bulgular','Tags':'Etiketler','Notes':'Notlar','Save context':'Bağlamı kaydet','No built-in exposure rule matched this port. This does not establish the absence of vulnerabilities.':'Bu portla eşleşen yerleşik maruziyet kuralı bulunamadı. Bu durum zafiyet olmadığını kanıtlamaz.','Findings are exposure observations. Confirmed vulnerabilities require further verification.':'Bulgular maruziyet gözlemleridir. Zafiyet doğrulaması için ek inceleme gerekir.',
 'FOFA search and subdomains':'FOFA araması ve alt alan adları','Optional enrichment with credentials supplied for this request only.':'Yalnızca bu istek için verilen kimlik bilgileriyle isteğe bağlı zenginleştirme.','FOFA results are third-party observations, not proof of authorization. Results are only staged as target text; a scan starts only after you review and create it. Credentials are sent to fofa.info over HTTPS and are not saved.':'FOFA sonuçları üçüncü taraf gözlemleridir ve tarama izni anlamına gelmez. Sonuçlar hedef metni olarak hazırlanır; tarama ancak siz inceleyip başlattığınızda çalışır. Kimlik bilgileri HTTPS üzerinden fofa.info adresine gönderilir ve kaydedilmez.','Search hosts or collect domain-associated hostnames using your FOFA account.':'FOFA hesabınızla sunucu arayın veya alan adıyla ilişkili sunucu adlarını bulun.','FOFA account email':'FOFA hesap e-postası','FOFA API key':'FOFA API anahtarı','FOFA query':'FOFA sorgusu','Domain for subdomain lookup':'Alt alan adı araması için alan adı','Build domain query':'Alan adı sorgusu oluştur','Search FOFA':'FOFA’da ara','Search results':'Arama sonuçları','Stage selected targets':'Seçilen hedefleri forma aktar','Other connected services':'Diğer bağlı servisler','Remote Cumo server management, license/account actions, marketplace extensions and AI providers/task center are not connected. Their service endpoints and authentication contracts were not included with this project, so Cumo does not send credentials or display simulated connection state.':'Uzak Cumo sunucusu yönetimi, lisans/hesap işlemleri, eklenti mağazası ve yapay zekâ sağlayıcıları/görev merkezi bağlı değildir. Bu servislerin adresleri ve kimlik doğrulama sözleşmeleri projede bulunmadığından Cumo kimlik bilgisi göndermez veya sahte bağlantı durumu göstermez.','Credentials are sent to fofa.info over HTTPS and are not saved.':'Kimlik bilgileri HTTPS ile fofa.info adresine gönderilir ve kaydedilmez.','Loaded {…} FOFA results':'{…} FOFA sonucu yüklendi','Select at least one target':'En az bir hedef seçin','Enter a valid domain name':'Geçerli bir alan adı girin','No response establishes host availability':'Yanıt alınmaması sunucunun erişilebilir olmadığını kanıtlamaz.',
 'No matching reports':'Eşleşen rapor yok','Cannot open the workspace':'Çalışma alanı açılamıyor','The engine is disconnected. Displayed data may be out of date.':'Motor bağlantısı kesildi. Görüntülenen veriler güncel olmayabilir.','Reconnect':'Yeniden bağlan','Retry connection':'Bağlantıyı yeniden dene','Request failed':'İstek başarısız','No accepted credentials':'Kabul edilmiş kimlik bilgisi yok','Accepted account checks':'Kabul edilen hesap denetimleri','Passwords are never retained or displayed.':'Parolalar saklanmaz veya görüntülenmez.','No accepted credentials':'Kabul edilmiş kimlik bilgisi yok','If vulnerability scanning was enabled, all supported checks ran automatically. Adjust your filters or inspect a completed task.':'Tüm desteklenen maruziyet kontrolleri seçildiyse otomatik çalışır. Filtreleri değiştirin veya tamamlanan bir görevi inceleyin.','No findings in this view':'Bu görünümde bulgu yok','No matching observations.':'Eşleşen gözlem bulunamadı.','Review observations, inspect evidence, and track your decisions.':'Gözlemleri inceleyin, kanıtları görüntüleyin ve kararlarınızı takip edin.','Findings & exposure':'Bulgular ve maruziyet','Open observations by severity':'Açık gözlemleri önem düzeyine göre görüntüleyin','Findings in current task scope':'Seçili görev kapsamındaki bulgular','No matching reference rules':'Eşleşen referans kuralı yok','Try a different term or definition filter.':'Başka bir terim veya tanım filtresi deneyin.','Change the search term.':'Arama terimini değiştirin.','Change the search or capability filter.':'Aramayı veya yetenek filtresini değiştirin.','Try a different search.':'Başka bir arama deneyin.','No matching tasks':'Eşleşen görev yok','No matching assets':'Eşleşen varlık yok','No matching tasks':'Eşleşen görev yok','No matching results':'Eşleşen sonuç yok','Search by name, ID, source, phase or dependency':'Ad, kimlik, kaynak, aşama veya bağımlılığa göre ara','Search by host, service or evidence':'Sunucu, servis veya kanıta göre ara','Search by host, finding or evidence':'Sunucu, bulgu veya kanıta göre ara','Search by task, host, protocol or username':'Görev, sunucu, protokol veya kullanıcı adına göre ara',
 'CSV export downloaded':'CSV dosyası indirildi','Report downloaded':'Rapor indirildi','Imported {…} task(s). No scan was started.':'{…} görev içe aktarıldı. Tarama başlatılmadı.','Loading':'Yükleniyor','Not available':'Kullanılamıyor','Request failed ({…}). Reload the workspace.':'İstek başarısız ({…}). Çalışma alanını yeniden yükleyin.','Run a new scan to identify web interfaces and capture their screenshots. Older tasks can be re-analyzed from an asset port.':'Web arayüzlerini bulup ekran görüntüsü almak için yeni tarama başlatın. Eski görevlerde varlık portunu yeniden analiz edebilirsiniz.','HTTP and HTTPS interfaces discovered on any selected TCP port.':'Seçili TCP portlarında bulunan HTTP ve HTTPS arayüzleri.','IP/domain targets test both HTTP and HTTPS; URL targets keep the selected scheme, port and path. Captures include self-signed HTTPS sites. Certificate trust is not validated. Select All in a new scan to cover ports 1–65535.':'IP/alan adı hedeflerinde HTTP ve HTTPS denenir; URL hedeflerinde şema, port ve yol korunur. Kendinden imzalı HTTPS siteleri görüntülenebilir; sertifika güveni doğrulanmaz. 1–65535 portlarını taramak için yeni görevde Tümü’nü seçin.','Open in this assessment':'Bu değerlendirmede aç','View all tasks':'Tüm görevleri görüntüle','Page':'Sayfa','Previous':'Önceki','Next':'Sonraki','Show all':'Tümünü göster','Filter by scan task':'Tarama görevine göre filtrele','Search':'Ara','Export':'Dışa aktar','Import tasks':'Görevleri içe aktar','Create a scan task':'Tarama görevi oluştur','New scan':'Yeni tarama','New scan task':'Yeni tarama görevi','Scan tasks':'Tarama görevleri','Network map':'Ağ haritası','Web finder':'Web keşfi','Exposure rules':'Maruziyet kuralları','Reports':'Raporlar','Activity log':'Etkinlik günlüğü','Capabilities':'Yetenekler','Settings':'Ayarlar','About Cumo':'Cumo hakkında',
 'Every scan runs the mandatory Rust evidence rules. All recovered source records share this searchable inventory.':'Zafiyet taraması seçildiğinde tüm desteklenen Rust kontrolleri ve çalışma alanı kuralları çalışır. Kurtarılan kaynak kayıtları aranabilir ortak envanterde listelenir.','Mandatory Rust evidence checks':'Rust zafiyet kontrolleri','Workspace passive rules · always enabled':'Çalışma alanı pasif kuralları · tarama seçeneği açıkken etkin','Mandatory checks, typed rule definitions and every recovered source record use one list. Support limits and dependencies remain visible.':'Desteklenen kontroller, türlenmiş kural tanımları ve kurtarılan tüm kaynak kayıtları tek listede gösterilir. Destek sınırları ve bağımlılıklar görünür.','Load all mandatory evidence rules and source records into one searchable inventory.':'Tüm desteklenen zafiyet kontrollerini ve kaynak kayıtlarını aranabilir ortak envantere yükleyin.','All supported evidence checks run when vulnerability scanning is enabled.':'Zafiyet taraması etkinse desteklenen tüm kanıt kontrolleri çalışır.','Vulnerability scanning follows the per-task option; individual rules cannot be selected.':'Zafiyet taraması görev başına seçilir; kurallar tek tek seçilemez.',
});
Object.assign(trText,{
  'Pcap scanning speed':'Pcap tarama hızı','Only one speed applies. Normal is the default.':'Aynı anda yalnızca bir hız geçerlidir. Varsayılan Normal’dir.','Very high':'Çok yüksek','Workspaces':'Çalışma alanları','Each workspace keeps its own scans, findings and settings. NVD and Nuclei templates are shared. Up to eight scans can run at once in one workspace; other workspaces can scan in parallel too.':'Her çalışma alanı kendi taramalarını, bulgularını ve ayarlarını tutar. NVD ve Nuclei şablonları ortaktır. Bir çalışma alanında en fazla sekiz tarama aynı anda çalışabilir; diğer çalışma alanları da paralel tarayabilir.','Active':'Etkin','New workspace':'Yeni çalışma alanı','Name the new workspace':'Yeni çalışma alanına ad verin','Workspace name':'Çalışma alanı adı','Create a separate local space for scans and evidence.':'Taramalar ve kanıtlar için ayrı bir yerel alan oluşturun.','e.g. Lab network':'ör. Lab ağı','Create workspace':'Çalışma alanı oluştur','Delete workspace':'Çalışma alanını sil','This removes its scans and evidence. Other workspaces are not changed.':'İçindeki taramalar ve kanıtlar kaldırılır. Diğer çalışma alanları etkilenmez.','Workspace switched':'Çalışma alanı değiştirildi','Workspace created':'Çalışma alanı oluşturuldu','Workspace deleted':'Çalışma alanı silindi','Delete workspace "{…}"? Scans and evidence in it are removed.':'"{…}" çalışma alanı silinsin mi? İçindeki taramalar ve kanıtlar kaldırılır.','Local workspace':'Yerel çalışma alanı','Switch':'Geç','running':'çalışıyor','queued':'kuyrukta',
  'Compare scans':'Taramaları karşılaştır',
  'Compare scan results':'Tarama sonuçlarını karşılaştır',
  'Choose two completed scans. Missing hosts and services are called removed only when scan scope and coverage match.':'Tamamlanmış iki tarama seçin. Eksik sunucu ve servisler yalnızca tarama kapsamı ve kapsama tamlığı eşleştiğinde kaldırılmış sayılır.',
  'Baseline scan':'Temel alınacak tarama',
  'Current scan':'Güncel tarama',
  'Compare':'Karşılaştır',
  'Added hosts':'Eklenen sunucular',
  'No longer observed hosts':'Artık gözlemlenmeyen sunucular',
  'Added services':'Eklenen servisler',
  'No longer observed services':'Artık gözlemlenmeyen servisler',
  'Changed services':'Değişen servisler',
  'Finding changes':'Bulgu değişiklikleri',
  'No changes.':'Değişiklik yok.',
  'The declared scan scopes and coverage match; missing observations are listed as no longer observed.':'Tanımlanan tarama kapsamı ve kapsama tamlığı eşleşiyor; eksik gözlemler artık gözlemlenmiyor olarak listelenir.',
  'The scan scope or completed coverage differs. Missing hosts, services, and findings are omitted because absence cannot be compared safely.':'Tarama kapsamı veya tamamlanmış kapsama farklı. Yokluk güvenle karşılaştırılamadığı için eksik sunucu, servis ve bulgular listelenmez.',
  'Choose two different scan tasks':'Farklı iki tarama görevi seçin',
  'Scan comparison requires two completed or imported tasks':'Karşılaştırma için tamamlanmış veya içe aktarılmış iki görev gerekir',
  'Remediation plan':'Düzeltme planı',
  'A spreadsheet-friendly list of findings, evidence, recommended actions, review states and asset context. Passwords are never included.':'Bulguları, kanıtları, önerilen işlemleri, inceleme durumlarını ve varlık bağlamını içeren tablo uyumlu liste. Parolalar eklenmez.',
  'Download remediation CSV':'Düzeltme CSV dosyasını indir',
  'Exported {…} remediation items':'{…} düzeltme maddesi dışa aktarıldı',
  'Evidence timeline':'Kanıt zaman çizelgesi',
  'Observed':'Gözlemlendi',
  'Status changed':'Durum değişti',
  'No prior evidence events.':'Önceki kanıt kaydı yok.',
  'Audit safety profile':'Kimlik denetimi güvenlik profili',
  'Conservative · 3 attempts/service, 2 s delay':'Temkinli · servis başına 3 deneme, 2 sn bekleme',
  'Balanced · 10 attempts/service, 1 s delay':'Dengeli · servis başına 10 deneme, 1 sn bekleme',
  'Custom · up to 100 attempts/service':'Özel · servis başına en fazla 100 deneme',
  'Authentication checks can trigger account lockouts. Use only approved accounts, keep protocol scope narrow, and stop if the service signals lockout or throttling.':'Kimlik denetimi hesap kilitlenmesine yol açabilir. Yalnızca izinli hesapları kullanın, protokol kapsamını dar tutun ve servis kilitlenme veya hız sınırlama sinyali verirse durdurun.',
  'Desktop notifications':'Masaüstü bildirimleri',
  'Optional, stored only in this browser. Permission is requested only when you enable it.':'İsteğe bağlıdır ve yalnızca bu tarayıcıda saklanır. İzin yalnızca etkinleştirdiğinizde istenir.',
  'Desktop notifications are not supported by this browser':'Bu tarayıcı masaüstü bildirimlerini desteklemiyor',
  'Desktop notification permission was not granted':'Masaüstü bildirimi izni verilmedi',
  'Could not save this browser preference':'Bu tarayıcı tercihi kaydedilemedi',
  'Desktop notifications enabled':'Masaüstü bildirimleri etkinleştirildi',
  'Scan summary':'Tarama özeti',
  'Complete':'Tamamlandı',
  'Findings by severity:':'Önem düzeyine göre bulgular:',
  'Scan completed':'Tarama tamamlandı',
  'Scan failed':'Tarama başarısız',
  ' assets · ':' varlık · ',
  ' services · ':' servis · ',
  ' findings · ':' bulgu · ',
  ' accepted accounts · ':' kabul edilen hesap · ',
  ' errors':' hata',

});
Object.assign(trText,{
  'Version-based CVE intelligence':'Sürüm tabanlı CVE bilgisi',
  'Import official NVD CVE API 2.0 results and CISA KEV data. Matching records run automatically with vulnerability scanning.':'Resmî NVD CVE API 2.0 sonuçlarını ve CISA KEV verilerini içe aktarın. Eşleşen kayıtlar zafiyet taramasıyla otomatik değerlendirilir.',
  'Import NVD CVE 2.0 JSON':'NVD CVE 2.0 JSON içe aktar',
  'Import CISA KEV JSON':'CISA KEV JSON içe aktar',
  'product/version ranges':'ürün/sürüm aralığı',
  'KEV identifiers':'KEV kimliği',
  'matched KEV CVEs':'eşleşen KEV CVE’si',
  'Product and version matches are reported as candidates, not confirmed vulnerabilities. Complex NVD configuration branches requiring multiple products are skipped. Import official NVD/CISA JSON only; maximum 16 MiB per file and 20,000 stored ranges. No exploit payload is executed.':'Ürün ve sürüm eşleşmeleri doğrulanmış zafiyet olarak değil, aday olarak raporlanır. Birden çok ürün gerektiren karmaşık NVD koşulları atlanır. Yalnızca resmî NVD/CISA JSON dosyalarını aktarın; dosya başına en fazla 16 MiB, toplam 20.000 aralık. Exploit yükü çalıştırılmaz.',
  'Importing and validating the feed…':'Kaynak içe aktarılıyor ve doğrulanıyor…',
  'product/version ranges are now available.':'ürün/sürüm aralığı kullanılabilir.',
  'KEV identifiers loaded;':'KEV kimliği yüklendi;',
  'matched imported version records.':'içe aktarılan sürüm kaydıyla eşleşti.',
  'NVD vulnerability ranges imported':'NVD zafiyet aralıkları içe aktarıldı',
  'CISA KEV catalog imported':'CISA KEV kataloğu içe aktarıldı',
  'CISA KEV catalog updated':'CISA KEV kataloğu güncellendi',
  'NVD product search completed':'NVD ürün araması tamamlandı',
  'product/version ranges are now available.':'ürün/sürüm aralığı artık kullanılabilir.',
  'CISA KEV identifiers loaded;':'CISA KEV kimliği yüklendi;',
  'match imported version ranges.':'içe aktarılan sürüm aralığıyla eşleşti.',
  'Imported':'İçe aktarılan',
  'product/version ranges;':'ürün/sürüm aralığı;',
  'ranges total.':'aralık toplamı.',
  'NVD API documentation':'NVD API belgeleri',
  'CISA KEV catalog':'CISA KEV kataloğu',
  'Last NVD import:':'Son NVD içe aktarma:',
  'Last CISA KEV import:':'Son CISA KEV içe aktarma:',
  'Never':'Hiçbir zaman',
  'Vulnerability feed exceeds 16 MiB':'Zafiyet kaynağı 16 MiB sınırını aşıyor',
  'Stop queued and active scans before importing vulnerability intelligence':'Zafiyet verisini içe aktarmadan önce kuyruktaki ve etkin taramaları durdurun',
  'version_match_candidate':'sürüm eşleşmesi adayı',
  'product_and_version_match':'ürün ve sürüm eşleşmesi',
  'product_and_version_vendor_unverified':'satıcı doğrulanmamış ürün ve sürüm eşleşmesi',
  'Demoted confidence keeps the candidate but lowers trust when the platform conflicts, the version looks distro-specific, or the vendor was not observed.':'Düşürülmüş güven adayı saklar; platform çakışması, dağıtıma özgü sürüm veya gözlemlenmemiş satıcı durumunda güveni azaltır.',
  'product_and_version_and_platform_hint':'ürün, sürüm ve platform ipucu eşleşmesi',
  'exposure_observation':'maruziyet gözlemi',
  'Confidence:':'Güven düzeyi:',
  'CISA KEV':'CISA KEV',
  'Advisory references':'Üretici duyuruları',
  'Version-matched CVEs remain candidates until independently verified.':'Sürümle eşleşen CVE’ler bağımsız biçimde doğrulanana kadar aday olarak kalır.',
});
Object.assign(trText,{
  "The full NVD catalog updates automatically. Supported product/version records run with vulnerability scanning; import CISA KEV for exploitation priority.": "Tam NVD kataloğu otomatik güncellenir. Desteklenen ürün/sürüm kayıtları zafiyet taramasında çalışır; istismar önceliği için CISA KEV verisini içe aktarın.",
  "Automatic full NVD catalog": "Otomatik tam NVD kataloğu",
  "NVD catalog": "NVD kataloğu",
  "NVD catalog & updates": "NVD kataloğu ve güncellemeler",
  "Download the vulnerability catalog, check freshness and follow updates live.": "Zafiyet kataloğunu indirin, güncelliğini kontrol edin ve güncellemeleri canlı izleyin.",
  "Waiting for the initial NVD catalog": "İlk NVD katalog güncellemesi bekleniyor",
  "The full NVD catalog is checked at every server startup. Only changed annual feeds are downloaded again.": "Tam NVD kataloğu her sunucu açılışında kontrol edilir. Yalnızca değişen yıllık dosyalar yeniden indirilir.",
  "NVD update in progress": "NVD güncellemesi sürüyor",
  "Update NVD now": "NVD’yi şimdi güncelle",
  "Years checked:": "Kontrol edilen yıl:",
  "Cached years:": "Önbellekteki yıl:",
  "Annual feeds checked": "Kontrol edilen yıllık dosyalar",
  "Downloaded:": "İndirilen:",
  "Current NVD download": "Geçerli NVD indirmesi",
  "CVEs processed in this feed:": "Bu dosyada işlenen CVE:",
  "source CVEs retained": "kaynak CVE saklanıyor",
  "CVEs with supported detectors": "CVE için desteklenen tespit kuralı",
  "Last successful full update:": "Son başarılı tam güncelleme:",
  "All annual feeds are available": "Tüm yıllık dosyalar kullanılabilir",
  "Full catalog is not yet available": "Tam katalog henüz kullanılabilir değil",
  "NVD update needs attention. Previously verified data remains available.": "NVD güncellemesinde sorun var. Daha önce doğrulanan veriler kullanılabilir.",
  "NVD update log": "NVD güncelleme günlüğü",
  "No NVD update events yet.": "Henüz NVD güncelleme kaydı yok.",
  "source CVEs": "kaynak CVE",
  "Additional manual intelligence": "Ek elle aktarılan zafiyet bilgisi",
  "All CVEs are retained in the full source mirror. Automatic detectors use supported application CPE conditions; compound or unsupported platform conditions are skipped. Product/version matches remain candidates. Manual imports have a 16 MiB file limit and 20,000 range limit; these do not limit the full mirror.": "Tam kaynak önbelleğinde tüm CVE kayıtları saklanır. Otomatik kurallar desteklenen uygulama CPE koşullarını kullanır; bileşik veya desteklenmeyen platform koşulları atlanır. Ürün/sürüm eşleşmeleri aday olarak kalır. Elle aktarma için dosya başına 16 MiB ve toplam 20.000 aralık sınırı vardır; bu sınırlar tam kataloğa uygulanmaz.",
  "Full NVD update started": "Tam NVD güncellemesi başlatıldı",
  "An NVD update is already running": "NVD güncellemesi zaten sürüyor",
  "Not started": "Başlatılmadı",
  "Loading verified cache": "Doğrulanmış önbellek yükleniyor",
  "Checking feed metadata": "Kaynak dosya bilgileri kontrol ediliyor",
  "Downloading annual feed": "Yıllık dosya indiriliyor",
  "Verifying archive integrity": "Arşiv bütünlüğü doğrulanıyor",
  "Importing vulnerability records": "Zafiyet kayıtları içe aktarılıyor",
  "Feed already current": "Kaynak zaten güncel",
  "Annual feed updated": "Yıllık dosya güncellendi",
  "Cache needs repair": "Önbellek onarılmalı",
  "Annual update failed": "Yıllık güncelleme başarısız",
  "NVD catalog is current": "NVD kataloğu güncel",
  "NVD update incomplete": "NVD güncellemesi eksik",
  "NVD update failed": "NVD güncellemesi başarısız",
  "Checking official feed metadata": "Resmî kaynak dosya bilgileri kontrol ediliyor",
  "Verified cache is current; archive download skipped": "Doğrulanmış önbellek güncel; arşiv yeniden indirilmedi",
  "Downloading complete annual CVE feed": "Yıllık CVE dosyasının tamamı indiriliyor",
  "Decompressing and verifying SHA-256": "Sıkıştırma açılıyor ve SHA-256 doğrulanıyor",
  "Streaming CVEs into the Rust product/version index": "CVE kayıtları Rust ürün/sürüm dizinine işleniyor",
  "source CVEs imported": "kaynak CVE içe aktarıldı",
  "All annual feeds verified": "Tüm yıllık dosyalar doğrulandı",
  "Some feeds could not be updated; existing verified data remains available": "Bazı dosyalar güncellenemedi; mevcut doğrulanmış veriler kullanılabilir"
});
Object.assign(trText,{"Community repositories":"Topluluk depoları","Additional template paths":"Ek şablon yolları","No community repositories configured.":"Topluluk deposu yapılandırılmadı.","No additional local template paths.":"Ek yerel şablon yolu yok.","Present on disk":"Diskte mevcut","Not downloaded":"İndirilmedi","In last catalog":"Son katalogda","Present":"Mevcut","Last matched template:":"Son eşleşen şablon:","last match":"son eşleşme","Fetch current FIRST EPSS":"Güncel FIRST EPSS’i getir","Import EPSS CSV":"EPSS CSV içe aktar","FIRST EPSS catalog updated":"FIRST EPSS kataloğu güncellendi","FIRST EPSS catalog imported":"FIRST EPSS kataloğu içe aktarıldı","OSV package":"OSV paketi","osv_package_candidate":"OSV paket adayı","package_and_version_match":"paket ve sürüm eşleşmesi","Balanced speed":"Dengeli hız","Fast speed":"Hızlı tarama","Applied Balanced Nuclei preset":"Dengeli Nuclei önayarı uygulandı","Applied Fast Nuclei preset":"Hızlı Nuclei önayarı uygulandı","Presets only fill the form; save to apply. Safety defaults (no OAST, signed templates, redirects off) stay unchanged.":"Önayarlar yalnızca formu doldurur; uygulamak için kaydedin. Güvenlik varsayılanları (OAST kapalı, imzalı şablonlar, yönlendirme kapalı) değişmez.","Hosts per template (bulk)":"Şablon başına hedef (toplu)","Request retries":"İstek yeniden denemesi","Max host errors before skip":"Atlamadan önceki en fazla host hatası","Cumo skips Nuclei httpx re-probing because targets were already captured as HTTP(S).":"Hedefler zaten HTTP(S) olarak yakalandığı için Cumo Nuclei httpx yeniden sondajını atlar.","Minimum template severity":"En düşük şablon önem düzeyi","Templates below this severity are not executed. Default info keeps the full set.":"Bu düzeyin altındaki şablonlar çalıştırılmaz. Varsayılan info tüm kümayı korur.","Interactsh server URL":"Interactsh sunucu adresi","Required when OAST is enabled. Public Interactsh is not used; pin your own server.":"OAST açıkken zorunludur. Genel Interactsh kullanılmaz; kendi sunucunuzu sabitleyin."});
Object.assign(trText,{"Nuclei web assessment": "Nuclei web zafiyet taraması", "Nuclei template updates": "Nuclei şablon güncellemeleri", "Updating templates": "Şablonlar güncelleniyor", "Update official and community templates": "Resmî ve topluluk şablonlarını güncelle", "Executable:": "Çalıştırılabilir dosya:", "Managed templates:": "Yönetilen şablonlar:", "Missing": "Eksik", "Last successful update:": "Son başarılı güncelleme:", "web targets": "web hedefi", "template matches": "şablon eşleşmesi", "requests": "istek", "errors": "hata", "templates": "şablon", "diagnostics": "uyarı veya hata iletisi", "Rejected output records:": "Reddedilen çıktı kayıtları:", "Discovered web endpoints are assessed with applicable HTTP and TLS templates at every severity. Findings retain template matches, not raw responses or extracted secrets.": "Keşfedilen web uç noktaları tüm önem düzeylerindeki uygun HTTP ve TLS şablonlarıyla değerlendirilir. Bulgularda şablon eşleşmeleri tutulur; ham yanıtlar ve çıkarılan gizli bilgiler kaydedilmez.", "Enable Nuclei by default for new scans": "Yeni taramalarda Nuclei varsayılan olarak etkin olsun", "Nuclei executable path": "Nuclei çalıştırılabilir dosya yolu", "Managed template directory": "Yönetilen şablon dizini", "Updates replace this managed directory atomically. Keep your own templates in additional paths.": "Güncelleme başarılı olduğunda yönetilen dizin yenisiyle değiştirilir. Kendi şablonlarınızı ek yollarda tutun.", "Additional local template paths · one per line": "Ek yerel şablon yolları · her satıra bir yol", "Public GitHub template repositories · one URL per line": "Herkese açık GitHub şablon depoları · her satıra bir URL", "Official templates are always included. Community repositories are downloaded only when you update; repository code and hooks are not executed.": "Resmî şablonlar her zaman dahildir. Topluluk depoları yalnızca güncellemede indirilir; depo kodları ve kancaları çalıştırılmaz.", "Requests per second": "Saniyedeki istek sayısı", "Concurrent templates": "Eşzamanlı şablon sayısı", "Request timeout (seconds)": "İstek zaman aşımı (saniye)", "Task deadline (minutes)": "Görev süre sınırı (dakika)", "Advanced Nuclei options": "Gelişmiş Nuclei seçenekleri", "Headless browser templates": "Arka planda çalışan tarayıcı şablonları", "DAST / fuzzing templates": "DAST / girdi çeşitlendirme şablonları", "External Interactsh (OAST) callbacks": "Harici Interactsh (OAST) geri çağrıları", "Allow unsigned local and community templates": "İmzasız yerel ve topluluk şablonlarına izin ver", "Headless requires a browser. OAST requires a pinned Interactsh server. Unsigned templates are trusted local input. Code, JavaScript, file, network, DoS and brute-force templates are excluded from this web assessment.": "Tarayıcı şablonları için tarayıcı gerekir. OAST için sabitlenmiş Interactsh sunucusu gerekir. İmzasız şablonlar güvenilir yerel girdi kabul edilir. Kod, JavaScript, dosya, ağ protokolü, DoS ve kaba kuvvet şablonları bu web taramasına dahil değildir.", "Save Nuclei settings": "Nuclei ayarlarını kaydet", "Save settings before updating templates. Stop queued and active scans before changing Nuclei settings or updating its templates.": "Şablonları güncellemeden önce ayarları kaydedin. Nuclei ayarlarını değiştirmeden veya şablonlarını güncellemeden önce kuyruktaki ve etkin taramaları durdurun.", "Assess discovered web endpoints using the saved Nuclei settings.": "Keşfedilen web uç noktalarını kaydedilmiş Nuclei ayarlarıyla tara.", "Nuclei template update started": "Nuclei şablon güncellemesi başlatıldı", "Nuclei settings saved": "Nuclei ayarları kaydedildi", "Downloading official Nuclei templates": "Resmî Nuclei şablonları indiriliyor", "Official template download is running": "Resmî şablon indirme işlemi sürüyor", "Downloading community templates:": "Topluluk şablonları indiriliyor:", "Activating downloaded templates": "İndirilen şablonlar etkinleştiriliyor", "Templates updated": "Şablonlar güncellendi", "Template update failed": "Şablon güncellemesi başarısız", "no_web_targets": "web hedefi bulunamadı", "nuclei_template_match": "Nuclei şablon eşleşmesi", "template_match": "şablon eşleşmesi", "Nuclei binary is missing; run install.sh or configure its absolute path": "Nuclei dosyası eksik; install.sh çalıştırın veya tam dosya yolunu ayarlayın", "Nuclei execution deadline exceeded; results are partial": "Nuclei süre sınırı aşıldı; sonuçlar kısmi", "Nuclei scan stopped": "Nuclei taraması durduruldu", "Wait for the Nuclei template update before changing settings": "Ayarları değiştirmeden önce Nuclei şablon güncellemesinin bitmesini bekleyin"});
Object.assign(trText,{"Default-on web assessments using applicable HTTP/TLS templates, optional headless, DAST and OAST, custom executable/template paths, live progress and managed official/community template updates. Matches require review; partial coverage is reported.": "Uygun HTTP/TLS şablonlarıyla varsayılan web taraması; isteğe bağlı tarayıcı, DAST ve OAST, özel program/şablon yolları, canlı ilerleme ve yönetilen resmî/topluluk şablon güncellemeleri. Eşleşmeler incelenmelidir; kısmi kapsam ayrıca bildirilir.", "Built-in exposure checks are separate from the optional Nuclei template engine.": "Yerleşik maruziyet kontrolleri, ayrı seçilebilen Nuclei şablon motorundan bağımsızdır.", "Existing template directory is not Cumo-managed; choose an empty directory and keep custom templates in additional paths": "Mevcut şablon dizini Cumo tarafından yönetilmiyor; boş bir dizin seçin ve özel şablonlarınızı ek yollarda tutun", "Nuclei paths must be absolute; at most 20 additional template paths are supported": "Nuclei yolları mutlak olmalıdır; en fazla 20 ek şablon yolu desteklenir", "Nuclei limits: 1–500 requests/s, 1–50 workers, 1–50 bulk size, 1–60 s request timeout, 0–2 retries, 1–50 host errors, 1–1440 minutes per task": "Nuclei sınırları: saniyede 1–500 istek, 1–50 çalışan, 1–50 toplu boyut, 1–60 saniye istek zaman aşımı, 0–2 yeniden deneme, 1–50 host hatası, görev başına 1–1440 dakika", "No Nuclei templates loaded": "Nuclei şablonu yüklenmedi", "Nuclei binary is not executable": "Nuclei dosyasının çalıştırma izni yok", "Nuclei template path is missing:": "Nuclei şablon yolu bulunamadı:", "update templates in Settings": "Ayarlar bölümünden şablonları güncelleyin", "A Nuclei template update is already running": "Nuclei şablon güncellemesi zaten sürüyor", "Nuclei repositories must be public HTTPS GitHub URLs": "Nuclei depoları herkese açık HTTPS GitHub adresleri olmalıdır"});
Object.assign(trText,{"Running scans": "Çalışan taramalar", "Live logs": "Canlı loglar", "Live scan logs": "Canlı tarama logları", "Follow discovery, service analysis, credential checks, web capture and Nuclei.": "Keşif, servis analizi, kimlik denetimleri, web görüntüleme ve Nuclei sürecini izleyin.", "Filter task logs": "Görev loglarını filtrele", "Phase, service or message…": "Aşama, servis veya mesaj…", "Follow latest": "Otomatik kaydır", "Pause live updates": "Canlı güncellemeyi duraklat", "Resume live updates": "Canlı güncellemeyi sürdür", "Download task log": "Görev logunu indir", "Live log connection lost. Retrying…": "Canlı log bağlantısı kesildi. Yeniden deneniyor…", "Live updates paused; the scan continues.": "Canlı güncelleme duraklatıldı; tarama devam ediyor.", "Live · updates every 2 seconds": "Canlı · 2 saniyede bir güncellenir", "older entries are outside the retained log window.": "eski kayıt saklanan log aralığının dışında kaldı.", "Task events are retained across application restarts.": "Görev olayları uygulama yeniden başlatıldığında korunur.", "No matching log entries.": "Eşleşen log kaydı yok.", "Waiting for task events…": "Görev olayları bekleniyor…", "probes": "sorgu", "resolving targets": "hedefler çözümleniyor", "screenshots": "web görüntüleri", "target resolution started for": "hedef çözümlemesi başladı:", "target discovery started": "hedef keşfi başladı", "web capture started for": "web görüntüleme başladı:", "service analysis": "servis analizi"});
Object.assign(trText,analysisText,operationsText,assuranceText);
Object.assign(trText,{'Collapse navigation':'Menüyü daralt','Expand navigation':'Menüyü genişlet'});
Object.assign(trText,{'Workspace':'Çalışma alanı','Investigate':'İncele','Operate':'Yönet','Reference':'Başvuru','Command palette':'Komut paleti'});
Object.assign(trText,{'Findings':'Bulgular','Operations':'Operasyonlar','Assurance':'Güvence','Web security':'Web güvenliği','Capabilities':'Yetenekler','Icon catalog':'Simge kataloğu'});
Object.assign(trText,{
  'DAILY WORKSPACE':'GÜNLÜK ÇALIŞMA','Daily workspace':'Günlük çalışma','Operations management':'Operasyon yönetimi','Reference and tools':'Referans ve araçlar',
  'Compact tables':'Yoğun tablolar','Compact':'Yoğun','Comfortable':'Rahat','Needs attention':'İlgilenilmesi gerekenler','CURRENT WORK':'GÜNCEL İŞLER',
  'Loading work queue…':'İş kuyruğu yükleniyor…','Work queue could not be loaded':'İş kuyruğu yüklenemedi','No active scans, failed scans or overdue work in this scope.':'Bu kapsamda etkin tarama, başarısız tarama veya süresi aşılmış iş yok.','Review work queue':'İş kuyruğunu incele',
  'Back to evidence':'Kanıta geri dön','Asset inspection':'Varlık incelemesi','Finding inspection':'Bulgu incelemesi','Previous record':'Önceki kayıt','Next record':'Sonraki kayıt','Affected asset':'Etkilenen varlık',
  'Section':'Bölüm','Scope and interpretation':'Kapsam ve yorumlama','More actions':'Diğer işlemler','Scrollable records':'Kaydırılabilir kayıtlar','More filters':'Diğer filtreler','Active filters':'Etkin filtreler','Remove filter':'Filtreyi kaldır','Other recorded addresses':'Diğer kayıtlı adresler'
});
Object.assign(trText,{'Asset identity':'Varlık kimliği','Recorded product':'Kayıtlı ürün','Owner':'Sorumlu','Environment':'Ortam','Source observation':'Kaynak gözlem','Loading context…':'Bağlam yükleniyor…','Context unavailable':'Bağlam alınamadı','Ambiguous profile mapping':'Belirsiz profil eşleştirmesi','Current profile context · evidence from the selected scan':'Güncel profil bağlamı · seçili taramanın kanıtları'});
Object.assign(trText,{'Open finding distribution':'Açık bulgu dağılımı','No open findings in this scope.':'Bu kapsamda açık bulgu yok.'});
Object.assign(trText,{'Columns':'Sütunlar','Visible columns and order':'Görünür sütunlar ve sıralama','Move earlier':'Öne taşı','Move later':'Arkaya taşı','Reset columns':'Sütunları sıfırla'});
Object.assign(trText,{'Scan stages':'Tarama aşamaları','Service identification':'Servis tanımlama','Web capture':'Web görüntüleme','Nuclei assessment':'Nuclei değerlendirmesi','Recorded':'Kaydedildi','Earlier phase':'Önceki aşama','Waiting':'Bekliyor','Partial capture':'Kısmi görüntü','Capture error':'Görüntüleme hatası','No stage record':'Aşama kaydı yok','Stage records show collected evidence, not proof that every check completed.':'Aşama kayıtları toplanan kanıtı gösterir; her kontrolün tamamlandığını kanıtlamaz.','Current engine phase':'Motorun güncel aşaması'});
Object.assign(trText,{'Scope and targets':'Kapsam ve hedefler','Ports and discovery':'Portlar ve keşif','Checks':'Denetimler','Review and schedule':'Özet ve zamanlama','Scan configuration steps':'Tarama yapılandırma adımları','Continue':'Devam et','Review scan configuration':'Tarama yapılandırmasını incele','Review the scope before creating the task. Credentials are never shown in this summary.':'Görevi oluşturmadan önce kapsamı inceleyin. Kimlik bilgileri bu özette gösterilmez.'});
Object.assign(trText,{'Work history':'İş geçmişi','Verification result':'Doğrulama sonucu','Verification requested':'Doğrulama istendi','requested':'istendi'});
Object.assign(trText,{'Not observed in this scan':'Bu taramada gözlenmedi','Recorded evidence':'Kayıtlı kanıt'});
Object.assign(trText,{
  'Directed NetBIOS name query (UDP/137)':'Yönlendirilmiş NetBIOS ad sorgusu (UDP/137)',
  'Directed LLMNR A query (UDP/5355)':'Yönlendirilmiş LLMNR A sorgusu (UDP/5355)',
  'Authenticated capture':'Kimlik doğrulamalı yakalama',
  'Meaningful drift':'Anlamlı sapma',
  'Meaningful changes':'Anlamlı değişiklikler',
  'Hosts added':'Eklenen sunucular','Hosts removed':'Kaldırılan sunucular',
  'Services added':'Eklenen servisler','Services removed':'Kaldırılan servisler',
  'Fingerprints changed':'Değişen parmak izleri','TLS changed':'TLS değişti',
  'Findings opened':'Açılan bulgular','Findings closed':'Kapanan bulgular','Findings no longer observed':'Artık gözlenmeyen bulgular','Finding status':'Bulgu durumu',
  'Confidence':'Güven','All confidence':'Tüm güven düzeyleri','High confidence':'Yüksek güven','Demoted candidates':'Düşürülen adaylar',
  'unverified_hint':'doğrulanmamış ipucu','consistent_hints':'tutarlı ipuçları','conflicting':'çelişkili',
  'Related evidence':'İlgili kanıt','not_applicable':'uygulanamaz','Not applicable':'Uygulanamaz','Group by CVE / rule':'CVE / kurala göre grupla'
});
Object.assign(trText,{'Saved screenshot':'Kayıtlı görüntü','Capture pending':'Görüntü bekleniyor','No saved screenshot':'Kayıtlı görüntü yok','Scan observation time':'Tarama gözlem zamanı','Open original image':'Özgün görüntüyü aç','No comparison':'Karşılaştırma yok','Compare with':'Şununla karşılaştır','Fit image':'Görüntüyü sığdır','Actual pixels':'Gerçek piksel boyutu','Capture history':'Görüntü geçmişi','History uses the same recorded host, port and URL across workspace scans. Times belong to source scans; an independent capture time was not recorded.':'Geçmiş, çalışma alanındaki aynı kayıtlı hedef, port ve URL’yi kullanır. Zamanlar kaynak taramalara aittir; bağımsız çekim zamanı kaydedilmemiştir.','Select another recorded observation to compare. No missing image is interpreted as a service change.':'Karşılaştırmak için başka bir kayıt seçin. Eksik görüntü servis değişikliği olarak yorumlanmaz.','Saved image unavailable. The source task still contains its observation metadata.':'Kayıtlı görüntüye erişilemiyor. Kaynak görevde gözlem bilgileri korunuyor.'});
Object.assign(trText,{'Scan options':'Tarama seçenekleri','note_added':'not eklendi','triaged':'inceleme kararı','legacy_triage':'bulgu inceleme kararı','case_created':'iş oluşturuldu'});
Object.assign(trText,{
  'Exposure':'Maruziyet','NVD candidate':'NVD adayı','Vendor catalog':'Üretici kataloğu','Demoted candidate':'Düşürülmüş aday','Nuclei match':'Nuclei eşleşmesi','TLS certificate':'TLS sertifikası',
  'Observed':'Gözlenen','Version match':'Sürüm eşleşmesi','Demoted':'Düşürülmüş','Days remaining':'Kalan gün','Name match':'Ad eşleşmesi','Subject':'Özne',
  'Expired':'Süresi dolmuş','Expiring':'Süresi dolmak üzere','Valid':'Geçerli','UDP replies':'UDP yanıtı',
  'Cert expired':'Sertifika süresi dolmuş','Cert expiring':'Sertifika süresi dolmak üzere','No confidence recorded':'Güven kaydı yok','Not recorded':'Kayıt yok'
});
Object.assign(trText,{
  'Protocols':'Protokoller','Protocol filter':'Protokol filtresi','Clear protocol filter':'Protokol filtresini temizle',
  'Filter by protocol':'Protokole göre filtrele',
  'Select a protocol to filter assets and the network map. Click again to clear.':'Varlıkları ve ağ haritasını filtrelemek için bir protokol seçin. Temizlemek için yeniden tıklayın.'
});
// Singular/plural pairs used by countLabel so footers read "1 finding" rather
// than "1 findings" in both languages.
Object.assign(trText,{
  'finding':'bulgu','findings':'bulgu',
  'asset':'varlık','assets':'varlık',
  'asset record':'varlık kaydı','asset records':'varlık kaydı',
  'service':'servis','services':'servis',
  'accepted account':'kabul edilen hesap','accepted accounts':'kabul edilen hesap',
  'error':'hata','errors':'hata'
});
let trPattern=null;
let trPatternKeyCount=-1;
function escapeRegExp(value){return value.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function translationPattern(){
  const keyCount=Object.keys(trText).length;
  // Later modules register their strings after this file runs, so a cached
  // pattern must be rebuilt when the dictionary grows; otherwise a newly added
  // key would never translate in an already-open session.
  if(trPattern!==null&&trPatternKeyCount===keyCount)return trPattern;
  trPatternKeyCount=keyCount;
  const keys=Object.keys(trText).filter(key=>key.length>2).sort((a,b)=>b.length-a.length).map(escapeRegExp);
  if(!keys.length){trPattern=false;return trPattern;}
  try{
    // Match whole words only: a blind substring pass turns the host `allowlist.local`
    // into `Tümüowlist.local` because "All" is a UI key. Lookarounds keep identifiers,
    // hosts and evidence intact while still translating composed sentences.
    trPattern=new RegExp(`(?<![\\p{L}\\p{N}_])(?:${keys.join('|')})(?![\\p{L}\\p{N}_])`,'gu');
  }catch{
    // Engines without lookbehind support keep exact-key translation instead of
    // failing to render: losing partial coverage beats breaking the whole view.
    trPattern=false;
  }
  return trPattern;
}
// app.js executes before the later UI modules register their keys; the key-count
// check above rebuilds the cached pattern when the dictionary grows.
window.addEventListener('load',()=>{trPattern=null;trPatternKeyCount=-1;});
function tr(value){return state.settings?.language==='tr'?localizeText(String(value)):String(value);}
// Word-level replacement is only a fallback for composed strings such as
// "3 targets". Long sentences that are not in the dictionary would otherwise
// come out half translated ("every recorded service" -> "every kayıtlı servis").
// When English function words survive the pass, keep the original sentence.
const ENGLISH_RESIDUE=/\b(the|this|that|these|those|with|without|from|into|only|also|when|while|before|after|every|your|their|its|are|was|were|has|have|had|does|do|not|must|cannot|should|would|may|might|will|can|is|it|and|or|of|to|for|in|on|at|by|as|if|than|then|there|here|each|any|all|some|more|most|less|least|other|another|keeps?|runs?|uses?|applies|remains?|available|including|include|included|enabled|disabled|selected|configured|requires?|provides?|appears?|means?|adds?|shows?|returns?|reads?|writes?|starts?|stops?|matches?|records?|allows?|blocks?)\b/i;
function localizeText(value){
  if(state.settings?.language!=='tr')return value;
  const exact=trText[value.trim()];if(exact)return value.replace(value.trim(),exact);
  const pattern=translationPattern();if(!pattern)return value;
  const localized=value.replace(pattern,match=>trText[match]??match);
  if(localized!==value&&ENGLISH_RESIDUE.test(localized))return value;
  return localized;
}
function localizeDom(root=document){if(!document.createTreeWalker||typeof NodeFilter==='undefined')return;const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);let node;while((node=walker.nextNode())){if(node.parentElement?.closest('pre,code,script,style,textarea,[data-no-translate]'))continue;if(node.__cumoOriginalText===undefined)node.__cumoOriginalText=node.nodeValue;node.nodeValue=localizeText(node.__cumoOriginalText);}root.querySelectorAll?.('[placeholder],[aria-label],[title]').forEach(el=>['placeholder','aria-label','title'].forEach(name=>{if(!el.hasAttribute(name))return;el.__cumoOriginalAttrs??={};el.__cumoOriginalAttrs[name]??=el.getAttribute(name);el.setAttribute(name,localizeText(el.__cumoOriginalAttrs[name]));}));}
function hydrateIcons(root=document){root.querySelectorAll('[data-icon]').forEach(el=>{el.innerHTML=icon(el.dataset.icon);});}
function esc(value){return String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
// Naive `count + " findings"` produced "1 findings" in every register footer.
function countLabel(count,singular,plural=singular+'s'){return `${Number(count).toLocaleString()} ${tr(Number(count)===1?singular:plural)}`;}
function attr(value){return esc(value);}
function safeHttpUrl(value){const text=String(value??'').trim();return /^https?:\/\//i.test(text)?text:'';}
const token=document.querySelector('meta[name=cumo-token]').content;
const content=document.getElementById('content');
const dialog=document.getElementById('dialog');
Object.assign(trText,{
 'Icon licenses & attribution':'İkon lisansları ve kaynakları','Technology icon catalog':'Teknoloji ikon kataloğu','Local logos for identified vendors, products and technologies.':'Tespit edilen üretici, ürün ve teknolojiler için yerel logolar.',
 'Icons illustrate recorded identities. Port numbers never establish a brand. Unknown products use protocol symbols. Trademarks belong to their owners.':'İkonlar kaydedilmiş kimlikleri görselleştirir. Port numarası bir markayı doğrulamaz. Bilinmeyen ürünlerde protokol simgeleri kullanılır. Ticari markalar sahiplerine aittir.',
 'brand icons':'marka ikonu','protocol families':'protokol ailesi','Aliases & attribution':'Diğer adlar ve kaynak','Showing the first 120 matches. Use search to narrow the catalog.':'İlk 120 eşleşme gösteriliyor. Kataloğu daraltmak için aramayı kullanın.','Protocol symbols':'Protokol simgeleri','Unidentified service':'Tanımlanamayan servis',
 'Security':'Güvenlik','Networking':'Ağ teknolojileri','Hardware':'Donanım','Operating systems':'İşletim sistemleri','Web platforms':'Web platformları','Languages & runtimes':'Diller ve çalışma ortamları','Databases':'Veritabanları','Infrastructure':'Altyapı','Development & delivery':'Geliştirme ve dağıtım','Monitoring':'İzleme','Cloud & edge':'Bulut ve uç servisleri','Applications':'Uygulamalar'
});
Object.assign(trText,{
'IPv4/IPv6, domains, CIDR, dotted IPv4 netmasks, IP ranges, IPv4 wildcards or one HTTP(S) URL per line. URL targets keep their explicit scheme, port and path. Up to 65,536 targets after exclusions. All-port scans can take significantly longer.': 'IPv4/IPv6, alan adları, CIDR, noktalı IPv4 ağ maskeleri, IP aralıkları, IPv4 jokerleri veya her satıra bir HTTP(S) URL. URL hedefleri belirtilen şema, port ve yolu korur. Dışlamalar sonrasında en fazla 65.536 hedef. Tüm portları taramak belirgin ölçüde daha uzun sürebilir.',
'IPv4/IPv6, domains, CIDR and dotted netmasks, wildcard/octet ranges, exclusions (up to 65,536 targets after exclusions), custom TCP ports and focused TCP profiles including all 65,535 TCP ports. Pcap mode sends rate-limited SYN probes; socket mode uses a high in-flight connection pool. Without raw-socket permission, Pcap continues in socket mode. Service analysis stays on a bounded worker pool.': 'IPv4/IPv6, alan adları, CIDR ve noktalı ağ maskeleri, jokerli/oktet aralıkları, dışlamalar (dışlama sonrası en fazla 65.536 hedef), özel TCP portları ve 65.535 TCP portunun tümünü kapsayan protokole göre hazır ayarlar. Pcap modu hız sınırı olan SYN sorguları gönderir; soket modu sınırlı eş zamanlı bağlantılar kullanır. Ham soket izni yoksa Pcap soket modunda devam eder. Servis analizi sınırlı bir işçi havuzunda çalışır.'
});
Object.assign(trText,{
 'Factory default':'Fabrika varsayılanı','factory defaults':'fabrika varsayılanı','Bundled dictionary':'Paketlenmiş sözlük','Custom credentials':'Özel kimlik bilgileri','Credential type':'Kimlik bilgisi türü','Product / profile':'Ürün / profil','Documented factory credential profiles':'Belgelenmiş fabrika kimlik bilgisi profilleri','Scope / conditions':'Kapsam / koşullar','Manufacturer documentation':'Üretici dokümantasyonu',
 'Matching product defaults run first when credential auditing is enabled. The same attempt budget, delay, trust checks and cancellation apply. Unique device-label passwords and unsupported login forms are not guessed.':'Kimlik bilgisi denetimi açıkken önce eşleşen ürün varsayılanları denenir. Aynı deneme sınırı, bekleme, güven kontrolleri ve iptal kuralları uygulanır. Cihaz etiketindeki benzersiz parolalar ve desteklenmeyen giriş formları tahmin edilmez.',
 'Documented defaults for identified products are checked first within the same attempt budget. Accepted defaults appear separately in Accounts.':'Tespit edilen ürünlerin belgelenmiş varsayılanları aynı deneme sınırı içinde önce kontrol edilir. Kabul edilen varsayılanlar Hesaplar alanında ayrı gösterilir.',
 'FTP did not request the supplied password.':'FTP servisi belirtilen parolayı istemedi.',
 'HTTP Basic authentication did not return a conclusive authentication result.':'HTTP Basic doğrulaması kesin bir kimlik doğrulama sonucu döndürmedi.',
 'Invalid credential attempt scope or input.':'Kimlik bilgisi denemesinin kapsamı veya girdisi geçersiz.',
 'MQTT broker accepts anonymous connections; supplied credentials were not verified.':'MQTT servisi anonim bağlantıları kabul ediyor; belirtilen kimlik bilgileri doğrulanmadı.',
 'MSSQL server did not agree to full TLS encryption; credentials were not sent.':'MSSQL sunucusu tam TLS şifrelemesini kabul etmedi; kimlik bilgileri gönderilmedi.',
 'PostgreSQL SCRAM credentials requiring SASLprep are not supported.':'SASLprep gerektiren PostgreSQL SCRAM kimlik bilgileri desteklenmiyor.',
 'PostgreSQL authentication could not be completed (server startup error).':'PostgreSQL kimlik doğrulaması tamamlanamadı (sunucu başlangıç hatası).',
 'PostgreSQL did not verify the supplied password or SCRAM signature.':'PostgreSQL belirtilen parolayı veya SCRAM imzasını doğrulamadı.',
 'RDP client capability check timed out.':'RDP istemcisi özellik denetimi zaman aşımına uğradı.',
 'SMB accepted a guest or anonymous session, which is not a credential match.':'SMB misafir veya anonim oturumu kabul etti; bu bir kimlik bilgisi eşleşmesi değildir.',
 'Secure authentication randomness is unavailable.':'Güvenli kimlik doğrulama rastgelelik kaynağı kullanılamıyor.',
 'Credential audit target is invalid.':'Kimlik bilgisi denetiminin hedefi geçersiz.',
 'Factory admin account; password changes required by firmware are never performed.':'Fabrika yönetici hesabı; yazılımın zorunlu kıldığı parola değişiklikleri yapılmaz.',
 'Legacy blank default only. New devices can use unique printed passwords, which are not guessed.':'Yalnızca eski boş parola varsayılanı. Yeni cihazların basılı benzersiz parolaları tahmin edilmez.',
 'Before setup/adoption; adopted devices use configured or random SSH credentials.':'Kurulumdan/benimsemeden önce; yönetilen cihazlar yapılandırılmış veya rastgele SSH kimlik bilgileri kullanır.',
 'Before setup; SSH is normally disabled on consoles. UXG configured credentials are not inferred.':'Kurulumdan önce; konsollarda SSH normalde kapalıdır. Yapılandırılmış UXG kimlik bilgileri tahmin edilmez.',
 'Documented iDRAC8 legacy default; no inference for iDRAC9 or unique system-label passwords.':'Belgelenmiş eski iDRAC8 varsayılanı; iDRAC9 ve cihaz etiketindeki benzersiz parolalar için çıkarım yapılmaz.',
 'Factory credentials only; first-login password changes are never performed.':'Yalnızca fabrika kimlik bilgileri; ilk girişte parola değiştirilmez.',
 'Default guest access is normally loopback-only. Read-only management API; no AMQP session or configuration change.':'Varsayılan misafir erişimi normalde yalnızca yerel bağlantıda açıktır. Yönetim API’si salt okunur; AMQP oturumu veya yapılandırma değişikliği yapılmaz.',
 'Classic web console with HTTP Basic. Artemis and unrelated products do not match.':'HTTP Basic kullanan Classic web konsolu. Artemis ve diğer ürünler eşleşmez.'
});
Object.assign(trText,{
 'OPERATIONS':'OPERASYONLAR','ASSESSMENT':'DEĞERLENDİRME','REFERENCE & TOOLS':'REFERANS VE ARAÇLAR',
 'Operation overview':'Operasyon özeti','Assets, services and exposure in your local workspace.':'Yerel çalışma alanınızdaki varlıklar, servisler ve maruziyet.',
 '01 / DISCOVERY':'01 / KEŞİF','02 / TRIAGE':'02 / ÖNCELİKLENDİRME','03 / OPERATIONS':'03 / OPERASYONLAR',
 'Priority findings':'Öncelikli bulgular','Inspect evidence':'Kanıtı incele','All findings':'Tüm bulgular','Full map':'Tam harita',
 'Hosts → observed services':'Varlıklar → gözlemlenen servisler','Scan membership':'Tarama ilişkisi','Responding target':'Yanıt veren hedef','Unverified target':'Doğrulanmamış hedef',
 'No open TCP services':'Açık TCP servisi yok','No open findings':'Açık bulgu yok','open findings':'açık bulgu','open finding':'açık bulgu','services':'servis',
 'Logical scan membership and observed services. Physical links are not inferred.':'Tarama ilişkileri ve gözlemlenen servisler gösterilir. Fiziksel bağlantı çıkarımı yapılmaz.',
 'host records':'varlık kaydı','more host records':'diğer varlık kaydı','Last activity':'Son etkinlik','Next action':'Sonraki işlem','Finished':'Tamamlanma','Created':'Oluşturulma','Scheduled':'Planlanan',
 'Inspect results':'Sonuçları incele','View queue':'Kuyruğu görüntüle','Task / scope':'Görev / kapsam','Pause scan':'Taramayı duraklat','Resume scan':'Taramaya devam et',
 'A logical discovery map of the hosts in your workspace.':'Çalışma alanınızdaki varlıkların mantıksal keşif haritası.',
 'Local workspace':'Yerel çalışma alanı','Search the current view':'Geçerli görünümde ara','Close navigation':'Menüyü kapat'
});
Object.assign(trText,{
 'Screenshots':'Ekran Görüntüleri','Review recorded Web, RDP and VNC interfaces, capture errors and changes across scans.':'Kaydedilen Web, RDP ve VNC arayüzlerini, görüntü alma hatalarını ve taramalar arasındaki değişiklikleri inceleyin.',
 'Screenshot protocol':'Ekran görüntüsü protokolü','Screenshot state':'Ekran görüntüsü durumu','Capture summary':'Görüntü özeti','Saved captures':'Kayıtlı görüntüler','Capture errors':'Görüntü alma hataları','Missing captures':'Görüntüsü olmayan kayıtlar','recorded observations':'kayıtlı gözlem','Open screenshot':'Ekran görüntüsünü aç','Saved desktop image':'Kayıtlı masaüstü görüntüsü','Captured at':'Görüntü zamanı','Dimensions not recorded':'Görüntü boyutları kaydedilmemiş','No matching screenshots':'Eşleşen ekran görüntüsü yok','Change the scan, search or capture filter. Remote captures appear here after an authorized screenshot attempt.':'Tarama, arama veya görüntü filtresini değiştirin. Uzak masaüstü görüntüleri yetkili bir görüntü alma denemesinden sonra burada görünür.',
 'No saved interface captures':'Kayıtlı arayüz görüntüsü yok','Run an authorized scan with screenshot capture enabled to record Web, RDP or VNC interfaces.':'Web, RDP veya VNC arayüzlerini kaydetmek için ekran görüntüsü almayı etkinleştirerek yetkili bir tarama çalıştırın.',
 'History uses the same recorded host, port and remote desktop protocol across workspace scans. Capture timestamps are shown when recorded.':'Geçmiş, çalışma alanı taramalarında aynı kayıtlı hedef, port ve uzak masaüstü protokolünü kullanır. Görüntü zamanı kaydedilmişse gösterilir.',
 'Inspect port':'Portu incele','RDP desktop':'RDP masaüstü','VNC desktop':'VNC masaüstü',
 'Web landscape':'Web manzarası','Rank discovered HTTP(S) endpoints by web server family, recorded technologies, scheme and edge identity — not screenshots.':'Keşfedilen HTTP(S) uç noktalarını ekran görüntüsü yerine web sunucu ailesi, kayıtlı teknolojiler, şema ve kenar kimliğine göre sıralayın.',
 'Discover web endpoints':'Web uç noktalarını keşfet','Web landscape summary':'Web manzarası özeti','Web endpoints':'Web uç noktaları','Unique hosts':'Benzersiz hedefler','Server families':'Sunucu aileleri','Recorded technologies':'Kayıtlı teknolojiler','HTTPS share':'HTTPS payı','Auth challenges':'Kimlik doğrulama yanıtları','Unclassified servers':'Sınıflandırılmamış sunucular',
 'Web landscape sections':'Web manzarası bölümleri','Overview':'Genel bakış','Servers':'Sunucular','Technologies':'Teknolojiler','Endpoints':'Uç noktalar',
 'Web server families':'Web sunucu aileleri','Counts are derived from product, technology and evidence text on each verified HTTP(S) endpoint.':'Sayımlar her doğrulanmış HTTP(S) uç noktasındaki ürün, teknoloji ve kanıt metninden türetilir.',
 'Technology ranking':'Teknoloji sıralaması','Each technology counts once per endpoint; products and edge names can also appear.':'Her teknoloji uç noktası başına bir kez sayılır; ürün ve kenar adları da görünebilir.',
 'Scheme mix':'Şema dağılımı','HTTP versus HTTPS among discovered web URLs.':'Keşfedilen web URL’lerinde HTTP ve HTTPS dağılımı.',
 'Edge / CDN / WAF':'Kenar / CDN / WAF','Advertised edge identities from fingerprint records.':'Parmak izi kayıtlarından bildirilen kenar kimlikleri.',
 'TCP ports serving HTTP(S)':'HTTP(S) sunan TCP portları','Most frequent ports among verified web endpoints.':'Doğrulanmış web uç noktalarında en sık görülen portlar.',
 'Ranked web server families':'Sıralı web sunucu aileleri','Share of verified web endpoints attributed to each server family.':'Her sunucu ailesine atfedilen doğrulanmış web uç noktası payı.',
 'Ranked technologies':'Sıralı teknolojiler','Share of endpoints advertising each technology or product label.':'Her teknoloji veya ürün etiketini bildiren uç nokta payı.',
 'Web endpoint register':'Web uç nokta kaydı','Filterable inventory of discovered HTTP(S) interfaces. Open Screenshots for captured images.':'Keşfedilen HTTP(S) arayüzlerinin filtrelenebilir envanteri. Kayıtlı görüntüler için Ekran Görüntüleri’ni açın.',
 'No web responses discovered yet':'Henüz web yanıtı yok','Run a new scan to identify HTTP(S) services. Screenshots live under Screenshots; this page ranks server and technology evidence.':'HTTP(S) servislerini bulmak için yeni tarama başlatın. Ekran görüntüleri Ekran Görüntüleri’ndedir; bu sayfa sunucu ve teknoloji kanıtını sıralar.',
 'No matching web endpoints':'Eşleşen web uç noktası yok','Clear the focus filter or adjust search to see more endpoints.':'Daha fazla uç nokta görmek için odak filtresini temizleyin veya aramayı değiştirin.',
 'Clear web focus':'Web odağını temizle','Focus:':'Odak:','server':'sunucu','technology':'teknoloji','scheme':'şema','edge':'kenar','port':'port',
 'Family':'Aile','Endpoints':'Uç noktaları','Share':'Pay','Hosts':'Hedefler','Technology':'Teknoloji','Server':'Sunucu','Scheme':'Şema','Status':'Durum','Open screenshots':'Ekran görüntülerini aç',
 'Unclassified':'Sınıflandırılmamış','unknown':'bilinmiyor','Showing the most frequent':'En sık görülenler gösteriliyor',
 'Server family attributions use recorded product and technology evidence; they are not a guaranteed inventory of installed software.':'Sunucu ailesi atıfları kayıtlı ürün ve teknoloji kanıtına dayanır; kurulu yazılımın kesin envanteri değildir.',
 'Interface captures belong on Screenshots. This view ranks how discovered web applications present themselves.':'Arayüz görüntüleri Ekran Görüntüleri’ndedir. Bu görünüm keşfedilen web uygulamalarının nasıl göründüğünü sıralar.'
});
Object.assign(trText,{'SMB scan':'SMB taraması','SMB Scan':'SMB taraması','SMB scans':'SMB taramaları','SMB evidence':'SMB kanıtı','Analyse SMB shares with guest, password or NT hash authentication and retain selected evidence locally.':'SMB paylaşımlarını guest, parola veya NT hash kimlik doğrulamasıyla analiz edin ve seçilen kanıtları yerel olarak saklayın.'});
const pageNames={'network-scan':'Network scan','smb-scan':'SMB scan','active-directory':'Active Directory scan',assurance:'Control and assurance',operations:'Operations center',analysis:'Analysis',icons:'Technology icon catalog',about:'About Cumo',overview:'Overview',assets:'Assets',findings:'Findings & exposure','web-security':'Web security','web-scan':'Web scan',nvd:'NVD catalog',accounts:'Accounts',tasks:'Scan tasks',network:'Network map','remote-desktop':'Remote desktop',screenshots:'Screenshots',web:'Web landscape',rules:'Exposure rules',reports:'Reports',activity:'Activity log',capabilities:'Capabilities',services:'Connected services',settings:'Settings'};
const navigation=[['network-scan','tasks','Network scan'],['smb-scan','assets','SMB scan'],['active-directory','shield','Active Directory scan'],['overview','overview','Overview'],['analysis','analysis','Analysis'],['operations','tasks','Operations center'],['assurance','shield','Control and assurance'],['tasks','tasks','Scan tasks'],['network','network','Network map'],['assets','assets','Assets'],['web','globe','Web landscape'],['screenshots','screenshots','Screenshots'],['remote-desktop','screenshots','Remote desktop'],null,['findings','shield','Findings & exposure'],['web-security','globe','Web security'],['web-scan','globe','Web scan'],['accounts','shield','Accounts'],['reports','reports','Reports'],['activity','activity','Activity log'],null,['rules','rules','Exposure rules'],['nvd','download','NVD catalog'],['icons','layers','Technology icon catalog'],['capabilities','layers','Capabilities'],['services','globe','Connected services']];
// Frequency-ranked port numbers are a frozen snapshot, not a runtime Nmap dependency.
// See docs/SCAN-PROFILES.md for provenance. UDP discovery is always an explicit opt-in
// and is never merged into a TCP port profile.
const presets={Default:'1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3006,3011,3017,3030-3031,3052,3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5985-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389',All:'1-65535',Minimal:'21,22,80,443,445,3306,3389,8080',Web:'80,443,8000,8080,8081,8443,8888',Database:'1433,1521,3306,5432,6379,9200,27017',Enterprise:'21,22,23,25,53,80,110,135,139,143,389,443,445,465,587,636,1433,1521,1883,2375,3306,3389,5432,5900,6379,8080,8443,9200,27017'};
Object.assign(presets,{
 'Active Directory':'53,88,135,139,389,445,464,593,636,3268,3269,5722,9389',
 'Windows Infrastructure':'88,135,139,389,445,464,593,636,1433,2382,2383,3268,3269,3389,5985,5986,9389,47001',
 'Remote Management':'22,23,135,139,445,3389,5900-5909,5985,5986,10000,16992,16993,47001',
 'Storage and RPC':'111,139,445,548,873,2049,3260,20048',
 'Virtualization':'443,902,903,5900-5909,8006,8007,8080,8443,16509,16514',
 'Containers and APIs':'443,2375,2376,2377,4243,6443,8001,8080,8443,9000,9090,10250,10255',
 'Mail and DNS':'25,53,110,143,465,587,853,993,995,4190',
 'Data and Queues':'1433,1521,1883,2181,2379,2380,3306,4222,5432,5671,5672,6379,8883,9042,9092,9200,9300,11211,15672,27017,28015',
 'Observability':'443,3000,4317,4318,5601,8086,8200,9090,9100,9115,9200,9300,9411,14250,16686',
 'Extended Web':'80,81,443,444,591,8000-8009,8080-8089,8443,8888,9000,9001,9443,10443'
});
const portProfileDescriptions={
 Default:'1,000 frequent TCP ports. UDP discovery is an explicit opt-in and is not part of this profile.',
 All:'Every TCP port; review duration and target count before starting.',
 Minimal:'Common web, SSH, SMB, database and RDP endpoints.',Web:'Common web interfaces and alternate HTTP(S) ports.',Database:'Common database listeners.',Enterprise:'Common enterprise application and administration listeners.',
 'Active Directory':'DNS, Kerberos, RPC, LDAP/LDAPS, global catalog, SMB, password change, DFS and AD Web Services.',
 'Windows Infrastructure':'Directory, RPC, SMB, RDP, WinRM, SQL Server and Windows administration listeners.',
 'Remote Management':'SSH, Telnet, RPC, SMB, RDP, VNC, WinRM, Webmin and management interfaces.',
 'Storage and RPC':'RPC, SMB, AFP, rsync, NFS, iSCSI and an explicit mount-daemon port.',
 Virtualization:'Hypervisor consoles, VNC, Proxmox and libvirt listeners.',
 'Containers and APIs':'Docker, Kubernetes API/kubelet and common administrative APIs.',
 'Mail and DNS':'SMTP, POP3, IMAP, submission, DNS over TCP/TLS and ManageSieve.',
 'Data and Queues':'Relational, document, cache, coordination and messaging listeners.',
 Observability:'Metrics, tracing, logging, telemetry collectors and dashboard listeners.',
 'Extended Web':'Extended HTTP(S) consoles and common alternate web ranges.'
};
Object.assign(trText,{
 'Every TCP port; review duration and target count before starting.':'Tüm TCP portları; başlamadan süreyi ve hedef sayısını gözden geçirin.',
 'Common web, SSH, SMB, database and RDP endpoints.':'Yaygın web, SSH, SMB, veritabanı ve RDP uç noktaları.',
 'Common web interfaces and alternate HTTP(S) ports.':'Yaygın web arayüzleri ve alternatif HTTP(S) portları.',
 'Common database listeners.':'Yaygın veritabanı dinleyicileri.',
 'Common enterprise application and administration listeners.':'Yaygın kurumsal uygulama ve yönetim dinleyicileri.',
 'DNS, Kerberos, RPC, LDAP/LDAPS, global catalog, SMB, password change, DFS and AD Web Services.':'DNS, Kerberos, RPC, LDAP/LDAPS, global katalog, SMB, parola değiştirme, DFS ve AD Web Services.',
 'Directory, RPC, SMB, RDP, WinRM, SQL Server and Windows administration listeners.':'Dizin, RPC, SMB, RDP, WinRM, SQL Server ve Windows yönetim dinleyicileri.',
 'SSH, Telnet, RPC, SMB, RDP, VNC, WinRM, Webmin and management interfaces.':'SSH, Telnet, RPC, SMB, RDP, VNC, WinRM, Webmin ve yönetim arayüzleri.',
 'RPC, SMB, AFP, rsync, NFS, iSCSI and an explicit mount-daemon port.':'RPC, SMB, AFP, rsync, NFS, iSCSI ve açıkça seçilen mount-daemon portu.',
 'Hypervisor consoles, VNC, Proxmox and libvirt listeners.':'Hipervizör konsolları, VNC, Proxmox ve libvirt dinleyicileri.',
 'Docker, Kubernetes API/kubelet and common administrative APIs.':'Docker, Kubernetes API/kubelet ve yaygın yönetim API’leri.',
 'SMTP, POP3, IMAP, submission, DNS over TCP/TLS and ManageSieve.':'SMTP, POP3, IMAP, submission, TCP/TLS üzerinden DNS ve ManageSieve.',
 'Relational, document, cache, coordination and messaging listeners.':'İlişkisel veritabanı, belge, önbellek, koordinasyon ve mesajlaşma dinleyicileri.',
 'Metrics, tracing, logging, telemetry collectors and dashboard listeners.':'Metrik, izleme, log, telemetri toplayıcıları ve pano dinleyicileri.',
 'Extended HTTP(S) consoles and common alternate web ranges.':'Genişletilmiş HTTP(S) konsolları ve yaygın alternatif web aralıkları.'
});

function scanPortsWithAd(ports){const selected=String(ports).split(/[,\s]+/).filter(Boolean);for(const needed of [88,389,445,636,3268,3269]){if(!selected.some(part=>{const range=part.split('-').map(Number);return needed>=range[0]&&needed<=(range[1]||range[0]);}))selected.push(String(needed));}return selected.join(',');}
function scanPortNumbers(expression){
  const ports=new Set();
  for(const part of String(expression).trim().split(/[,\s]+/).filter(Boolean)){
    if(!/^\d+(?:-\d+)?$/.test(part))return null;
    const [start,finish]=part.split('-').map(Number),end=finish??start;
    if(start<1||end>65535||start>end)return null;
    for(let port=start;port<=end;port++)ports.add(port);
  }
  return ports;
}
function updateScanProfileDescription(form){
  const name=form.dataset.portProfile;
  const description=name?tr(portProfileDescriptions[name]):tr('Custom port selection');
  const note=tr('Service identity requires a validated protocol response. Existing UDP selections are preserved when changing TCP profiles.');
  document.getElementById('scan-port-profile-description').textContent=description+' '+note;
  form.querySelectorAll('.preset').forEach(button=>{const active=button.dataset.preset===name;button.classList.toggle('active',active);button.setAttribute('aria-pressed',String(active));});
}
function applyScanPortProfile(name){
  const form=document.getElementById('scan-form');if(!form||!presets[name])return;
  form.elements.ports.value=form.elements.ad_discovery?.checked?scanPortsWithAd(presets[name]):presets[name];
  form.dataset.portProfile=name;
  form.elements.advanced_tcp.checked=true;
  // UDP discovery is an explicit opt-in: a TCP port profile never toggles the
  // UDP checkbox or rewrites the UDP port list.
  updateScanProfileDescription(form);
  form.dispatchEvent(new Event('input',{bubbles:true}));
}

Object.assign(trText,{
 "Select another discovery method before disabling the last active method.":"Son etkin yöntemi kapatmadan önce başka bir keşif yöntemi seçin.",
 "1,000 frequent TCP ports. UDP discovery is an explicit opt-in and is not part of this profile.": "Sık kullanılan 1.000 TCP portu. UDP keşfi açıkça seçilir ve bu profilin parçası değildir.",
 "Custom port selection": "Özel port seçimi",
 "Service identity requires a validated protocol response. Existing UDP selections are preserved when changing TCP profiles.": "Servis kimliği doğrulanmış bir protokol yanıtı gerektirir. TCP profili değiştirilirken mevcut UDP seçimleri korunur.",
 "Enable the required parent options first.": "Önce gerekli üst seçenekleri etkinleştirin.",
 "Required by a selected option. Clear that option first.": "Seçili bir seçenek için gerekli. Önce ilgili seçimi kaldırın.",
 "Turn off host-liveness filtering before selecting Active Directory assessment.": "Active Directory denetimini seçmeden önce canlılık filtresini kapatın.",
 "Active Directory assessment requires every scoped IP.": "Active Directory denetimi kapsamdaki her IP adresini gerektirir.",
 "Required by Default. Edit the ports or choose another profile to customize TCP discovery.": "Default için gerekli. TCP keşfini özelleştirmek için portları düzenleyin veya başka profil seçin.",
 "Unavailable options show their requirements in the label or tooltip. Selected dependencies remain active.": "Kullanılamayan seçeneklerin gereksinimleri etikette veya ipucunda gösterilir. Seçili bağımlılıklar etkin kalır.",
 "Mandatory service detection": "Zorunlu servis tespiti",
 "HTTP, HTTPS, RDP and VNC identification always runs on selected, reachable TCP endpoints, including nonstandard ports. It cannot be disabled. Scope, exclusions and network policy still apply.": "HTTP, HTTPS, RDP ve VNC tespiti standart dışı portlar dahil seçili, erişilebilir TCP uç noktalarında daima çalışır. Kapatılamaz. Kapsam, hariç tutmalar ve ağ politikası geçerlidir.",
 "Always enabled": "Daima etkin",
 "Turn off factory-default credentials before selecting supplied-account inventory.": "Sağlanan hesap envanterini seçmeden önce fabrika kimlik bilgilerini kapatın.",
 "Selected inventory requires supplied credentials.": "Seçili envanter sağlanan kimlik bilgilerini gerektirir."
});
Object.assign(trText,{'Active Directory scan':'Active Directory taraması','Assess domain controllers, discover directory services and review saved AD reports.':'Etki alanı denetleyicilerini değerlendirin, dizin hizmetlerini keşfedin ve kayıtlı AD raporlarını inceleyin.','Active Directory assessment':'Active Directory denetimi','Windows Infrastructure':'Windows altyapısı','Remote Management':'Uzaktan yönetim','Storage and RPC':'Depolama ve RPC','Virtualization':'Sanallaştırma','Containers and APIs':'Konteynerler ve API’ler','Mail and DNS':'E-posta ve DNS','Data and Queues':'Veri ve kuyruklar','Observability':'Gözlemlenebilirlik','Extended Web':'Genişletilmiş web','Adds read-only AD follow-up after this scan. IP/CIDR targets only, up to 4096 IPs. LDAP/Kerberos/SMB ports are added to the visible list and host-liveness filtering is disabled. No credentials are copied. Results appear in Analysis → Active Directory.':'Bu taramadan sonra salt okunur AD takibi ekler. Yalnızca IP/CIDR hedefleri, en fazla 4096 IP. LDAP/Kerberos/SMB portları görünür listeye eklenir ve canlılık filtresi kapatılır. Kimlik bilgileri kopyalanmaz. Sonuçlar Analiz → Active Directory altında görünür.'});

let state={tasks:[],events:[],settings:{timeout_ms:600,workers:16,theme:'light',language:'en',scan_mode:'pcap',scan_rate_preset:'normal',scan_rate:2000,socket_concurrency:256,random_scan_ip:true,deep_analysis:true},workspace:null,workspaces:[]};
const SCAN_RATE_PRESETS={low:500,normal:2000,high:5000,very_high:10000};
function currentWorkspaceId(){
  // An open tab owns its workspace. localStorage only seeds a new/reloaded tab;
  // another tab changing that preference must not retarget this tab's requests.
  if(state.workspace?.id)return state.workspace.id;
  try{const stored=localStorage.getItem('cumo.workspaceId');if(stored)return stored;}catch{}
  return '';
}
let refreshGeneration=0,refreshSequence=0,refreshInFlight=0;
function invalidateWorkspaceCaches(){
  if(typeof resetSmbReview==='function')resetSmbReview();
  viewFilters.clear();
  comparisonResult=null;comparisonPages={};
  webFocus={kind:'',value:''};
  mapGroupOpen.clear();
  if(typeof selectedFindingKeys!=='undefined')selectedFindingKeys.clear();
  if(typeof findingFocusIndex!=='undefined')findingFocusIndex=-1;
  inspectionDrafts.clear();inspectionContext=null;inspectionHistory=[];
  if(dialog.open)dialog.close();
  webScanTaskUpdatedAt.clear();webScanUpdatedAt=0;
  if(typeof taskStatusScope!=='undefined'){taskStatusScope='all';taskPage=0;}
  if(typeof adData!=='undefined'){adRequestGeneration++;adData=null;adWorkspace='';adLoading=false;adLastRefresh=0;adMessage='';adBusy=false;adReportSelection='';adRerunDraft=null;adHistoryPage=0;adAnalysisFilters=adAnalysisDefaults();adAnalysisPage=0;adCoveragePage=0;}
  if(typeof detectionData!=='undefined'){detectionRequestGeneration++;detectionData=null;detectionWorkspace='';detectionLoading=false;detectionMessage='';detectionCatalog=null;detectionNextOffset=0;detectionPackageEndpoint='';}
  if(typeof surfacePreview!=='undefined'){surfacePreview=null;surfacePreviewInput='';surfaceError='';surfaceSelected='';surfacePage=0;surfaceDomain='all';surfaceRange='';surfaceProtocol='all';surfaceVerification='all';}
  if(typeof resetWebScanView==='function')resetWebScanView();

  if(typeof opsData!=='undefined'){opsData=null;opsLastLoad=0;opsError='';if(typeof opsLoading!=='undefined')opsLoading=false;if(typeof opsPendingForce!=='undefined')opsPendingForce=false;}
  if(typeof opsRemediationSelection!=='undefined'){opsRemediationSelection='';opsRemediationPage=0;}
  if(typeof assuranceData!=='undefined'){assuranceData=null;assuranceLast=0;assuranceError='';if(typeof assuranceLoading!=='undefined')assuranceLoading=false;if(typeof assurancePendingForce!=='undefined')assurancePendingForce=false;if(typeof assuranceCoverage!=='undefined'){assuranceCoverage=null;assuranceCoverageQuery={task:'',host:'',port:'',protocol:'tcp',offset:0};}}
}
function adoptWorkspace(id){
  if(!id)return;
  if(typeof webRecorderReset==='function')webRecorderReset();
  try{localStorage.setItem('cumo.workspaceId',id);}catch{}
  refreshGeneration+=1;
  const workspace=state.workspaces?.find(workspace=>workspace.id===id)||{id};
  state={tasks:[],events:[],settings:state.settings,workspace,workspaces:state.workspaces};
  initialLoad=true;
  taskFilter='all';
  invalidateWorkspaceCaches();
  restoreViewFilters();
  updateWorkspaceChrome();
  updateRunningTaskCount();
  content.innerHTML=`<p class="muted" role="status">${tr('Loading workspace…')}</p>`;
}
let tableColumnPreferences={};const openColumnSettings=new Set();
function columnPlan(key,length){
  const raw=tableColumnPreferences[key]||{},optional=Array.from({length:Math.max(0,length-2)},(_,i)=>i+1);
  const order=Array.isArray(raw.order)?raw.order.filter((n,i,a)=>optional.includes(n)&&a.indexOf(n)===i):[];
  // The affected endpoint is the one column that makes a register row actionable,
  // so it stays visible by default; triage state and owner are opt-in.
  const hidden=Array.isArray(raw.hidden)?raw.hidden.filter(n=>optional.includes(n)):key==='finding-register'?[5,6]:key==='asset-register'?[4,5,6]:[];
  return {order:[0,...order,...optional.filter(n=>!order.includes(n)),length-1],hidden};
}
function columnSettings(headers,key){const plan=columnPlan(key,headers.length);return `<details class="column-settings" data-columns="${key}" ${openColumnSettings.has(key)?'open':''}><summary>${icon('layers')}${tr('Columns')}</summary><fieldset><legend>${tr('Visible columns and order')}</legend>${plan.order.filter(i=>i>0&&i<headers.length-1).map((i,index)=>`<div><label><input id="column-${key}-${i}" type="checkbox" data-column-key="${key}" data-column-index="${i}" ${plan.hidden.includes(i)?'':'checked'}>${esc(tr(headers[i]))}</label><span>${button('column-move',tr('Move earlier'),'arrow',false,`data-key="${key}" data-index="${i}" data-direction="-1" ${index===0?'disabled':''}`)}${button('column-move',tr('Move later'),'arrow',false,`data-key="${key}" data-index="${i}" data-direction="1" ${index===headers.length-3?'disabled':''}`)}</span></div>`).join('')}${button('columns-reset',tr('Reset columns'),'refresh',false,`data-key="${key}"`)}</fieldset></details>`;}
function saveTableColumns(){try{localStorage.setItem('cumo.tableColumns',JSON.stringify(tableColumnPreferences));}catch{toast('Could not save this browser preference');}}
// Column order/hide is applied on every render and every toggle. Re-appending
// every cell of every row was O(rows × cols²) DOM work that also moved nodes even
// when nothing changed, so skip the whole table when the applied plan matches.
function applyTableColumns(root){
  for(const table of root.querySelectorAll('table[data-column-key]')){
    const key=table.dataset.columnKey,plan=columnPlan(key,table.querySelectorAll('thead th').length);
    const signature=JSON.stringify([plan.order,plan.hidden]);
    if(table.__cumoColumnSignature===signature)continue;
    for(const row of table.querySelectorAll('tr')){
      const cells=Array.from(row.children);
      const current=cells.map(cell=>Number(cell.dataset.columnIndex));
      const orderMatches=current.length===plan.order.length&&plan.order.every((index,position)=>current[position]===index);
      for(const index of plan.order){
        const cell=cells.find(c=>Number(c.dataset.columnIndex)===index);
        if(cell)cell.hidden=plan.hidden.includes(index);
      }
      if(orderMatches)continue;
      for(const index of plan.order){
        const cell=cells.find(c=>Number(c.dataset.columnIndex)===index);
        if(cell)row.append(cell);
      }
    }
    table.__cumoColumnSignature=signature;
  }
}
function currentProfileField(host,field){
  const profiles=assetProfilesFor(host);
  return profiles.length===1?profiles[0][field]||tr('Unassigned'):tr(profiles.length>1?'Ambiguous profile mapping':!opsData?'Loading context…':'Not recorded');
}
// Findings render hundreds of rows; scanning the operations profile list per row
// turned every render into an O(rows × profiles) pass. Build the host index once
// per data change and reuse it. Multiple owners must stay "ambiguous", so the
// index keeps the full match list rather than the first hit.
let assetProfileIndex=null;
function buildAssetProfileIndex(){
  const index=new Map();
  for(const profile of opsData?.operations?.assets||[]){
    for(const alias of profile.aliases||[]){
      if(!index.has(alias))index.set(alias,[]);
      index.get(alias).push(profile);
    }
  }
  return index;
}
function assetProfilesFor(host){
  const profiles=opsData?.operations?.assets||null;
  if(!profiles)return [];
  if(!assetProfileIndex||assetProfileIndex.source!==profiles){
    assetProfileIndex={source:profiles,index:buildAssetProfileIndex()};
  }
  return assetProfileIndex.index.get(host)||[];
}
// Same reasoning as the profile index: a case lookup per rendered finding row is
// O(rows × cases). Key by task+finding, which is exactly the lookup contract.
let caseIndex=null;
function findingCaseFor(taskId,id){
  const cases=opsData?.cases||null;
  if(!cases)return undefined;
  if(!caseIndex||caseIndex.source!==cases){
    const index=new Map();
    for(const item of cases)index.set(`${item.task_id}\u0000${item.finding_id}`,item);
    caseIndex={source:cases,index};
  }
  return caseIndex.index.get(`${taskId}\u0000${id}`);
}

let pendingFindingSeverity=null;
function priorityDistribution(){
  const ranks=['critical','high','medium','low','info'],rows=findings().filter(f=>f.status==='open'&&matches(f.title,f.host,f.taskName,f.rule_id));
  const counts=ranks.map(severity=>({severity,count:rows.filter(f=>f.severity===severity).length}));
  const action=row=>`data-action="priority-filter" data-severity="${row.severity}" aria-label="${attr(tr(row.severity)+': '+row.count)}"`;
  return `<section class="priority-distribution" aria-label="${attr(tr('Open finding distribution'))}"><div class="priority-scale" ${rows.length?'':'hidden'}>${counts.filter(row=>row.count).map(row=>`<button class="${row.severity}" style="flex-grow:${row.count}" ${action(row)}>${row.count}</button>`).join('')}</div><div class="priority-legend">${counts.map(row=>`<button ${action(row)} ${page==='findings'&&severityFilter===row.severity?'aria-pressed="true"':'aria-pressed="false"'}><i class="${row.severity}" aria-hidden="true"></i>${tr(row.severity)}<strong class="mono">${row.count}</strong></button>`).join('')}</div>${!rows.length?`<p>${tr('No open findings in this scope.')}</p>`:''}</section>`;
}

function currentOwner(host){return currentProfileField(host,'owner');}
function assetIdentity(task,asset){
  const profiles=assetProfilesFor(asset.host);
  const profile=profiles.length===1?profiles[0]:null;
  const products=Array.from(new Set(asset.services.map(s=>[s.fingerprint?.vendor,s.fingerprint?.product,s.fingerprint?.version].filter(Boolean).join(' ')).filter(Boolean)));
  const unknown=tr('Not recorded'),context=!opsData?tr(opsError?'Context unavailable':'Loading context…'):profiles.length>1?tr('Ambiguous profile mapping'):unknown;
  const osConf=assetOsConfidence(asset);
  const facts=[['Recorded product',products.join(' · ')||unknown],['Owner',profile?.owner||context],['Environment',profile?tr(profile.environment||'unknown'):context],['Source observation',date(task.finished_at||task.created_at)],['Open findings',task.findings.filter(f=>f.host===asset.host&&f.status==='open').length]];
  return `<section id="asset-identity" class="asset-identity" aria-label="${attr(tr('Asset identity'))}"><div class="identity-title">${assetIdentityIcon(asset)}<strong>${esc(profile?.name||asset.host)}</strong><span>${tr('Current profile context · evidence from the selected scan')}</span>${osConf?osConfidenceChip(osConf):''}</div><dl>${facts.map(([key,value])=>`<div><dt>${tr(key)}</dt><dd class="${key==='Source observation'||key==='Open findings'?'mono':''}">${esc(String(value))}</dd></div>`).join('')}</dl></section>`;
}
function updateAssetIdentity(){const node=document.getElementById('asset-identity');if(!node||!inspectionContext||inspectionContext.kind!=='asset')return;const task=state.tasks.find(t=>t.id===inspectionContext.taskId),asset=task?.assets.find(a=>a.host===inspectionContext.host);if(asset)node.outerHTML=assetIdentity(task,asset);}

// Shared navigation, inspection and presentation controls use existing workspace records.
let navGroupOpen={},visualDensity='comfortable';
const mapGroupOpen=new Map();
let inspectionContext=null,inspectionHistory=[],openingInspection=false,inspectionNavigating=false;
const inspectionDrafts=new Map();
function restoreVisualPreferences(){
  try{navGroupOpen=JSON.parse(localStorage.getItem('cumo.navigationGroups')||'{}')||{};if(typeof navGroupOpen!=='object'||Array.isArray(navGroupOpen))navGroupOpen={};visualDensity=localStorage.getItem('cumo.density')==='compact'?'compact':'comfortable';}catch{navGroupOpen={};}
  try{tableColumnPreferences=JSON.parse(localStorage.getItem('cumo.tableColumns')||'{}')||{};if(typeof tableColumnPreferences!=='object'||Array.isArray(tableColumnPreferences))tableColumnPreferences={};}catch{tableColumnPreferences={};}
  applyDensity();
}
function applyDensity(){
  document.body.dataset.density=visualDensity;
  const control=document.getElementById('density-control');if(!control)return;
  control.setAttribute('aria-pressed',String(visualDensity==='compact'));
  control.setAttribute('aria-label',tr('Compact tables'));control.title=tr('Compact tables');
  control.innerHTML=icon('layers')+`<span>${tr(visualDensity==='compact'?'Compact':'Comfortable')}</span>`;
}
// Every way to start a scan sits in Workspace next to its results, so the four
// scan types share one place. Analysis owns the assessment views, including Web
// security and Web landscape, which used to be separate top-level pages.
const NAV_GROUPS=[['workspace','Workspace',['overview','findings','tasks','network-scan','web-scan','smb-scan','active-directory','assets']],['investigate','Investigate',['analysis','network','remote-desktop','screenshots','accounts']],['operate','Operate',['operations','assurance','reports','activity']],['reference','Reference',['rules','nvd','icons','capabilities','services']]];
// Pages that only render as an Analysis tab still report Analysis as their section.
const ANALYSIS_ONLY_PAGES=['web-security','web'];
// Short navigation labels; the full page name stays in breadcrumbs and headings.
// Every short label is a substring of the full page name so the accessible
// name still contains the visible text (WCAG 2.5.3 Label in Name).
const NAV_LABELS={findings:'Findings',operations:'Operations',assurance:'Assurance','web-security':'Web security',capabilities:'Capabilities',icons:'Icon catalog','smb-scan':'SMB scan'};
function navLabel(id,fallback){return tr(NAV_LABELS[id]||fallback);}
function pageSection(){
  if(ANALYSIS_ONLY_PAGES.includes(page))return tr('Analysis');
  const group=NAV_GROUPS.find(([, ,pages])=>pages.includes(page));
  return tr(group?group[1]:'Workspace');
}
function renderNavigation(){
  const groups=NAV_GROUPS;
  const link=id=>{const item=navigation.find(n=>n?.[0]===id);return `<a class="nav-item ${page===id?'active':''}" href="#${id}" ${page===id?'aria-current="page"':''} title="${attr(tr(item[2]))}" aria-label="${attr(tr(item[2]))}">${icon("cumo-"+id)}<span class="nav-label">${esc(navLabel(id,item[2]))}</span>${id==='tasks'?runningTaskBadge():id==='assets'?`<span class="nav-count">${new Set(state.tasks.flatMap(t=>t.assets.map(a=>a.host))).size}</span>`:id==='findings'?`<span class="nav-count">${state.tasks.reduce((n,t)=>n+t.findings.filter(f=>f.status==='open').length,0)}</span>`:id==='web-security'?`<span class="nav-count">${webSecurityEntries(state.tasks).filter(finding=>finding.status==='open').length}</span>`:''}</a>`;};
  return groups.map(([id,label,pages],index)=>index===0?`<div class="nav-daily">${pages.map(link).join('')}</div>`:`<details class="nav-group" data-group="${id}" ${(sidebarCollapsed&&matchMedia('(min-width: 761px)').matches)||pages.includes(page)||navGroupOpen[id]===true?'open':''}><summary>${tr(label)}${icon('arrow')}</summary><div class="nav-group-links">${pages.map(link).join('')}</div></details>`).join('');
}
function updateNavigationLinks(){
  const nav=document.getElementById('navigation');
  const focused=document.activeElement;
  const hadFocus=nav.contains(focused);
  const href=hadFocus?focused.getAttribute('href'):null;
  const group=hadFocus?focused.closest('.nav-group')?.dataset.group:null;
  nav.innerHTML=renderNavigation();
  if(!hadFocus)return;
  const link=href&&Array.from(nav.querySelectorAll('a[href]')).find(item=>item.getAttribute('href')===href&&item.getClientRects().length);
  const summary=group&&nav.querySelector(`[data-group="${group}"] summary`);
  (link||summary||nav.querySelector('a[href]'))?.focus({preventScroll:true});
}
function attentionPanel(){
  const live=selectedTasks().filter(t=>['running','paused','queued','failed'].includes(t.status)&&matches(t.name,t.targets)).slice(0,3);
  const overdue=(opsData?.cases||[]).filter(c=>!['resolved','accepted','false_positive','not_applicable'].includes(c.state)&&(c.sla?.deadline||c.due_at)>0&&(c.sla?.deadline||c.due_at)<Date.now()/1000&&(taskFilter==='all'||c.task_id===taskFilter)&&matches(c.title,c.host)).slice().sort((a,b)=>(a.sla?.deadline||a.due_at)-(b.sla?.deadline||b.due_at));
  return `<section class="attention-strip" aria-label="${attr(tr('Needs attention'))}"><div><span class="section-index">${tr('CURRENT WORK')}</span><h2>${tr('Needs attention')}</h2></div><div class="attention-items">${live.map(t=>`<button class="attention-item" data-action="task-detail" data-id="${attr(t.id)}">${badge(t.status)}<strong>${esc(t.name)}</strong><small class="mono">${t.checked||0} / ${t.total||0} ${tr('probes')}</small></button>`).join('')}${overdue.slice(0,2).map(c=>`<button class="attention-item overdue" data-action="overview-case" data-key="${attr(c.key)}"><span>${tr('Overdue')}</span><strong>${esc(c.title)}</strong><small class="mono">${esc(c.host)} · ${date(c.sla?.deadline||c.due_at)}</small></button>`).join('')}${!opsData?`<div class="attention-placeholder" role="status">${tr(opsError?'Work queue could not be loaded':'Loading work queue…')}${opsError?button('overview-work-refresh','Retry','refresh'):''}</div>`:!live.length&&!overdue.length?`<p class="attention-placeholder">${tr('No active scans, failed scans or overdue work in this scope.')} ${button('overview-queue','Review work queue','arrow')}</p>`:''}${overdue.length>2?button('overview-queue','Review work queue','arrow'):''}</div></section>`;
}
function inspectionKey(context){return context?JSON.stringify([context.kind,context.taskId,context.host||context.id]):'';}
function saveInspectionDraft(){
  if(!inspectionContext||!dialog.open)return;
  const form=dialog.querySelector('#asset-form, #finding-form');if(!form)return;
  inspectionDrafts.set(inspectionKey(inspectionContext),Array.from(form.elements).filter(e=>['tags','notes','status'].includes(e.name)).map(e=>[e.name,e.value]));
}
function inspectionRecords(context){
  const selector=context.kind==='asset'?'[data-action="asset-detail"],[data-action="port-detail"]':'[data-action="finding-detail"]';
  const records=new Map();
  for(const node of content.querySelectorAll(selector)){const c={kind:context.kind,taskId:node.dataset.task,...(context.kind==='asset'?{host:node.dataset.host}:{id:node.dataset.id})};if(c.taskId)records.set(inspectionKey(c),c);}
  if(!records.size){for(const row of context.kind==='asset'?assets().filter(a=>matches(a.host,a.taskName,...a.services.map(s=>s.name+':'+s.port))):findings().filter(f=>matches(f.title,f.host,f.taskName,f.rule_id)&&(severityFilter==='all'||f.severity===severityFilter)&&(statusFilter==='all'||f.status===statusFilter))){const c={kind:context.kind,taskId:row.taskId,...(context.kind==='asset'?{host:row.host}:{id:row.id})};records.set(inspectionKey(c),c);}}
  if(!records.has(inspectionKey(context)))records.set(inspectionKey(context),context);
  return Array.from(records.values());
}
function showInspection(context,html){
  saveInspectionDraft();
  const focusedAction=dialog.contains(document.activeElement)?document.activeElement.dataset.action:null;
  const previous=inspectionContext,changed=inspectionKey(previous)!==inspectionKey(context);
  if(previous&&changed&&!inspectionNavigating)inspectionHistory.push(previous);
  if(inspectionHistory.length>30)inspectionHistory.shift();
  const records=inspectionRecords(context),index=records.findIndex(c=>inspectionKey(c)===inspectionKey(context));
  const nav=`<div class="inspection-nav"><div>${inspectionHistory.length?button('inspection-back','Back to evidence','arrow'):''}<span>${tr(context.kind==='asset'?'Asset inspection':'Finding inspection')}</span></div><div class="actions"><span class="mono">${index+1} / ${records.length}</span>${button('inspection-prev','Previous record','arrow',false,index===0?'disabled':'')}${button('inspection-next','Next record','arrow',false,index===records.length-1?'disabled':'')}</div></div>`;
  openingInspection=true;try{showDialog(nav+html);}finally{openingInspection=false;}
  inspectionContext=context;dialog.classList.add('inspection-dialog');if(!opsData&&typeof fetch==='function')refreshOperations();
  const form=dialog.querySelector('#asset-form, #finding-form');
  for(const [name,value] of inspectionDrafts.get(inspectionKey(context))||[]){if(form?.elements.namedItem(name))form.elements.namedItem(name).value=value;}
  if(changed){dialog.scrollTop=0;const title=document.getElementById('dialog-title');title?.setAttribute('tabindex','-1');title?.focus({preventScroll:true});}else if(focusedAction==='port-tab'){dialog.querySelector('.port-tabs [aria-selected=true]')?.focus({preventScroll:true});}else if(focusedAction==='port-detail'){dialog.querySelector('.port-choice.selected')?.focus({preventScroll:true});}
  markInspectedAsset();
}
function openInspection(context){if(context.kind==='asset')assetDetail(context.taskId,context.host,context.port,context.tab||'evidence');else findingDetail(context.taskId,context.id);}
function markInspectedAsset(){
  for(const node of content.querySelectorAll('.topology-host'))node.closest('.topology-record')?.classList.toggle('inspected',Boolean(inspectionContext&&node.dataset.task===inspectionContext.taskId&&node.dataset.host===inspectionContext.host));
}
function enhanceWorkspace(root){
  applyDensity();applyTableColumns(root);
  for(const tablist of root.querySelectorAll('[role=tablist]')){
    if(tablist.classList.contains('web-scan-tabs'))continue;
    const tabs=Array.from(tablist.querySelectorAll('[role=tab]'));if(tabs.length<2)continue;
    const identity=tablist.getAttribute('aria-label')||'Sections';
    const label=document.createElement('label');label.className='mobile-section-picker';label.append(document.createTextNode(tr('Section')));
    const select=document.createElement('select');select.dataset.sectionSelect=identity;select.setAttribute('aria-label',identity);
    tabs.forEach((tab,i)=>{if(!tab.id)tab.id='inspection-tab-'+i;tab.tabIndex=tab.getAttribute('aria-selected')==='true'?0:-1;const option=document.createElement('option');option.value=tab.id;option.textContent=tab.textContent;option.selected=tab.getAttribute('aria-selected')==='true';select.append(option);});
    const active=tabs.find(t=>t.getAttribute('aria-selected')==='true');if(active?.getAttribute('aria-controls'))select.setAttribute('aria-controls',active.getAttribute('aria-controls'));
    label.append(select);tablist.before(label);
  }
  for(const notice of root.querySelectorAll('.notice')){
    const text=notice.querySelector(':scope > span');if(!text||text.textContent.length<190)continue;
    const detail=document.createElement('details'),summary=document.createElement('summary');detail.className='notice-details';summary.textContent=text.textContent.match(/^(.{12,150}?[.!?])(?:\s|$)/)?.[1]||tr('Scope and interpretation');detail.append(summary);text.replaceWith(detail);detail.append(text);
  }
  for(const cell of root.querySelectorAll('.record-table td:last-child')){
    const group=cell.querySelector(':scope > .actions, :scope > .task-row-actions')||cell;
    const actions=Array.from(group.children).filter(el=>el.matches('button[data-action]'));
    if(actions.length<2||group.querySelector('form'))continue;
    const keep=actions.filter((el,index)=>index===0||el.dataset.keepVisible==='1'||['task-pause','task-resume','task-stop'].includes(el.dataset.action));
    const overflow=actions.filter(el=>!keep.includes(el));
    if(!overflow.length)continue;
    const menu=document.createElement('details');menu.className='row-menu';const summary=document.createElement('summary');summary.textContent=tr('More actions');menu.append(summary);
    const items=document.createElement('div');items.className='row-menu-items';overflow.forEach(el=>items.append(el));menu.append(items);group.append(menu);
  }
  for(const wrap of root.querySelectorAll('.table-wrap')){wrap.tabIndex=0;wrap.setAttribute('role','region');wrap.setAttribute('aria-label',tr('Scrollable records'));}
}
document.addEventListener('click',event=>{for(const menu of document.querySelectorAll('.row-menu[open],.analysis-extra-filters[open]'))if(!menu.contains(event.target))menu.open=false;});
function handleWorkspaceAction(element){
  if(typeof smbScanAction==='function'&&smbScanAction(element))return true;
  if(typeof scanLauncherAction==='function'&&scanLauncherAction(element))return true;
  const action=element.dataset.action;
  if(action==='clear-view-filters'){query='';severityFilter='all';statusFilter='all';confidenceFilter='all';taskFilter='all';document.getElementById('global-search').value='';render();return true;}
  if(action==='web-landscape-tab'){if(['overview','servers','technologies','endpoints'].includes(element.dataset.tab)){webLandscapeTab=element.dataset.tab;render();document.getElementById('web-tab-'+webLandscapeTab)?.focus({preventScroll:true});}return true;}
  if(action==='web-focus-server'||action==='web-focus-technology'||action==='web-focus-scheme'||action==='web-focus-edge'||action==='web-focus-port'){webFocus={kind:action.replace('web-focus-',''),value:element.dataset.value||''};webLandscapeTab='endpoints';render();return true;}
  if(action==='web-focus-clear'){webFocus={kind:'',value:''};render();return true;}
  if(action==='go-screenshots'){screenshotKind='web';location.hash='screenshots';return true;}
  if(action==='go-remote-desktop'){location.hash='remote-desktop';return true;}
  if(action==='desktop-gallery'){screenshotKind=element.dataset.kind;screenshotPage=0;screenshotFilter='all';location.hash='screenshots';return true;}
  if(action==='desktop-import'){openRemoteDesktopImport();return true;}
  if(action==='desktop-page'){remoteDesktopPage=Math.max(0,remoteDesktopPage+Number(element.dataset.delta));render();return true;}
  if(action==='screenshots-page'){screenshotPage=Math.max(0,screenshotPage+Number(element.dataset.delta));render();return true;}
  if(action==='screenshots-kind'){if(['web','rdp','vnc'].includes(element.dataset.kind)){screenshotKind=element.dataset.kind;screenshotPage=0;render();document.getElementById('screenshots-tab-'+screenshotKind)?.focus({preventScroll:true});}return true;}
  if(action==='screenshots-filter'){if(['all','ok','error'].includes(element.dataset.filter)){screenshotFilter=element.dataset.filter;screenshotPage=0;render();}return true;}
  if(action==='task-page'){taskPage=Math.max(0,taskPage+Number(element.dataset.delta));render();return true;}
  if(action==='capture-open'){openCapture(element.dataset.task,element.dataset.host,element.dataset.port,element.dataset.url,element.dataset.kind||'web',element.dataset.captureKey||'');return true;}if(action==='capture-scale'){captureViewer.native=!captureViewer.native;renderCaptureViewer();return true;}if(action==='capture-return'&&captureReturn){const saved=captureReturn;captureReturn=null;inspectionHistory=saved.history;for(const [key,value] of saved.drafts)inspectionDrafts.set(key,value);openInspection(saved.context);return true;}
  if(action==='comparison-page'){if(comparisonResult){comparisonPages[element.dataset.key]=Math.max(0,(comparisonPages[element.dataset.key]||0)+Number(element.dataset.delta));const output=document.getElementById('comparison-results');output.innerHTML=comparisonView(comparisonResult);localizeDom(output);}return true;}
  if(action==='scan-step'||action==='scan-step-next'||action==='scan-step-back'){const form=document.getElementById('scan-form'),current=Number(form?.dataset.step||0);setScanStep(action==='scan-step'?Number(element.dataset.step):current+(action==='scan-step-next'?1:-1));return true;}
  if(action==='column-move'||action==='columns-reset'){const key=element.dataset.key,table=content.querySelector(`table[data-column-key="${key}"]`);if(!table)return true;const plan=columnPlan(key,table.querySelectorAll('thead th').length);if(action==='columns-reset')delete tableColumnPreferences[key];else{const index=plan.order.indexOf(Number(element.dataset.index)),next=index+Number(element.dataset.direction);if(next>0&&next<plan.order.length-1)[plan.order[index],plan.order[next]]=[plan.order[next],plan.order[index]];tableColumnPreferences[key]=plan;}saveTableColumns();render();return true;}
  if(action==='priority-filter'){if(page==='findings'){severityFilter=element.dataset.severity;statusFilter='open';render();}else{pendingFindingSeverity=element.dataset.severity;location.hash='findings';}return true;}
  if(action==='density'){visualDensity=visualDensity==='compact'?'comfortable':'compact';try{localStorage.setItem('cumo.density',visualDensity);}catch{}applyDensity();return true;}
  if(action==='overview-case'){opsCaseDialog(element.dataset.key);return true;}
  if(action==='overview-work-refresh'){refreshOperations(true);return true;}
  if(action==='overview-queue'){opsTab='cases';location.hash='operations';return true;}
  if(action==='inspection-back'||action==='inspection-prev'||action==='inspection-next'){
    if(!inspectionContext)return true;const records=inspectionRecords(inspectionContext),index=records.findIndex(c=>inspectionKey(c)===inspectionKey(inspectionContext));
    const next=action==='inspection-back'?inspectionHistory.pop():records[index+(action==='inspection-next'?1:-1)];
    if(next){inspectionNavigating=true;try{openInspection(next);}finally{inspectionNavigating=false;}}return true;
  }
  return false;
}
document.addEventListener('keydown',event=>{
  if(event.key==='Escape'){const menu=event.target.closest?.('.row-menu[open],.analysis-extra-filters[open]');if(menu){event.preventDefault();event.stopPropagation();menu.open=false;menu.querySelector('summary').focus();}}
  if(!event.target.matches?.('.port-tabs [role=tab]')||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
  const tabs=Array.from(event.target.closest('[role=tablist]').querySelectorAll('[role=tab]'));let index=tabs.indexOf(event.target);index=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;
  event.preventDefault();const id=tabs[index].id;tabs[index].click();document.getElementById(id)?.focus();
});

let page=location.hash==='#ad'?'active-directory':pageNames[location.hash.slice(1)]?location.hash.slice(1):'overview';
let renderedLanguage='en';
const viewFilters=new Map();
function rememberViewFilters(){viewFilters.set(JSON.stringify([currentWorkspaceId(),page]),{query,severityFilter,statusFilter,confidenceFilter});}
function restoreViewFilters(){const saved=viewFilters.get(JSON.stringify([currentWorkspaceId(),page]));query=saved?.query||'';severityFilter=saved?.severityFilter||'all';statusFilter=saved?.statusFilter||'all';confidenceFilter=saved?.confidenceFilter||'all';document.getElementById('global-search').value=query;}
let query='';let taskFilter='all';let severityFilter='all';let statusFilter='all';let confidenceFilter='all';let protocolFilter='';let busy=false;let disconnected=false;let initialLoad=true;let toastTimer;
function findingConfidenceBucket(finding){
  const confidence=finding.confidence||'';
  if(['product_version_platform_conflict','version_match_distro_ambiguous','product_and_version_vendor_unverified','vendor_version_hash_conflict'].includes(confidence))return 'demoted';
  if(['product_and_version_match','product_and_version_and_platform_hint','vendor_version_match','vendor_version_hash_confirmed','observed','verified','template_match'].includes(confidence))return 'high';
  if(finding.vulnerability_id)return 'high';
  return confidence?'high':'other';
}
function relatedFindings(task,finding){
  return (task?.findings||[]).filter(other=>other.id!==finding.id&&other.host===finding.host&&other.port===finding.port&&(finding.vulnerability_id?other.vulnerability_id===finding.vulnerability_id:true)).slice(0,12);
}

function findingVisualKind(finding){
  const rule=finding.rule_id||'';
  if(rule.startsWith('tls-'))return 'tls';
  if(finding.finding_type==='vendor_version_candidate')return 'vendor';
  if(finding.finding_type==='nuclei_template_match')return 'nuclei';
  if(finding.finding_type==='osv_package_candidate')return 'osv';
  if(finding.vulnerability_id&&findingConfidenceBucket(finding)==='demoted')return 'demoted';
  if(finding.vulnerability_id)return 'nvd';
  return 'exposure';
}
function findingTypeBadge(finding){
  const kind=findingVisualKind(finding);
  const labels={exposure:'Exposure',nvd:'NVD candidate',demoted:'Demoted candidate',vendor:'Vendor catalog',nuclei:'Nuclei match',tls:'TLS certificate',osv:'OSV package'};
  const icons={exposure:'shield',nvd:'search',demoted:'findings',vendor:'layers',nuclei:'globe',tls:'shield',osv:'search'};
  return `<span class="finding-type finding-type-${kind}">${icon(icons[kind]||'info')}<span>${esc(tr(labels[kind]||kind))}</span></span>`;
}
function confidenceMeter(finding){
  const bucket=findingConfidenceBucket(finding);
  const confidence=finding.confidence||'';
  let active='observed';
  if(bucket==='demoted')active='demoted';
  else if(['product_and_version_match','product_and_version_and_platform_hint','vendor_version_match','vendor_version_hash_confirmed'].includes(confidence)||finding.vulnerability_id)active='version';
  else if(['observed','verified','template_match'].includes(confidence)||!finding.vulnerability_id)active='observed';
  const steps=[['observed',tr('Observed')],['version',tr('Version match')],['demoted',tr('Demoted')]];
  return `<div class="confidence-meter" data-active="${active}" title="${attr((finding.confidence||tr('No confidence recorded')))}" aria-label="${attr(tr('Confidence')+': '+(finding.confidence||tr('Not recorded')))}">${steps.map(([id,label])=>`<span class="confidence-step ${id===active?'active':''} ${bucket==='demoted'&&id==='demoted'?'demoted':''}"><i aria-hidden="true"></i>${esc(label)}</span>`).join('')}</div>`;
}
function serviceCertificate(task,host,port){
  const asset=task?.assets?.find(a=>a.host===host);
  const service=asset?.services?.find(s=>Number(s.port)===Number(port));
  return service?.fingerprint?.certificate||null;
}
function tlsCertCard(task,finding){
  const cert=serviceCertificate(task,finding.host,finding.port);
  if(!cert||cert.not_after==null)return '';
  const now=Math.floor(Date.now()/1000);
  const days=Math.floor((Number(cert.not_after)-now)/86400);
  const tone=days<0?'expired':days<=30?'expiring':'valid';
  const pct=days<0?100:Math.max(4,Math.min(100,Math.round((30-Math.min(days,30))/30*100)));
  const match=cert.name_match===true?'Matches':cert.name_match===false?'Mismatch':'Not recorded';
  return `<section class="tls-cert-card ${tone}" aria-label="${attr(tr('TLS certificate'))}"><div class="tls-cert-head"><strong>${esc(tr('TLS certificate'))}</strong><span class="badge ${tone==='expired'||tone==='expiring'?'high':'outline'}">${esc(tr(tone==='expired'?'Expired':tone==='expiring'?'Expiring':'Valid'))}</span></div><div class="tls-cert-bar" role="presentation"><i style="width:${pct}%"></i></div><dl><div><dt>${tr('Days remaining')}</dt><dd class="mono">${days}</dd></div><div><dt>${tr('Name match')}</dt><dd>${esc(tr(match))}</dd></div><div><dt>${tr('Subject')}</dt><dd>${esc(cert.subject||tr('Not recorded'))}</dd></div></dl></section>`;
}
function osConfidenceChip(value){
  if(!value)return `<span class="os-chip os-unknown">${esc(tr('Not recorded'))}</span>`;
  const tone=value==='conflicting'?'conflict':value==='consistent_hints'?'consistent':value==='unverified_hint'?'unverified':'other';
  return `<span class="os-chip os-${tone}">${esc(tr(value))}</span>`;
}
function assetOsConfidence(asset){
  const values=(asset?.services||[]).map(s=>s.fingerprint?.os_confidence).filter(Boolean);
  if(values.includes('conflicting'))return 'conflicting';
  if(values.includes('consistent_hints'))return 'consistent_hints';
  if(values.includes('unverified_hint'))return 'unverified_hint';
  return values[0]||'';
}
function relatedEvidenceCluster(taskId,finding,related){
  if(!related.length)return '';
  const hub=`<div class="evidence-node hub"><div class="evidence-node-meta">${findingTypeBadge(finding)}${badge(finding.severity)}<span class="mono">${esc(finding.host)}:${finding.port}</span></div><strong>${esc(finding.title)}</strong></div>`;
  const spokes=related.map(other=>`<button type="button" class="evidence-node spoke" data-action="finding-detail" data-task="${attr(taskId)}" data-id="${attr(other.id)}"><span class="evidence-node-text"><span class="evidence-node-meta">${findingTypeBadge(other)}${badge(other.severity)}${other.vulnerability_id?`<small class="mono">${esc(other.vulnerability_id)}</small>`:''}</span><strong>${esc(other.title)}</strong>${other.status&&other.status!=='open'?`<small>${esc(tr('Review status'))}: ${esc(tr(TRIAGE_LABELS[other.status]||other.status))}</small>`:''}</span>${icon('arrow')}</button>`).join('');
  return `<h3>${tr('Related evidence')}</h3><div class="evidence-cluster" aria-label="${attr(tr('Related evidence'))}">${hub}<div class="evidence-spokes">${spokes}</div></div>`;
}
function maxOpenSeverity(taskId,host,port){
  const rank={critical:0,high:1,medium:2,low:3,info:4};
  const open=(state.tasks.find(t=>t.id===taskId)?.findings||[]).filter(f=>f.host===host&&Number(f.port)===Number(port)&&f.status==='open');
  if(!open.length)return '';
  return open.slice().sort((a,b)=>(rank[a.severity]??5)-(rank[b.severity]??5))[0].severity;
}
let fofaQuery='';let fofaResults=[];let fofaTotal=0;let rules=[];let ruleCategory='all';let ruleSeverity='all';const excludedRules=new Set();let referenceRules=[];let referenceLoaded=false;let referenceInventory=null;let pocRules=[];let pocLoaded=false;let pocQuery='';let pocPage=0;let pocFilter='all';const seenRuleIds=new Set();let referenceQuery='';let referenceMode='all';let referencePage=0;const referencePageSize=25;let unifiedCatalog=[];let unifiedQuery='';let unifiedPage=0;


function toast(message){clearTimeout(toastTimer);const el=document.getElementById('toast');el.textContent=tr(message);el.classList.add('visible');toastTimer=setTimeout(()=>el.classList.remove('visible'),4200);}
async function api(path,body,timeout=10000){const headers={'X-Cumo-Token':token};const workspaceId=currentWorkspaceId();if(workspaceId)headers['X-Cumo-Workspace']=workspaceId;if(body!==undefined)headers['Content-Type']='application/json';const response=await fetch(path,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(timeout)});let value;try{value=await response.json();}catch{throw new Error(`Request failed (${response.status}). Reload the workspace.`);}if(!response.ok)throw new Error(tr(value.error||`Request failed (${response.status})`));return value;}
function taskSummary(task){const services=task.assets.reduce((total,asset)=>total+asset.services.filter(s=>Number(s.port)>0).length,0);const severities=Object.fromEntries(['critical','high','medium','low','info'].map(severity=>[severity,task.findings.filter(finding=>finding.severity===severity).length]));const acceptedAccounts=task.assets.reduce((total,asset)=>total+asset.services.reduce((count,service)=>count+(service.audit?.matches||[]).length,0),0);const errors=(task.error?1:0)+(task.nuclei_report?.errors||0)+(task.nuclei_report?.diagnostics||0)+task.assets.reduce((total,asset)=>total+asset.services.reduce((count,service)=>count+(service.web_probe_error?1:0)+(service.audit?.errors?.length||0),0),0);return {assets:task.assets.filter(a=>!String(a.host||'').startsWith('local-link:')).length,services,findings:task.findings.length,severities,acceptedAccounts,errors};}
function taskPhaseRows(task){
  const phase=(task.phase||'').toLowerCase(),active=['running','paused'].includes(task.status);
  const current=phase.includes('nuclei')?4:phase.includes('screenshot')?3:phase.includes('credential')?2:phase.includes('analysis')||phase.includes('open ports')?1:phase.includes('discovery')||phase.includes('resolv')?0:-1;
  const services=task.assets.flatMap(a=>a.services.filter(s=>Number(s.port)>0)),pages=services.flatMap(s=>s.web_pages||[]),captures=pages.filter(p=>p.screenshot).length,errors=pages.filter(p=>p.screenshot_error).length;
  const report=task.nuclei_report||{},audit=services.reduce((n,s)=>n+(s.audit?.attempts||0),0);
  const evidence=[task.checked>0||task.assets.some(discoveryResponded),services.some(s=>s.evidence||s.fingerprint?.evidence?.length),audit>0,captures>0||errors>0,Boolean(report.status)];
  const disabled=[false,task.deep_analysis===false,task.audit?.enabled===false,task.deep_analysis===false,task.nuclei?.enabled===false];
  return ['Discovery','Service identification','Credential audit','Web capture','Nuclei assessment'].map((label,index)=>{
    let status='Not recorded',tone='unknown';
    if(disabled[index]){status='Disabled';tone='disabled';}
    else if(active&&index===current){status=task.status==='paused'?'Paused':'Running';tone=task.status;}
    else if(evidence[index]){status='Recorded';tone='recorded';}
    else if(task.status==='queued'||(active&&index>current)){status='Waiting';tone='waiting';}
    else if(active&&index<current){status='Earlier phase';tone='passed';}
    if(index===4&&report.status&&!['running','paused'].includes(tone)){status=report.status;tone=['failed','error','partial'].includes(report.status)?'error':report.status==='disabled'?'disabled':'recorded';}
    if(index===3&&errors&&tone!=='running'&&tone!=='paused'){status=captures?'Partial capture':'Capture error';tone='error';}
    const detail=index===0?`${task.checked||0} / ${task.total||0} ${tr('probes')}`:index===1?`${services.length} ${tr('TCP services')}`:index===2?`${audit} ${tr('attempts')}`:index===3?`${captures} / ${pages.length} ${tr('Saved screenshots')} · ${errors} ${tr('errors')}`:report.status?`${report.matches||0} ${tr('template matches')} · ${report.errors||0} ${tr('errors')}`:tr('No stage record');
    return {label,status,tone,detail};
  });
}
function taskPhaseStrip(task){return `<section id="task-phase-strip" class="task-phase-strip" data-task="${attr(task.id)}" aria-label="${attr(tr('Scan stages'))}"><ol>${taskPhaseRows(task).map((row,i)=>`<li class="${attr(row.tone)}"><span class="stage-number mono">${i+1}</span><div><strong>${tr(row.label)}</strong><span>${esc(tr(row.status))}</span><small>${esc(row.detail)}</small></div></li>`).join('')}</ol><p>${tr('Stage records show collected evidence, not proof that every check completed.')} ${tr('Current engine phase')}: <span class="mono">${esc(task.phase||tr('Not recorded'))}</span></p></section>`;}
function updateTaskPhaseStrip(){const node=document.getElementById('task-phase-strip'),task=state.tasks.find(t=>t.id===node?.dataset.task);if(task){node.outerHTML=taskPhaseStrip(task);const summary=document.getElementById('scan-evidence-summary');if(summary)summary.outerHTML=scanEvidenceSummary(task);}}

function taskSummaryPanel(task){if(!task.finished_at)return '';const summary=taskSummary(task);return `<section class="panel space-top"><div class="panel-header"><h3>Scan summary</h3><span class="badge outline">${task.status==='completed'?'Complete':esc(task.status)}</span></div><div class="panel-body"><p>${countLabel(summary.assets,'asset')} · ${countLabel(summary.services,'service')} · ${countLabel(summary.findings,'finding')} · ${countLabel(summary.acceptedAccounts,'accepted account')} · ${countLabel(summary.errors,'error')}</p><small>Findings by severity: ${Object.entries(summary.severities).map(([severity,count])=>`${esc(severity)} ${count}`).join(' · ')}</small></div></section>`;}
function desktopNotificationsEnabled(){try{return localStorage.getItem('cumo.desktopNotifications')==='true';}catch{return false;}}
async function configureDesktopNotifications(input){
  if(!input.checked){try{localStorage.setItem('cumo.desktopNotifications','false');}catch{}return;}
  if(typeof Notification==='undefined'){input.checked=false;toast('Desktop notifications are not supported by this browser');return;}
  let permission=Notification.permission;if(permission==='default')permission=await Notification.requestPermission();
  if(permission!=='granted'){input.checked=false;try{localStorage.setItem('cumo.desktopNotifications','false');}catch{}toast('Desktop notification permission was not granted');return;}
  try{localStorage.setItem('cumo.desktopNotifications','true');}catch{input.checked=false;toast('Could not save this browser preference');return;}
  toast('Desktop notifications enabled');
}
function notifyTaskCompletions(previous,next){
  const previousTasks=new Map((previous.tasks||[]).map(task=>[task.id,task]));
  for(const task of next.tasks||[]){
    const before=previousTasks.get(task.id);if(!before||!['queued','running','paused'].includes(before.status)||!['completed','failed'].includes(task.status))continue;
    const summary=taskSummary(task);const body=`${summary.assets} assets · ${summary.services} services · ${summary.findings} findings · ${summary.acceptedAccounts} accepted accounts · ${summary.errors} errors`;
    toast(`${task.status==='completed'?'Scan completed':'Scan failed'} · ${body}`);
    if(desktopNotificationsEnabled()&&typeof Notification!=='undefined'&&Notification.permission==='granted')try{new Notification(task.status==='completed'?tr('Scan completed'):tr('Scan failed'),{body:tr(body),tag:`cumo-task-${task.id}`});}catch{}
  }
}
function refreshSupplementaryViews(force=false){
  if(page==='tasks'&&typeof smbScanRefresh==='function')smbScanRefresh();
  if(['operations','overview','assets','findings'].includes(page))refreshOperations(force);
  if(page==='assurance')refreshAssurance(force);
  if(page==='active-directory'||(page==='analysis'&&analysisTab==='ad'))refreshAd();
}
function runtimeStatusChanged(runtime){
  if(!runtime)return false;
  // Nuclei may recover last_success from its on-disk catalog; that fallback
  // differs from the volatile runtime even when no update is in progress.
  const update=value=>{const {last_success,...progress}=value||{};return progress;};
  return JSON.stringify(runtime.nvd)!==JSON.stringify(state.vulnerability_intel_status?.mirror)||
    JSON.stringify(update(runtime.nuclei))!==JSON.stringify(update(state.nuclei_status?.update));
}
async function refresh(renderView=true,force=false){
  // Manual refreshes may overlap; only the newest request can replace the workspace.
  const generation=refreshGeneration,sequence=++refreshSequence;
  refreshInFlight++;
  const expectedWorkspace=currentWorkspaceId();
  try{
    // A small revision probe avoids transferring and comparing the full snapshot
    // (which grows with all recorded service detail) when nothing changed.
    if(!force&&!initialLoad){
      const probe=await api('/api/state/revision',undefined,10000);
      if(generation!==refreshGeneration||sequence!==refreshSequence)return;
      const active=(state.tasks||[]).some(task=>['queued','running','paused'].includes(task.status));
      if(!active&&!disconnected&&Number.isSafeInteger(probe.revision)&&probe.revision===state.revision&&!runtimeStatusChanged(probe.runtime)){
        document.getElementById('connection-status').textContent=tr('Engine connected');
        refreshSupplementaryViews();
        return;
      }
    }
    const next=await api('/api/state?view=workspace',undefined,60000);
    if(generation!==refreshGeneration||sequence!==refreshSequence)return;
    if(expectedWorkspace&&next.workspace?.id&&next.workspace.id!==expectedWorkspace)throw new Error(tr('The engine returned a different workspace.'));
    if(initialLoad&&!expectedWorkspace&&next.workspace?.id){try{localStorage.setItem('cumo.workspaceId',next.workspace.id);}catch{}}
    if(!initialLoad)notifyTaskCompletions(state,next);
    const changed=JSON.stringify(stateWithoutMirror(next))!==JSON.stringify(stateWithoutMirror(state))||disconnected||initialLoad;
    for(const task of next.tasks||[])for(const preview of task.web_event_previews||[]){
      const browser=task.assets?.[preview.asset_index]?.services?.[preview.service_index]?.fingerprint?.web_scans?.[preview.report_index]?.browser;
      if(browser)Object.defineProperty(browser,'event_preview_total',{value:preview.event_count,enumerable:false});
    }
    webScanUpdatedAt=Date.now();webScanTaskUpdatedAt.clear();
    state=next;updateWorkspaceChrome();updateRunningTaskCount();rules=next.exposure_rules||rules;initializeRuleSelection(rules);
    disconnected=false;initialLoad=false;applyTheme();
    if(renderView&&changed)render();else if(renderView){updateNvdLive();updateNucleiLive();}
    updateLiveSpeedCharts();updateTaskPhaseStrip();
    const live=document.getElementById('task-live');
    if(live){const task=state.tasks.find(t=>t.id===live.dataset.task);if(task){live.textContent=localizeText(`${task.status} · ${task.checked}/${task.total} endpoints · ${task.phase||'discovery'}`);}}
    document.getElementById('connection-status').textContent=tr('Engine connected');
    refreshSupplementaryViews(true);
  }catch(error){
    if(generation!==refreshGeneration||sequence!==refreshSequence)return;
    disconnected=true;document.getElementById('connection-status').textContent=tr('Engine disconnected');
    if(initialLoad)content.innerHTML=`<div class="error-box" role="alert"><h2>${tr('Cannot open the workspace')}</h2><p>${esc(error.message)}</p><button class="button" data-action="refresh">${icon('refresh')}${tr('Retry connection')}</button></div>`;
    else if(renderView)render();
  }finally{refreshInFlight--;}
}
function applyTheme(){const setting=state.settings.theme;document.documentElement.dataset.theme=setting==='system'?(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'):setting;}
function initializeRuleSelection(catalog){for(const rule of catalog){if(seenRuleIds.has(rule.id))continue;seenRuleIds.add(rule.id);if(rule.default_enabled===false)excludedRules.add(rule.id);}}
function selectedTasks(){return state.tasks.filter(t=>taskFilter==='all'||t.id===taskFilter);}
function assetSearchValues(asset){return [...(asset.services||[]).flatMap(s=>{const f=s.fingerprint||{};return [f.product,f.vendor,f.version,f.hostname,...(f.identity_evidence||[]).flatMap(i=>[i.product,i.version,i.hostname,i.source])];}),...(asset.discovery?.identity_evidence||[]).flatMap(i=>[i.hostname,i.mac_address,i.source]),...(asset.discovery?.host_checks||[]).map(c=>c.title)];}
function matchesInventoryFilters(asset){
  if(!assetMatchesProtocol(asset))return false;
  if(!query)return true;
  const values=[asset.host,asset.taskName,asset.tags,asset.notes]
    .concat(asset.services.map(service=>service.name+':'+service.port),
      (asset.discovery?.udp||[]).map(port=>port.protocol+':'+port.port),assetSearchValues(asset));
  return values.join(' ').toLowerCase().includes(query.toLowerCase());
}
function assetObservationModel(asset){return {...asset,services:(asset.services||[]).filter(s=>Number(s.port)>0),discovery:{...(asset.discovery||{}),host_checks:[...(asset.discovery?.host_checks||[]),...(asset.services||[]).filter(s=>Number(s.port)===0).flatMap(s=>s.fingerprint?.protocol_checks||[])]}};}
function scopedObservationAssets(){return selectedTasks().flatMap(t=>t.assets.map(a=>({...assetObservationModel(a),taskId:t.id,taskName:t.name})));}
function assets(){return scopedObservationAssets().filter(a=>!String(a.host||'').startsWith('local-link:'));}
function localLinkPanel(){const rows=selectedTasks().flatMap(task=>task.assets.filter(a=>String(a.host||'').startsWith('local-link:')).map(a=>({task,asset:assetObservationModel(a)})));return rows.length?`<section class="panel space-top"><div class="panel-header"><h2>${tr('Local-link observations')}</h2></div><div class="panel-body"><p>${tr('Interface advertisements are separate from hosts and open services.')}</p>${rows.map(({task,asset})=>`<details><summary>${esc(asset.host)} · ${esc(task.name)}</summary>${nativeChecksPanel(asset.discovery.host_checks)}</details>`).join('')}</div></section>`:'';}

function findings(){return selectedTasks().flatMap(t=>t.findings.map(f=>({...f,taskId:t.id,taskName:t.name})));}
function matches(...values){return values.join(' ').toLowerCase().includes(query.toLowerCase());}
const dateFormatters=new Map();
function date(timestamp){
  if(!timestamp)return '—';const value=new Date(Number(timestamp)*1000);if(!Number.isFinite(value.getTime()))return '—';
  const locale=state.settings?.language==='tr'?'tr-TR':'en-US';
  if(!dateFormatters.has(locale))dateFormatters.set(locale,new Intl.DateTimeFormat(locale,{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}));
  return dateFormatters.get(locale).format(value);
}
function badge(value){const label=String(value||'').replaceAll('_',' ');return `<span class="badge ${attr(value)}">${['running','completed','queued'].includes(value)?'<span class="online-dot"></span>':''}${esc(tr(label.charAt(0).toUpperCase()+label.slice(1)))}</span>`;}
function button(action,label,ico,primary=false,extra=''){ico=({'task-pause':'scan-pause','task-resume':'scan-start','task-stop':'scan-stop','task-restart':'scan-restart','task-rerun':'scan-restart','web-scan-start':'scan-start'})[action]||ico;return `<button type="button" class="button ${primary?'primary':''}" data-action="${action}" ${extra}>${icon(ico)}${label}</button>`;}
function viewContext(){
  if(['settings','about','capabilities','services','web-scan','icons','rules','nvd'].includes(page))return '';
  const scope=state.tasks.find(task=>task.id===taskFilter);
  const active=[query?tr('Search')+': '+query:'',severityFilter!=='all'?tr('Severity')+': '+tr(severityFilter):'',statusFilter!=='all'?tr('Status')+': '+tr(statusFilter):'',confidenceFilter!=='all'?tr('Confidence')+': '+tr(confidenceFilter):''].filter(Boolean);
  return `<div class="view-context"><label class="view-search">${icon('search')}<span class="sr-only">${tr('Search this view…')}</span><input id="view-search" type="search" value="${attr(query)}" placeholder="${attr(tr('Search this view…'))}"></label>${scope?`<span class="scope-label">${tr('Task')}: <strong>${esc(scope.name)}</strong></span>`:''}${active.length?`<div class="active-view-filters" aria-label="${attr(tr('Active filters'))}">${active.map(label=>`<span>${esc(label)}</span>`).join('')}</div>`:''}${active.length||scope?button('clear-view-filters','Clear filters','close'):''}</div>`;
}
function heading(title,subtitle,actions=''){return `<div class="page-heading"><div><div class="eyebrow">${esc(pageSection())}</div><h1>${title}</h1><p>${subtitle}</p></div><div class="actions">${actions}</div></div>`+viewContext();}
function empty(ico,title,message,action=''){return `<div class="empty"><span class="empty-icon">${icon(ico)}</span><h3>${title}</h3><p>${message}</p>${action}</div>`;}
function taskSelect(){return `<select id="task-filter" aria-label="Filter by scan task"><option value="all">All scan tasks</option>${state.tasks.map(t=>`<option value="${attr(t.id)}" ${taskFilter===t.id?'selected':''}>${esc(t.name)}</option>`).join('')}</select>`;}
function toolbar(extra='',right=''){return `<div class="toolbar"><div class="toolbar-left">${taskSelect()}${extra}</div><div class="actions">${right}</div></div>`;}
function table(headers,rows,kind=''){
  const body=rows.map(row=>{let column=0;return row.replace(/<td(?=[ >])/g,()=>{const index=column++,label=headers[index]||'';return `<td data-column-index="${index}" data-label="${attr(tr(label))}" ${label?'':'data-cell-actions'}`;});});
  const custom=['asset-register','finding-register'].includes(kind);return `${custom?columnSettings(headers,kind):''}<div class="table-wrap"><table ${custom?`data-column-key="${kind}"`:''} class="record-table ${attr(kind)}"><thead><tr>${headers.map((h,i)=>`<th scope="col" data-column-index="${i}">${h||'<span class="sr-only">Actions</span>'}</th>`).join('')}</tr></thead><tbody>${body.join('')}</tbody></table></div>`;
}
function dataAttrs(task,host){return `data-task="${attr(task)}" data-host="${attr(host)}"`;}
// Live controls use measured engine samples; selected ceilings are never progress.
Object.assign(trText,{
 'Live speed':'Canlı tarama hızı','Speed ceiling':'Hız sınırı','Concurrent operations':'Eş zamanlı işlem',
 'Measured':'Ölçülen','Selected ceiling':'Seçilen sınır','Applying…':'Uygulanıyor…','Applied':'Uygulandı',
 'Nuclei keeps its startup request-rate ceiling. Concurrency can be changed live.':'Nuclei, başlangıçtaki istek hızı sınırını korur. Eş zamanlı işlem sayısı canlı değiştirilebilir.',
 'Waiting for the engine':'Motor bekleniyor','operations/s':'işlem/sn','in flight':'devam eden işlem',
 'Existing operations finish before a lower concurrency takes effect. Actual speed depends on the target and scan phase.':'Eş zamanlılık azaltıldığında başlamış işlemler tamamlanır. Gerçek hız hedefe ve tarama aşamasına bağlıdır.',
 'Native operations started per second; last 60 seconds.':'Saniyede başlayan yerel işlemler; son 60 saniye.',
 'Nuclei request rate; last 60 samples.':'Nuclei istek hızı; son 60 örnek.',
 'Restart scan':'Taramayı yeniden başlat','No measurements yet':'Henüz ölçüm yok',
 'Saved; waiting for engine acknowledgement':'Kaydedildi; motorun uygulaması bekleniyor',
 'Whole-site discovery follows reachable links on the selected origin. You can stop the scan at any time.':'Tüm site keşfi, seçilen kaynak adresindeki erişilebilir bağlantıları izler. Taramayı istediğiniz zaman durdurabilirsiniz.',
 'Suggested targets':'Önerilen hedefler','Use as a new target':'Yeni hedef olarak kullan','Subdomain':'Alt alan adı','Linked address':'Bağlantı verilen adres',
 'Suggestions are passive observations. External addresses are scanned only after you start a separate scan.':'Öneriler pasif gözlemlerdir. Harici adresler yalnızca ayrı bir tarama başlattığınızda taranır.'
});
const liveSpeedRequests=new Map();
const liveSpeedTimers=new Map();
function liveSpeedTuning(task){
 return task.live_scan?.tuning||task.scan_tuning||{operations_per_second:task.web_scan?10:(state.settings.scan_rate||100),concurrency:task.web_scan?4:(state.settings.socket_concurrency||16)};
}
function liveSpeedValues(value,maximum){
 return [...new Set([1,2,4,5,8,10,16,20,32,50,64,100,128,250,256,500,512,1000,1024,2000,5000,10000,value,maximum])].filter(n=>Number.isInteger(n)&&n>0&&n<=maximum).sort((a,b)=>a-b);
}
function liveSpeedChart(task){
 const metrics=task.live_scan,tuning=liveSpeedTuning(task),external=String(task.phase||'').toLowerCase().includes('nuclei')&&metrics?.nuclei_rate!=null;
 const values=(external?metrics?.nuclei_history:metrics?.history)||[];
 const ceiling=tuning.operations_per_second,maximum=Math.max(1,ceiling,...values);
 const y=value=>102-Math.min(maximum,Math.max(0,value))/maximum*86;
 const points=values.map((value,index)=>`${40+index/Math.max(1,values.length-1)*548},${y(value).toFixed(2)}`).join(' ');
 return `<svg class="scan-speed-chart" viewBox="0 0 600 122" role="img" aria-label="${attr(tr(external?'Nuclei request rate; last 60 samples.':'Native operations started per second; last 60 seconds.'))}">${[0,maximum/2,maximum].map(value=>`<path class="speed-baseline" d="M40 ${y(value)}H588"/><text class="speed-axis" x="32" y="${y(value)+4}" text-anchor="end">${Number(value.toFixed(1))}</text>`).join('')}<path class="speed-ceiling" d="M40 ${y(ceiling)}H588"/>${values.length?`<polygon class="speed-area" points="40,102 ${points} 588,102"/><polyline class="speed-measured" points="${points}"/>`:''}</svg><p class="muted speed-chart-caption">${esc(tr(values.length?(external?'Nuclei request rate; last 60 samples.':'Native operations started per second; last 60 seconds.'):'No measurements yet'))}</p>`;
}
function liveSpeedPanel(task,context='web'){
 if(!['queued','running','paused'].includes(task.status))return '';
 const measured=task.phase==='nuclei'?task.live_scan?.nuclei_rate:task.live_scan?.operations_per_second;
 const tuning=liveSpeedTuning(task),limits=task.speed_limits||{operations_per_second:task.nuclei?500:10000,concurrency:task.web_scan?64:1024};
 const control=(key,label)=>{
  const maximum=Math.max(1,Number(limits[key])||1),value=Math.min(maximum,Number(tuning[key])||1),values=liveSpeedValues(value,maximum),id=`live-speed-${context}-${task.id}-${key}`;
  return `<div class="scan-speed-control"><label for="${attr(id)}">${esc(tr(label))}<output for="${attr(id)}" data-speed-value="${key}">${value.toLocaleString()}</output></label><input id="${attr(id)}" type="range" data-speed-key="${key}" data-values="${attr(JSON.stringify(values))}" min="0" max="${values.length-1}" step="1" value="${values.indexOf(value)}" ${key==='operations_per_second'&&task.phase==='nuclei'?'disabled':''} aria-valuetext="${value}" aria-describedby="${attr('speed-help-'+context+'-'+task.id)}"><div class="speed-range-ends"><span>1</span><span>${maximum.toLocaleString()}</span></div></div>`;
 };
 return `<section class="scan-speed-panel" data-speed-task="${attr(task.id)}" data-page="${attr(page)}" aria-label="${attr(tr('Live speed'))}"><div class="speed-heading"><h3>${icon('scan-speed')}${esc(tr('Live speed'))}</h3><span class="speed-apply-status" role="status">${esc(tr(task.live_scan?'Applied':'Waiting for the engine'))}</span></div><div class="speed-readings"><span><i class="speed-legend measured"></i>${tr('Measured')} <strong data-speed-measured>${measured==null?'—':Number(measured).toLocaleString(undefined,{maximumFractionDigits:1})}</strong> ${tr('operations/s')}</span><span><i class="speed-legend ceiling"></i>${tr('Selected ceiling')} <strong data-speed-ceiling>${tuning.operations_per_second}</strong> ${tr('operations/s')}</span><span><strong data-speed-inflight>${task.live_scan?.in_flight??'—'}</strong> ${tr('in flight')}</span></div><div data-speed-chart>${liveSpeedChart(task)}</div><div class="speed-sliders">${control('operations_per_second','Speed ceiling')}${control('concurrency','Concurrent operations')}</div><p class="speed-engine-note" data-nuclei-speed-note ${task.phase==='nuclei'?'':'hidden'}>${esc(tr('Nuclei keeps its startup request-rate ceiling. Concurrency can be changed live.'))}</p><p class="muted" id="${attr('speed-help-'+context+'-'+task.id)}">${esc(tr('Existing operations finish before a lower concurrency takes effect. Actual speed depends on the target and scan phase.'))}</p></section>`;
}
function updateLiveSpeedCharts(force=false){
 for(const panel of document.querySelectorAll('[data-speed-task]')){
  const task=state.tasks.find(task=>task.id===panel.dataset.speedTask);if(!task)continue;
  panel.querySelector('[data-speed-key=operations_per_second]').disabled=task.phase==='nuclei'||!['queued','running','paused'].includes(task.status);
  panel.querySelector('[data-nuclei-speed-note]').hidden=task.phase!=='nuclei';
  if(!['queued','running','paused'].includes(task.status)){for(const input of panel.querySelectorAll('input'))input.disabled=true;panel.querySelector('.speed-apply-status').textContent=tr(task.status);}
  const metrics=task.live_scan,external=String(task.phase||'').toLowerCase().includes('nuclei')&&metrics?.nuclei_rate!=null;
  panel.querySelector('[data-speed-measured]').textContent=metrics?Number(external?metrics.nuclei_rate:metrics.operations_per_second).toLocaleString(undefined,{maximumFractionDigits:1}):'—';
  panel.querySelector('[data-speed-inflight]').textContent=metrics?.in_flight??'—';
  panel.querySelector('[data-speed-chart]').innerHTML=liveSpeedChart(task);
  if(['queued','running','paused'].includes(task.status)&&!liveSpeedRequests.has(task.id)&&!panel.dataset.speedError)panel.querySelector('.speed-apply-status').textContent=tr(metrics?.control_pending?'Saved; waiting for engine acknowledgement':metrics?'Applied':'Waiting for the engine');
  if(force||(!liveSpeedRequests.has(task.id)&&!panel.contains(document.activeElement))){
   const tuning=liveSpeedTuning(task);
   panel.querySelector('[data-speed-ceiling]').textContent=tuning.operations_per_second;
   for(const input of panel.querySelectorAll('[data-speed-key]')){
    const values=JSON.parse(input.dataset.values),value=tuning[input.dataset.speedKey],index=values.indexOf(value);
    if(index>=0){input.value=index;input.setAttribute('aria-valuetext',value);panel.querySelector(`[data-speed-value="${input.dataset.speedKey}"]`).textContent=value.toLocaleString();}
   }
  }
 }
}
async function applyLiveSpeed(id,tuning){
 const previous=liveSpeedRequests.get(id);
 if(previous){previous.next=tuning;return;}
 const request={next:tuning};liveSpeedRequests.set(id,request);let failed=false;
 for(const panel of document.querySelectorAll('[data-speed-task]'))if(panel.dataset.speedTask===id)delete panel.dataset.speedError;
 try{
  while(request.next){
   const next=request.next;request.next=null;
   for(const panel of document.querySelectorAll('[data-speed-task]'))if(panel.dataset.speedTask===id)panel.querySelector('.speed-apply-status').textContent=tr('Applying…');
   const result=await api(`/api/tasks/${encodeURIComponent(id)}/speed`,next);
   const task=state.tasks.find(task=>task.id===id);if(task){task.scan_tuning=result.tuning;if(result.live_scan)task.live_scan=result.live_scan;else if(task.live_scan){task.live_scan.tuning=result.tuning;task.live_scan.control_pending=String(task.phase||'').toLowerCase().includes('nuclei');}}
  }
  for(const panel of document.querySelectorAll('[data-speed-task]'))if(panel.dataset.speedTask===id)panel.querySelector('.speed-apply-status').textContent=tr('Applied');
 }catch(error){
  failed=true;toast(error.message);
  for(const panel of document.querySelectorAll('[data-speed-task]'))if(panel.dataset.speedTask===id){panel.dataset.speedError=error.message;panel.querySelector('.speed-apply-status').textContent=error.message;}
  await refresh(false,true);
 }finally{liveSpeedRequests.delete(id);updateLiveSpeedCharts(failed);}
}
document.addEventListener('input',event=>{
 const input=event.target;if(!input.dataset?.speedKey)return;
 const panel=input.closest('[data-speed-task]'),values=JSON.parse(input.dataset.values),value=values[Number(input.value)];
 input.setAttribute('aria-valuetext',value);panel.querySelector(`[data-speed-value="${input.dataset.speedKey}"]`).textContent=value.toLocaleString();
 if(input.dataset.speedKey==='operations_per_second')panel.querySelector('[data-speed-ceiling]').textContent=value;
 const id=panel.dataset.speedTask,tuning={};
 for(const control of panel.querySelectorAll('[data-speed-key]'))tuning[control.dataset.speedKey]=JSON.parse(control.dataset.values)[Number(control.value)];
 clearTimeout(liveSpeedTimers.get(id));liveSpeedTimers.set(id,setTimeout(()=>{liveSpeedTimers.delete(id);applyLiveSpeed(id,tuning);},200));
});
document.addEventListener('change',event=>{
 if(!event.target.dataset?.speedKey)return;
 const panel=event.target.closest('[data-speed-task]'),tuning={};
 clearTimeout(liveSpeedTimers.get(panel.dataset.speedTask));liveSpeedTimers.delete(panel.dataset.speedTask);
 for(const input of panel.querySelectorAll('[data-speed-key]'))tuning[input.dataset.speedKey]=JSON.parse(input.dataset.values)[Number(input.value)];
 applyLiveSpeed(panel.dataset.speedTask,tuning);
});

function scanActions(task,omitPrimary=false){
  const active=['running','paused','queued'].includes(task.status);
  const parts=[];
  if(!omitPrimary&&task.status==='running')parts.push(button('task-pause',tr('Pause scan'),'scan-pause',false,`data-id="${attr(task.id)}" data-keep-visible="1"`));
  if(!omitPrimary&&task.status==='paused')parts.push(button('task-resume',tr('Resume scan'),'scan-start',true,`data-id="${attr(task.id)}" data-keep-visible="1"`));
  if(active&&!omitPrimary)parts.push(button('task-stop',tr('Stop scan'),'scan-stop',false,`data-id="${attr(task.id)}" data-keep-visible="1"`));
  if(active&&!omitPrimary&&task.discovery_mode!=='ad')parts.push(button('task-restart',tr('Restart scan'),'refresh',false,`data-id="${attr(task.id)}" ${task.restart_pending?'disabled':''}`));
  if(!active&&!(task.status==='imported'&&(task.phase===desktopReportPhase||task.discovery_mode==='ad')))parts.push(`<button type="button" class="icon-button" title="Run again" aria-label="Run ${attr(task.name)} again" data-action="${task.discovery_mode==='ad'?'ad-task-rerun':'task-rerun'}" data-id="${attr(task.id)}">${icon('refresh')}</button>`);
  if(!['running','paused'].includes(task.status))parts.push(`<button type="button" class="icon-button" title="Delete task" aria-label="Delete ${attr(task.name)}" data-action="task-delete" data-id="${attr(task.id)}">${icon('trash')}</button>`);
  return parts.length?`<div class="actions">${parts.join('')}</div>`:'';
}

// Drafts live only across a render of the same page and workspace, never in storage.
let renderedViewScope='';
function captureWorkspaceView(){
 if(renderedViewScope!==JSON.stringify([currentWorkspaceId(),page]))return null;
 const forms=Array.from(content.querySelectorAll('#ad-form,#ad-subnet-form,#surface-scan-form,#smb-scan-form,#smb-scan-filters')).map(form=>({
  id:form.id,fields:Array.from(form.elements).filter(el=>el.name&&!['file','submit','button','password'].includes(el.type)).map(el=>({name:el.name,value:el.value,checked:el.checked})),
  expanded:(()=>{const states=[];for(let el=form.parentElement;el&&el!==content;el=el.parentElement)if(el.tagName==='DETAILS')states.push(el.open);return states;})()
 }));
 const details=Array.from(content.querySelectorAll('details[data-view-key]')).map(el=>[el.dataset.viewKey,el.open]);
 return {forms,details};
}
function restoreWorkspaceView(snapshot){
 if(!snapshot)return;
 for(const draft of snapshot.forms){
  const form=document.getElementById(draft.id);if(!form)continue;
  for(const saved of draft.fields){const el=Array.from(form.elements).find(field=>field.name===saved.name&&(!['checkbox','radio'].includes(field.type)||field.value===saved.value));if(!el)continue;if(el.type==='checkbox'||el.type==='radio')el.checked=saved.checked;else el.value=saved.value;}
  let index=0;for(let el=form.parentElement;el&&el!==content;el=el.parentElement)if(el.tagName==='DETAILS')el.open=draft.expanded[index++];
 }
 const expanded=new Map(snapshot.details);
 for(const el of content.querySelectorAll('details[data-view-key]'))if(expanded.has(el.dataset.viewKey))el.open=expanded.get(el.dataset.viewKey);
}

// Declared before any render can run so the debounced search timer is never in
// a temporal dead zone when a view is rendered from an early event handler.
let searchRenderTimer=null;
function render(){
  if(initialLoad&&state.workspace?.id)return;
  if(searchRenderTimer!==null){clearTimeout(searchRenderTimer);searchRenderTimer=null;}
  if(document.activeElement?.closest('[data-speed-task]')?.dataset.page===page||[...document.querySelectorAll('[data-speed-task]')].some(panel=>panel.dataset.page===page&&liveSpeedRequests.has(panel.dataset.speedTask))){updateLiveSpeedCharts();return;}
  if(page==='tasks'&&document.activeElement?.closest('#surface-scan-form'))return;
  // Only real edits block a re-render. Clicking a section summary or a button
  // also focuses inside the form and must not freeze the SMB view.
  if(page==='smb-scan'&&renderedViewScope===JSON.stringify([currentWorkspaceId(),page])&&
    (smbScanBusy||content.querySelector('#smb-scan-password')?.value||(typeof smbScanHasEditableFocus==='function'&&smbScanHasEditableFocus())))return;
  if(page==='active-directory'&&renderedViewScope===JSON.stringify([currentWorkspaceId(),page])&&
    (adBusy||content.querySelector('#ad-password')?.value||document.activeElement?.closest('#ad-form,#ad-subnet-form')))return;
  if(page==='nvd'&&document.activeElement?.closest('#detection-panel')?.dataset?.detectionWorkspace===currentWorkspaceId()&&document.activeElement?.matches?.('input,select,textarea'))return;
  const viewSnapshot=captureWorkspaceView();
  const detectionDraft=typeof captureDetectionDraft==='function'?captureDetectionDraft():null;
  const focused=content.contains?.(document.activeElement)?document.activeElement:null;
  const focusId=focused?.id,selection=focused&&typeof focused.selectionStart==='number'?[focused.selectionStart,focused.selectionEnd]:null;const focusData=focused?.dataset?{...focused.dataset}:null;
  if(!state.tasks.some(t=>t.id===taskFilter))taskFilter='all';
  document.getElementById('breadcrumb').textContent=tr(pageNames[page]);document.title=`${tr(pageNames[page])} · Cumo · ${tr("Attack Surface Mapping")}`;
  updateNavigationLinks();
  document.querySelectorAll('.sidebar-bottom [data-page]').forEach(link=>{const active=link.dataset.page===page;link.classList.toggle('active',active);if(active)link.setAttribute('aria-current','page');else link.removeAttribute('aria-current');});
  const views={'smb-scan':smbScanView,'active-directory':adScanView,assurance:assuranceView,operations:operationsView,analysis:analysisView,icons:iconCatalogView,about:aboutView,overview:overviewView,'network-scan':networkScanView,assets:assetsView,findings:findingsView,'web-security':webSecurityView,'web-scan':webScanView,nvd:nvdView,accounts:accountsView,tasks:tasksView,network:networkView,web:webView,'remote-desktop':remoteDesktopView,screenshots:screenshotsView,rules:rulesView,reports:reportsView,activity:activityView,settings:settingsView,capabilities:capabilitiesView,services:connectedServicesView};
  // Keep the settings form intact while the user edits it.
  if(page==='settings' && renderedLanguage===state.settings.language && content.querySelector('#settings-form') && document.activeElement?.closest('#settings-form, #nuclei-settings-form'))return;
  content.innerHTML=(disconnected?`<div class="error-box connection-error">The engine is disconnected. Displayed data may be out of date. ${button('refresh','Reconnect','refresh')}</div>`:'')+views[page]();
  restoreWorkspaceView(viewSnapshot);
  renderedViewScope=JSON.stringify([currentWorkspaceId(),page]);
  if(typeof restoreDetectionDraft==='function')restoreDetectionDraft(detectionDraft);
  if(typeof webRecorderLifecycle==='function')webRecorderLifecycle();
  if(typeof webScanLifecycle==='function')webScanLifecycle();
  if(typeof smbScanLifecycle==='function')smbScanLifecycle();
  if(typeof scanLauncherLifecycle==='function')scanLauncherLifecycle();
  document.documentElement.lang=state.settings.language==='tr'?'tr':'en';updateNavigationControl();enhanceWorkspace(content);markInspectedAsset();localizeDom(document.body);
  renderedLanguage=state.settings.language;
  const replacement=focusId?document.getElementById(focusId):focusData&&(focusData.action||focusData.adAnalysisFilter||focusData.sectionSelect)?Array.from(content.querySelectorAll('[data-action],[data-ad-analysis-filter],[data-section-select]')).find(el=>Object.entries(focusData).every(([key,value])=>el.dataset[key]===value)):null;
  replacement?.focus({preventScroll:true});if(selection&&replacement?.setSelectionRange)replacement.setSelectionRange(...selection);
  document.getElementById('footer-time').textContent=state.tasks.some(t=>['running','paused'].includes(t.status))?tr('Scan in progress · updates every 2 seconds'):tr('All data stays on this device');
}

function topologyAddressGroups(hosts,compact,renderHost){
  const groups=new Map();
  for(const host of hosts){const parts=host.host.split('.');const prefix=parts.length===4&&parts.every(p=>/^\d{1,3}$/.test(p)&&Number(p)<=255)?parts.slice(0,3).join('.')+'.0/24':tr('Other recorded addresses');if(!groups.has(prefix))groups.set(prefix,[]);groups.get(prefix).push(host);}
  if(compact)return hosts.map(renderHost).join('');
  return Array.from(groups,([prefix,rows])=>{const key=JSON.stringify([rows[0].taskId,prefix]);return `<details class="address-group" data-map-group="${attr(key)}" ${mapGroupOpen.get(key)!==false?'open':''}><summary><span class="mono">${esc(prefix)}</span><span>${countLabel(rows.length,'host record')}</span></summary><div>${rows.map(renderHost).join('')}</div></details>`;}).join('');
}
// Logical relationships come from scan records; no physical routes are inferred.
function topologyPanel(rows, compact=false){
  const visible=compact?rows.slice(0,6):rows;
  const grouped=new Map();const findingsByAsset=new Map();
  for(const finding of findings()){if(finding.status!=='open')continue;const key=JSON.stringify([finding.taskId,finding.host]);if(!findingsByAsset.has(key))findingsByAsset.set(key,[]);findingsByAsset.get(key).push(finding);}
  for(const asset of visible){if(!grouped.has(asset.taskId))grouped.set(asset.taskId,[]);grouped.get(asset.taskId).push(asset);}
  return `<section class="panel topology-panel"><div class="panel-header"><div><div class="section-index">01 / DISCOVERY</div><h2>Network map</h2></div>${compact?button('go-network','Full map','arrow'):`<span class="mono">${countLabel(rows.length,'host record')}</span>`}</div>
    ${compact?toolbar('',`<span class="muted">${tr('Hosts → observed services')}</span>`):''}
    ${visible.length?`<div class="topology-canvas"><div class="topology-origin">${icon('network')}<div><strong>Local workspace</strong><small>Scan membership</small></div></div><div class="topology-groups">${Array.from(grouped,([taskId,hosts])=>`<details class="topology-group" data-map-group="${attr(JSON.stringify([compact,taskId]))}" ${mapGroupOpen.get(JSON.stringify([compact,taskId]))!==false?'open':''}><summary><span>${icon('tasks')}${esc(hosts[0].taskName)}</span><span class="mono">${hosts.length} ${tr('host records')}</span></summary><button class="topology-task text-link" data-action="task-detail" data-id="${attr(taskId)}">${icon('tasks')}<span>${tr('Source scan')}</span>${icon('arrow')}</button><div class="topology-hosts">${topologyAddressGroups(hosts,compact,(a)=>{
      const linked=findingsByAsset.get(JSON.stringify([a.taskId,a.host]))||[];
      const priority=linked.some(f=>f.severity==='critical')?'critical':linked.some(f=>f.severity==='high')?'high':'';
      const osConf=assetOsConfidence(a);
      const udpReplies=(a.discovery?.udp||[]).filter(udpConfirmed).length;
      const shot=(a.services||[]).flatMap(s=>s.web_pages||[]).find(p=>p.screenshot);
      const thumb=shot?`<img class="topology-thumb" loading="lazy" src="${screenshotUrl(shot.screenshot)}" alt="">`:'';
      return `<div class="topology-record ${priority}"><button class="topology-host" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)}>${assetIdentityIcon(a)}${thumb}<span><strong class="mono" data-no-translate>${esc(a.host)}</strong><small>${tr(discoveryResponded(a)?'Responding target':'Unverified target')}${udpReplies?` · ${udpReplies} ${tr('UDP replies')}`:''}</small>${osConf?osConfidenceChip(osConf):''}</span>${icon('arrow')}</button><div class="topology-services">${a.services.slice(0,compact?3:8).map(service=>serviceStackButton(service,a.taskId,a.host,'service-endpoint')).join('')}${a.services.length>(compact?3:8)?`<button class="text-link service-more" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)}>+${a.services.length-(compact?3:8)} ${tr('services')}</button>`:''}${!a.services.length?'<span class="muted">No open TCP services</span>':''}</div>${linked.length?`<button class="map-findings ${priority}" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)}>${icon('shield')}<span>${priority?`${tr(priority.charAt(0).toUpperCase()+priority.slice(1))} · `:''}${linked.length} ${tr(linked.length===1?'open finding':'open findings')}</span></button>`:'<span class="map-clear">No open findings</span>'}</div>`;
    })}</div></details>`).join('')}</div></div>`:empty('network',query?'No matching assets':'Your network is waiting to be mapped',query?'Search by host, service or evidence':'Create a scan or import a previous Cumo export to start building your network inventory.',button('new-scan','New scan','plus',true))}
    <div class="map-caption"><span>${icon('info')}<span>Logical scan membership and observed services. Physical links are not inferred.</span></span>${compact&&rows.length>visible.length?button('go-network',`${rows.length-visible.length} ${tr('more host records')}`,'arrow'):''}</div></section>`;
}
function priorityFindings(){
  const rank={critical:0,high:1,medium:2,low:3,info:4};
  const open=findings().filter(f=>f.status==='open'&&matches(f.title,f.host,f.taskName)).sort((a,b)=>(rank[a.severity]??5)-(rank[b.severity]??5));
  return `<section class="panel priority-panel"><div class="panel-header"><div><div class="section-index">02 / TRIAGE</div><h2>Priority findings</h2></div><span class="mono">${open.length}</span></div>${priorityDistribution()}<div class="priority-list">${open.length?open.slice(0,4).map(f=>`<button class="priority-finding" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}">${badge(f.severity)}${findingTypeBadge(f)}<strong>${esc(f.title)}</strong><span class="mono" data-no-translate>${esc(f.host)}:${f.port}</span><span class="finding-inspect">${tr('Inspect evidence')} ${icon('arrow')}</span></button>`).join(''):empty('shield','No findings in this view','No matching observations.')}</div><div class="panel-footer"><span>Open observations by severity</span>${button('go-findings','All findings','arrow')}</div><p class="priority-note">Findings are exposure observations. Confirmed vulnerabilities require further verification.</p></section>`;
}
function overviewView(){
  const scoped=assets();const observed=scoped.filter(discoveryResponded);const unique=new Set(observed.map(a=>a.host)).size;
  const open=findings().filter(f=>f.status==='open');const services=new Set(scoped.flatMap(a=>a.services.map(s=>`${a.host}:${s.port}`))).size;
  const stats=[['Discovered assets',unique,'assets','Targets with a TCP/UDP/ICMP response'],['TCP services',services,'assets','Observed open TCP endpoints'],['Findings to review',open.length,'findings','Exposure observations'],['Scan tasks',selectedTasks().length,'tasks','Task history & queue']];
  return heading('Operation overview','Assets, services and exposure in your local workspace.',button('import','Import tasks','upload')+button('new-scan','New scan','plus',true))+
    `<div class="stats operation-stats">${stats.map(([label,value,target,caption])=>`<button class="stat stat-link" data-action="go-${target}"><span class="stat-top">${label}</span><strong>${value.toLocaleString()}</strong><small>${caption}</small></button>`).join('')}</div>`+
    (typeof scanCapabilityPanel==='function'?scanCapabilityPanel():'')+
    attentionPanel()+protocolFilterChipBar()+`<div class="operation-grid">${topologyPanel(scoped.filter(a=>assetMatchesProtocol(a)&&matches(a.host,a.taskName,...a.services.map(s=>s.name+':'+s.port))),true)}${priorityFindings()}</div>`+
    `<section class="panel recent-operations"><div class="panel-header"><div><div class="section-index">03 / OPERATIONS</div><h2>Recent scan tasks</h2></div>${button('go-tasks','View all tasks','arrow')}</div>${recentTasks()}</section>`;
}
// Dedicated entry point for a plain TCP/UDP discovery. The full wizard stays one
// click away; the bounded safe-discovery form gives an inline start without a
// dialog, and recent network tasks stay visible with their progress.
function networkServicePreview(task){
 const buttons=[];
 for(const asset of task.assets){
  for(const service of asset.services||[]){
   if(!(service.port>0))continue;
   buttons.push(serviceStackButton(service,task.id,asset.host,'service-endpoint',true));
   if(buttons.length===3)break;
  }
  for(const probe of asset.discovery?.udp||[]){
   if(buttons.length===3)break;
   if(!udpConfirmed(probe))continue;
   buttons.push(`<button type="button" class="service-stack" data-action="port-tab" ${dataAttrs(task.id,asset.host)} data-tab="discovery"><span class="stack-host">${esc(asset.host)}</span>${serviceProtocolBadge({name:probe.protocol,port:probe.port},'UDP')}</button>`);
  }
  if(buttons.length===3)break;
 }
 return buttons.join('')+button('task-assets',tr('Asset inventory')+' ('+task.assets.length+')','assets',false,`data-id="${attr(task.id)}"`);
}
function networkScanView(){
  const networkTasks=selectedTasks()
    .filter(task=>!task.web_scan&&!['ad','web'].includes(task.discovery_mode))
    .filter(task=>matches(task.name,task.targets))
    .slice()
    .sort((a,b)=>b.created_at-a.created_at)
    .slice(0,8);
  const running=state.tasks.filter(task=>['running','paused','queued'].includes(task.status)&&!task.web_scan&&task.discovery_mode!=='ad').length;
  const assetCount=networkTasks.reduce((sum,task)=>sum+task.assets.length,0);
  const stats=[
    ['Network tasks',networkTasks.length,'Current window'],
    ['Active now',running,'Running, paused or queued'],
    ['Assets recorded',assetCount,'Across the listed tasks'],
    ['Findings',networkTasks.reduce((sum,task)=>sum+(task.findings||[]).length,0),'Open and reviewed records'],
  ];
  return heading('Network scan','Discover TCP and UDP services on an authorized scope, then review the result in Assets and Analysis.',button('new-scan','New scan','plus',true))+
    `<div class="stats operation-stats">${stats.map(([label,value,caption])=>`<div class="stat"><span class="stat-top">${esc(label)}</span><strong>${Number(value).toLocaleString()}</strong><small>${esc(caption)}</small></div>`).join('')}</div>`+
    `<section class="panel"><div class="panel-header"><div><h2>${tr('Start a network scan')}</h2><p>${tr('Scope, exclusions, TCP ports and discovery options stay visible before anything runs.')}</p></div>${button('new-scan','Open the full wizard','plus',true)}</div>
     <div class="panel-body"><p>${tr('The full wizard selects TCP profiles, UDP discovery, host liveness, protocol checks, vulnerability scanning, credential auditing and a scheduled start. The bounded form below previews the scope and queues the same engine with safe defaults.')}</p>
     <p class="muted">${tr('Service identification and technology detection always run. Vulnerability scanning is optional and enabled by default in the wizard.')}</p>
     <div class="actions">${button('new-scan','New scan task','plus',true)}${button('go-analysis','Open analysis','analysis')}</div></div></section>`+
    (typeof safeScanForm==='function'?safeScanForm():'')+
    `<section class="panel space-top"><div class="panel-header"><div><h2>${tr('Recent network scans')}</h2><p>${tr('Latest TCP/UDP discovery tasks in this scope.')}</p></div>${button('go-tasks','View all tasks','arrow')}</div>${networkTasks.length?table(['Task / scope','Status','Last activity','Progress','Services','Next action'],networkTasks.map(task=>`<tr class="${['running','paused','queued'].includes(task.status)?'task-row-live':''}"><td><button class="text-link" data-action="task-detail" data-id="${attr(task.id)}"><strong>${esc(task.name)}</strong></button><small class="mono">${esc(task.targets.slice(0,55))}${task.targets.length>55?'…':''}</small></td><td>${badge(task.status)}${task.status==='running'&&task.phase?`<small>${esc(localizeText(task.phase))}</small>`:''}</td><td><div class="task-timing">${taskTiming(task)}</div></td><td>${scanProgressBar(task)}</td><td>${networkServicePreview(task)}</td><td>${nextScanAction(task)}</td></tr>`),'task-table'):empty('tasks','No network scans in this scope','Open the wizard to define a target scope, or change the filters.',button('new-scan','Create a scan task','plus',true))}</section>`;
}
function taskTiming(task){
  if(task.status==='queued'&&task.scheduled_at)return `<span>${tr('Scheduled')}</span><time class="mono">${date(task.scheduled_at)}</time>`;
  return `<span>${tr(task.finished_at?'Finished':'Created')}</span><time class="mono">${date(task.finished_at||task.created_at)}</time>`;
}
function nextScanAction(task){
  const keep=`data-id="${attr(task.id)}" data-keep-visible="1"`;
  if(task.status==='completed'&&['waiting_scan','queued','running','blocked_policy'].includes(task.ad_follow_up?.status)){
    return button('task-stop','Stop scan','stop',false,keep);
  }
  if(task.status==='running'){
    return `${button('task-pause','Pause scan','pause',false,keep)}${button('task-stop','Stop scan','stop',false,keep)}`;
  }
  if(task.status==='paused'){
    return `${button('task-resume','Resume scan','play',false,keep)}${button('task-stop','Stop scan','stop',false,keep)}`;
  }
  if(task.status==='queued'){
    return button('task-stop','Stop scan','stop',false,keep);
  }
  return button('task-detail','Inspect results','arrow',false,`data-id="${attr(task.id)}"`);
}
function recentTasks(){
  const tasks=selectedTasks().filter(t=>matches(t.name,t.targets)).slice().sort((a,b)=>b.created_at-a.created_at).slice(0,4);
  if(!tasks.length)return empty('tasks',state.tasks.length?'No matching tasks':'Your workspace starts here',state.tasks.length?'Try a different search.':'Create a scan or import a previous Cumo export to start building your network inventory.',button('new-scan','Create your first scan','plus',true));
  return table(['Task / scope','Status','Last activity','Assets','Next action'],tasks.map(t=>`<tr class="${['running','paused','queued'].includes(t.status)?'task-row-live':''}"><td><button class="text-link" data-action="task-detail" data-id="${attr(t.id)}"><strong>${esc(t.name)}</strong></button><small class="mono">${esc(t.targets)}</small>${['running','paused','queued'].includes(t.status)?scanProgressBar(t,{compact:true}):''}</td><td>${badge(t.status)}${t.status==='running'&&t.phase?`<small>${esc(localizeText(t.phase))}</small>`:''}</td><td><div class="task-timing">${taskTiming(t)}</div></td><td class="mono">${t.assets.length}</td><td>${nextScanAction(t)}</td></tr>`),'task-table');
}

function assetsView(){return assetInventoryView()+localLinkPanel();}
function assetInventoryView(){const filtered=assets().filter(matchesInventoryFilters);return heading('Asset inventory','Target records, responding services, and scoped discovery evidence.',button('csv','Export CSV','download')+button('new-scan','New scan','plus',true))+protocolFilterChipBar()+`<section class="panel">${toolbar('',`<span class="muted">${countLabel(filtered.length,'asset record')}</span>`)}${filtered.length?table(['Host / address','Services','Tags','Source task','Owner','Environment','Source observation',''],filtered.map(a=>`<tr><td><div class="table-name"><span class="icon-box">${assetIdentityIcon(a)}</span><div><button class="text-link mono" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)}>${esc(a.host)}</button><small>${a.services.length} open TCP port${a.services.length===1?'':'s'} · ${(a.discovery?.udp||[]).filter(udpConfirmed).length} UDP replies${!a.services.length&&!discoveryResponded(a)?' · unverified target':''}</small></div></div></td><td>${a.services.slice(0,4).map(s=>serviceStackButton(s,a.taskId,a.host,'tag port-tag')).join('')}${a.services.length>4?`<button class="text-link" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)}>+${a.services.length-4} ${tr('services')}</button>`:''}</td><td>${a.tags?a.tags.split(',').map(t=>`<span class="tag">${esc(t.trim())}</span>`).join(''):'<span class="muted">—</span>'}</td><td>${esc(a.taskName)}</td><td>${esc(currentOwner(a.host))}</td><td>${esc(tr(currentProfileField(a.host,'environment')))}</td><td class="mono">${date(state.tasks.find(t=>t.id===a.taskId)?.finished_at||state.tasks.find(t=>t.id===a.taskId)?.created_at)}</td><td><button class="icon-button" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)} aria-label="Inspect ${attr(a.host)}">${icon('arrow')}</button></td></tr>`),'asset-register'):empty('assets',query?'No matching assets':'No assets discovered yet',query?'Search by host, service, port, tag or task name.':'Run a scan to discover hosts with open TCP ports, or import a previous export.',button('new-scan','Discover assets','plus',true))}</section>`;}

let nvdLogExpanded=false;
const nvdPhases={idle:'Not started',loading:'Loading verified cache',checking:'Checking feed metadata',downloading:'Downloading annual feed',verifying:'Verifying archive integrity',importing:'Importing vulnerability records',unchanged:'Feed already current',updated:'Annual feed updated',cache_invalid:'Cache needs repair',year_failed:'Annual update failed',ready:'NVD catalog is current',partial:'NVD update incomplete',error:'NVD update failed'};
function nvdMirrorContents(){
  const m=state.vulnerability_intel_status?.mirror||{};
  const checked=Math.min(Number(m.checked_years)||0,Number(m.total_years)||0);
  const total=Number(m.total_years)||0;
  const received=Math.max(0,Number(m.received_bytes)||0),expected=Math.max(0,Number(m.expected_bytes)||0);
  const percent=expected?Math.min(100,Math.floor(received/expected*100)):0;
  const phase=tr(nvdPhases[m.phase]||'Not started');
  const mib=bytes=>(bytes/1048576).toLocaleString(undefined,{maximumFractionDigits:1});
  return `<div class="panel-header"><div><h3>Automatic full NVD catalog</h3><p>The full NVD catalog is checked at every server startup. Only changed annual feeds are downloaded again.</p></div><button class="button primary" type="button" data-action="vulnerability-update-nvd" ${m.running?'disabled':''}>${icon('refresh')}<span>${m.running?'NVD update in progress':'Update NVD now'}</span></button></div>
    <div role="status" aria-live="polite"><strong>${esc(phase)}${m.current_year?' · '+Number(m.current_year):''}</strong> · <span>Years checked:</span> ${checked}/${total} · <span>Cached years:</span> ${Number(m.cached_years)||0}/${total}</div>
    <div class="progress space-top" role="progressbar" aria-label="Annual feeds checked" aria-valuemin="0" aria-valuemax="${total||1}" aria-valuenow="${checked}"><i style="width:${total?checked/total*100:0}%"></i></div>
    ${m.phase==='downloading'?`<p><span>Downloaded:</span> ${mib(received)} / ${mib(expected)} MiB · ${percent}%</p><div class="progress" role="progressbar" aria-label="Current NVD download" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${percent}"><i style="width:${percent}%"></i></div>`:''}
    ${m.phase==='importing'?`<p><span>CVEs processed in this feed:</span> ${Number(m.processed_cves||0).toLocaleString()}</p>`:''}
    <p><strong>${Number(m.source_cves||0).toLocaleString()}</strong> <span>source CVEs retained</span> · <strong>${Number(m.indexed_cves||0).toLocaleString()}</strong> <span>CVEs with supported detectors</span> · <strong>${Number(m.ranges||0).toLocaleString()}</strong> <span>product/version ranges</span></p>
    <p><span>Last successful full update:</span> ${m.last_success?date(m.last_success):tr('Never')} · <span>${m.catalog_complete?'All annual feeds are available':'Full catalog is not yet available'}</span></p>
    ${(m.errors||[]).length?`<div class="notice"><strong>NVD update needs attention. Previously verified data remains available.</strong><ul>${m.errors.map(e=>`<li>${esc(e)}</li>`).join('')}</ul></div>`:''}
    <details id="nvd-update-details" ${nvdLogExpanded?'open':''}><summary>NVD update log</summary><div class="event-timeline nvd-update-log" id="nvd-update-log" role="log" aria-live="off" aria-label="NVD update log">${(m.log||[]).map(e=>`<div class="log-row"><span><strong>${e.year?Number(e.year)+' · ':''}${esc(tr(nvdPhases[e.phase]||e.phase))}</strong><br>${esc(tr(e.detail))}</span><small>${date(e.timestamp)}</small></div>`).join('')||`<p>${tr('No NVD update events yet.')}</p>`}</div></details>`;
}
function nvdMirrorView(){return `<div id="nvd-live-update">${nvdMirrorContents()}</div>`;}
function updateNvdLive(){const root=document.getElementById('nvd-live-update');if(!root)return;const log=document.getElementById('nvd-update-log');const top=log?.scrollTop||0;const atBottom=log?log.scrollHeight-log.clientHeight-top<24:true;root.innerHTML=nvdMirrorContents();localizeDom(root);const next=document.getElementById('nvd-update-log');if(next)next.scrollTop=atBottom?next.scrollHeight:top;}
function stateWithoutMirror(value){return {...value,nuclei_status:null,vulnerability_intel_status:{...value.vulnerability_intel_status,mirror:null}};}
function nvdView(){return heading('NVD catalog','Download the vulnerability catalog, check freshness and follow updates live.')+vulnerabilityIntelligencePanel()+(typeof detectionPanel==='function'?detectionPanel():'');}
function vulnerabilityIntelligencePanel(){const s=state.vulnerability_intel_status||{};return `<section class="panel space-top"><div class="panel-header"><div><h2>Version-based CVE intelligence</h2><p>NVD refreshes at startup and every six hours. Missing annual feeds use bundled public advisories from November 26, 2026. The November 25 CISA KEV snapshot supplies priority until a KEV catalog is imported. Observed package versions can also query OSV during scans.</p></div><span class="badge outline">NVD CVE 2.0</span></div><div class="panel-body">${nvdMirrorView()}<h3 class="space-top">Additional manual intelligence</h3><p>${Number(s.records||0).toLocaleString()} product/version ranges · ${Number(s.kev_ids||0).toLocaleString()} KEV identifiers · ${Number(s.kev_matches||0).toLocaleString()} matched KEV CVEs · ${Number(s.epss_scores||0).toLocaleString()} EPSS scores</p><p>Last NVD import: ${s.nvd_imported_at?date(s.nvd_imported_at):'Never'} · Last CISA KEV import: ${s.kev_imported_at?date(s.kev_imported_at):'Never'} · Last EPSS import: ${s.epss_imported_at?date(s.epss_imported_at):'Never'}</p><div class="actions"><input id="vulnerability-nvd-file" type="file" accept=".json,application/json" hidden><button class="button" data-action="vulnerability-import-nvd">Import NVD CVE 2.0 JSON</button><input id="vulnerability-kev-file" type="file" accept=".json,application/json" hidden><button class="button" data-action="vulnerability-import-kev">Import CISA KEV JSON</button><button class="button" data-action="vulnerability-update-kev">Fetch current CISA KEV</button><input id="vulnerability-epss-file" type="file" accept=".csv,text/csv" hidden><button class="button" data-action="vulnerability-import-epss">Import EPSS CSV</button><button class="button" data-action="vulnerability-update-epss">Fetch current FIRST EPSS</button></div><div class="field-row space-top"><div class="field"><label for="vulnerability-search">NVD vendor/product search</label><input id="vulnerability-search" maxlength="160" placeholder="Apache HTTP Server, nginx, OpenSSH"></div><button class="button" type="button" data-action="vulnerability-search-nvd">Search NVD (up to 2,000 results)</button></div><p><a href="https://nvd.nist.gov/developers/vulnerabilities" target="_blank" rel="noopener noreferrer">NVD API documentation</a> · <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA KEV catalog</a> · <a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer">FIRST EPSS</a> · <a href="https://osv.dev/" target="_blank" rel="noopener noreferrer">OSV</a></p><small>All CVEs are retained in the full source mirror. Automatic detectors use supported application CPE conditions; compound or unsupported platform conditions are skipped. Product/version matches remain candidates. EPSS and KEV are triage signals, not exploit proof. OSV runs only when a package ecosystem, name and version are observed. Manual imports have a 16 MiB file limit and 20,000 range limit; these do not limit the full mirror. EPSS CSV imports allow up to 48 MiB.</small><p class="error-inline" id="vulnerability-intel-error" role="status" aria-live="polite"></p></div></section>`;}
// Triage states are stored as snake_case; the UI shows them capitalized so the
// existing 'Open'/'Not applicable' dictionary keys apply instead of raw values.
const TRIAGE_LABELS={open:'Open',reviewed:'Reviewed',accepted:'Accepted',resolved:'Resolved',not_applicable:'Not applicable'};
function findingsView(){const filtered=findings().filter(f=>matches(f.title,f.host,f.taskName,f.rule_id)&&(severityFilter==='all'||f.severity===severityFilter)&&(statusFilter==='all'||f.status===statusFilter)&&(confidenceFilter==='all'||findingConfidenceBucket(f)===confidenceFilter));return heading('Findings & exposure','Review observations, inspect evidence, and track your decisions.',button('go-nvd','NVD catalog & updates','download',true)+button('go-rules','View detection rules','rules'))+`<div class="notice">${icon('info')}<span>Built-in rules flag exposed services. An open port does not establish exploitability, missing authentication, or a confirmed CVE. ${tr('Demoted confidence keeps the candidate but lowers trust when the platform conflicts, the version looks distro-specific, or the vendor was not observed.')}</span></div>${priorityDistribution()}<section class="panel">${toolbar(`<select id="severity-filter" aria-label="Filter by severity"><option value="all">All severities</option>${['critical','high','medium','low','info'].map(s=>`<option value="${s}" ${s===severityFilter?'selected':''}>${tr(s)}</option>`).join('')}</select><select id="status-filter" aria-label="Filter by finding status"><option value="all">All statuses</option>${['open','reviewed','accepted','resolved','not_applicable'].map(s=>`<option value="${s}" ${s===statusFilter?'selected':''}>${tr(TRIAGE_LABELS[s])}</option>`).join('')}</select><select id="confidence-filter" aria-label="Filter by confidence"><option value="all" ${confidenceFilter==='all'?'selected':''}>All confidence</option><option value="high" ${confidenceFilter==='high'?'selected':''}>High confidence</option><option value="demoted" ${confidenceFilter==='demoted'?'selected':''}>Demoted candidates</option></select>`,`<span class="muted">${countLabel(filtered.length,'finding')}</span>`)}${filtered.length?table(['Finding','Severity','Affected endpoint','Triage','Owner','Effective SLA deadline','Source observation',''],filtered.map(f=>`<tr><td><button class="text-link" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}"><strong>${esc(f.title)}</strong></button><small>${esc(f.rule_id)}</small>${f.vulnerability_id?`<small>${esc(f.finding_type)} · CVSS ${esc(f.cvss_score??'n/a')}${f.known_exploited?' · CISA KEV':''}${f.epss_score!=null?` · EPSS ${Number(f.epss_score).toFixed(3)}`:''}</small><span class="badge ${findingConfidenceBucket(f)==='demoted'?'outline muted-badge':'outline'}">${esc(tr('Confidence'))}: ${esc(f.confidence)}</span>`:''}</td><td>${badge(f.severity)}</td><td class="mono">${esc(f.host)}:${f.port}</td><td>${badge(f.status)}</td><td>${esc(currentOwner(f.host))}</td><td class="mono">${date(findingCaseFor(f.taskId,f.id)?.sla?.deadline||findingCaseFor(f.taskId,f.id)?.due_at)}</td><td class="mono">${date(state.tasks.find(t=>t.id===f.taskId)?.finished_at||state.tasks.find(t=>t.id===f.taskId)?.created_at)}</td><td><button class="icon-button" data-action="finding-detail" data-task="${attr(f.taskId)}" data-id="${attr(f.id)}" aria-label="Inspect ${attr(f.title)}">${icon('arrow')}</button></td></tr>`),'finding-register'):empty('shield','No findings in this view','All supported exposure checks run automatically. Adjust your filters or inspect a completed task.')}</section>`;}

// Target input validation shared by the normal scan dialog and the web scan
// launcher. It mirrors the Rust acceptance rules closely enough to reject bad
// input while the operator types, instead of waiting for the prepare/enqueue
// request to fail. DNS resolution and network access never happen here.
const TARGET_MAX_LENGTH=2048;
function targetIsIpv4(value){
  const parts=String(value??'').split('.');
  if(parts.length!==4)return false;
  return parts.every(part=>/^(0|[1-9]\d{0,2})$/.test(part)&&Number(part)<=255);
}
function targetIsIpv6(value){
  const text=String(value??'');
  if(!text.includes(':')||text.includes('%'))return false;
  try{new URL(`http://[${text}]`);return true;}catch{return false;}
}
function targetIsIp(value){return targetIsIpv4(value)||targetIsIpv6(value);}
function targetHostIssue(host){
  const raw=String(host??'');
  const value=raw.startsWith('[')&&raw.endsWith(']')?raw.slice(1,-1):raw;
  if(!value)return 'Enter an IPv4/IPv6 address, a domain name or an HTTP(S) URL.';
  if(targetIsIp(value))return '';
  if(value.length>253)return 'A host name is longer than 253 characters.';
  if(value.split('.').some(label=>!label||label.length>63||label.startsWith('-')||label.endsWith('-')||!/^[a-z0-9-]+$/i.test(label)))return 'Use an IPv4/IPv6 address, a domain name or an HTTP(S) URL.';
  if(/^[0-9.]+$/.test(value))return 'Invalid IPv4 address.';
  return '';
}
function targetUrlIssue(value){
  if(value.length>2048)return 'A target is longer than 2048 characters.';
  const marker=value.indexOf('://');
  const scheme=value.slice(0,marker).toLowerCase();
  if(!['http','https'].includes(scheme))return 'Only http:// and https:// URLs are supported.';
  if(value.includes('#')||value.includes('\\')||/\s/.test(value)||!/^[\x21-\x7e]+$/.test(value))return 'URLs must use printable ASCII without whitespace, fragments or backslashes.';
  const rest=value.slice(marker+3);
  const boundary=rest.search(/[/?]/);
  const split=boundary<0?rest.length:boundary;
  const origin=rest.slice(0,split);
  if(origin.includes('@'))return 'Credentials in target URLs are not allowed.';
  let tail='';
  if(origin.startsWith('[')){
    const end=origin.indexOf(']');
    if(end<0)return 'Unclosed IPv6 URL authority.';
    if(!targetIsIpv6(origin.slice(1,end)))return 'Invalid IPv6 URL authority.';
    tail=origin.slice(end+1);
  }else{
    const firstColon=origin.indexOf(':'),lastColon=origin.lastIndexOf(':');
    if(firstColon>=0&&firstColon!==lastColon)return 'IPv6 URL authorities must be bracketed ([::1]).';
    const issue=targetHostIssue(lastColon>=0?origin.slice(0,lastColon):origin);
    if(issue)return issue;
    tail=lastColon>=0?origin.slice(lastColon):'';
  }
  if(tail){
    if(!tail.startsWith(':'))return 'Invalid URL authority.';
    const port=tail.slice(1);
    if(!/^\d+$/.test(port)||Number(port)<1||Number(port)>65535)return 'URL port must be between 1 and 65535.';
  }
  const path=rest.slice(split);
  for(let index=0;index<path.length;index+=1){
    if(path[index]==='%'&&(index+2>=path.length||!/^[0-9a-f]{2}$/i.test(path.slice(index+1,index+3))))return 'Invalid URL percent encoding.';
  }
  return '';
}
function scanTargetIssue(value){
  const raw=String(value??'');
  if(!raw)return 'Enter an IPv4/IPv6 address, a domain name, a network or an HTTP(S) URL.';
  if(raw.length>2048)return 'A target is longer than 2048 characters.';
  if(/[\u0000-\u0020]/.test(raw))return 'Targets must not contain whitespace or control characters.';
  if(raw.includes('://'))return targetUrlIssue(raw);
  if(raw.includes('*')){
    const octets=raw.split('.');
    if(octets.length!==4)return 'IPv4 wildcard targets require four octets.';
    for(const octet of octets){
      if(octet==='*')continue;
      const [first,last]=octet.split('-').map(Number);
      if(!/^\d{1,3}(-\d{1,3})?$/.test(octet)||first>255||last>255||last<first)return 'Invalid IPv4 wildcard target.';
    }
    return '';
  }
  if(raw.includes('/')){
    const [address,prefix,...extra]=raw.split('/');
    if(extra.length||!address)return 'Invalid network target.';
    if(!targetIsIp(address))return 'CIDR and netmask targets require an IP address.';
    if(targetIsIpv4(address)){
      if(prefix.includes('.')){
        if(!targetIsIpv4(prefix))return 'Invalid IPv4 netmask.';
        const mask=prefix.split('.').reduce((value,octet)=>(value<<8)|Number(octet),0)>>>0;
        const length=mask===0?0:32-Math.log2((~mask>>>0)+1);
        if(!Number.isInteger(length)||((mask<<length)>>>0)!==mask)return 'IPv4 netmask must be contiguous.';
      }else if(!/^\d{1,2}$/.test(prefix)||Number(prefix)>32){
        return 'IPv4 CIDR prefix must be /0 through /32.';
      }
    }else if(!/^\d{1,3}$/.test(prefix)||Number(prefix)>128){
      return 'IPv6 CIDR prefix must be /0 through /128.';
    }
    return '';
  }
  if(/^\d{1,3}(\.\d{1,3}){3}-/.test(raw)||/^\d{1,3}(\.\d{1,3}){3}-[a-z0-9]/i.test(raw)){
    const [first,last]=raw.split(/-/,2);
    if(!targetIsIpv4(first))return 'Invalid IPv4 range start.';
    if(!targetIsIpv4(last)&&!(/^\d{1,3}$/.test(last)&&Number(last)<=255))return 'Invalid IPv4 range end.';
    if(targetIsIpv4(last)&&targetIsIpv4(first)&&first.split('.').reduce((value,octet)=>(value<<8)|Number(octet),0)>(last.split('.').reduce((value,octet)=>(value<<8)|Number(octet),0)))return 'IP ranges must be ascending.';
    return '';
  }
  if(/^[0-9a-f:]+-[0-9a-f:]+$/i.test(raw)&&raw.includes('::')){
    const [first,last]=raw.split('-');
    return targetIsIpv6(first)&&targetIsIpv6(last)?'':'IPv6 ranges require full IPv6 endpoints.';
  }
  if(raw.includes('?'))return 'Enter an http(s) URL to include a query string.';
  const slash=raw.indexOf('/');
  const host=slash>=0?raw.slice(0,slash):raw,path=slash>=0?raw.slice(slash):'/';
  const issue=targetHostIssue(host);
  if(issue)return issue;
  if(targetIsIp(host)&&path!=='/')return 'Enter an http(s) URL to combine an IP address with a path.';
  return '';
}
function webTargetIssue(value){
  const raw=String(value??'');
  if(!raw)return 'Enter an IPv4/IPv6 address, a domain name or an HTTP(S) URL.';
  if(raw.length>2048)return 'A target is longer than 2048 characters.';
  if(/[\u0000-\u0020]/.test(raw))return 'Targets must not contain whitespace or control characters.';
  if(raw.includes('://'))return targetUrlIssue(raw);
  if(raw.includes('*'))return 'Wildcard hosts are not supported; enter one explicit host.';
  if(raw.includes('@'))return 'Credentials in target URLs are not allowed.';
  if(raw.includes('#'))return 'Fragments are not allowed in the target.';
  if(raw.includes('\\'))return 'Target must not contain backslashes.';
  if(raw.includes('?'))return 'Enter an http(s) URL to include a query string.';
  if(raw.includes('%'))return 'Percent-encoded target paths are not supported; use literal ASCII paths.';
  const slash=raw.indexOf('/');
  const host=slash>=0?raw.slice(0,slash):raw,path=slash>=0?raw.slice(slash):'/';
  const issue=targetHostIssue(host);
  if(issue)return issue;
  if(targetIsIp(host)&&path!=='/')return 'Enter an http(s) URL to combine an IP address with a path.';
  if(path.includes('//'))return "Target path must not contain empty segments ('//').";
  if(path.split('/').some(segment=>segment==='..'))return "Target path must not contain parent traversal ('..').";
  return '';
}
function splitScanTargetText(text){
  const values=[];
  for(const token of String(text??'').split(/\s+/)){
    if(!token)continue;
    if(token.includes('://'))values.push(token.replace(/[,;]+$/,''));
    else values.push(...token.split(/[,;]+/).filter(Boolean));
  }
  return values;
}
function targetListIssue(text,validator=scanTargetIssue){
  for(const target of splitScanTargetText(text)){
    const issue=validator(target);
    if(issue)return `${issue} (${target})`;
  }
  return '';
}
function setTargetInputState(input,errorId,message){
  if(!input)return;
  if(typeof input.setCustomValidity==='function')input.setCustomValidity(message||'');
  if(typeof input.setAttribute==='function')input.setAttribute('aria-invalid',message?'true':'false');
  if(input.classList&&typeof input.classList.toggle==='function')input.classList.toggle('input-invalid',Boolean(message));
  const error=document.getElementById(errorId);
  if(error&&'textContent' in error)error.textContent=message||'';
}
function updateScanTargetValidation(){
  const targets=document.getElementById('scan-targets');
  const exclusions=document.getElementById('scan-exclusions');
  const targetMessage=targets?targetListIssue(targets.value):'';
  const exclusionMessage=exclusions?targetListIssue(exclusions.value):'';
  setTargetInputState(targets,'scan-target-error',targetMessage);
  setTargetInputState(exclusions,'scan-exclusion-error',exclusionMessage);
  return targetMessage||exclusionMessage;
}
function webScanTargetValidationMessage(text=webScanDraft.targets){
  let targets=[];
  try{targets=parseWebScanTargetText(text);}catch(error){return error.message;}
  for(const target of targets){
    const issue=webTargetIssue(target);
    if(issue)return `${issue} (${target})`;
  }
  if(targets.length>WEB_SCAN_MAX_TARGETS)return 'A web scan supports at most 1000 targets.';
  return '';
}
function updateWebScanTargetValidation(){
  const input=document.getElementById('web-scan-targets');
  if(!input)return '';
  const message=webScanTargetValidationMessage(input.value);
  setTargetInputState(input,'web-scan-target-error',message);
  // A malformed value blocks the launcher; an empty one stays enabled and is
  // rejected with a message when Preview or Start is pressed.
  for(const action of ['web-scan-start','web-scan-preview']){
    const control=document.querySelector(`[data-action="${action}"]`);
    if(control&&'disabled' in control)control.disabled=Boolean(message)||webScanBusy;
  }
  return message;
}
// Dedicated web scan page. It reads existing task/finding records and the prepare
// contract; it never constructs a task payload beyond the documented prepare body.
const WEB_SCAN_MARKERS=new Set(['web','web_scan','web-scan','web scan','webscan']);
const WEB_SCAN_PAGE_SIZE=25;
const WEB_SCAN_MAX_TARGETS=1000;
const WEB_SCAN_MAX_NAME_LENGTH=120;
const WEB_SCAN_MAX_TARGET_LENGTH=2048;
const WEB_SCAN_MAX_FILE_BYTES=1024*1024;
const WEB_SCAN_MAX_FILE_LINES=1000;
const WEB_SCAN_TASK_MEMORY_LIMIT=50;
const WEB_SCAN_FEED_LIMIT=10;
// Profile policy mirrors the prepare contract. `full` enables every detection family
// that needs no operator fixture; stored-XSS and XXE fixtures stay opt-in elsewhere.
const WEB_SCAN_PROFILES=[
  ['full','Full automated scan'],
  ['deep','Deep bounded scan of the supplied paths'],
  ['discovery','Crawl and path discovery only'],
  ['headers','Headers/cookie policy only'],
  ['passive','Passive response review'],
  ['api','API security review'],
  ['quick','Quick bounded scan'],
  ['owasp','OWASP-oriented review'],
  ['xss','XSS only'],
  ['sqli','SQL injection only'],
  ['sql_diff','SQL error-based differential only'],
  ['sql_timing','SQL timing only'],
  ['traversal','Path traversal only'],
  ['template','Template checks only'],
  ['nosql','NoSQL injection only'],
  ['ssrf','SSRF only'],
  ['xss_execution','XSS execution only'],
  ['command','Command injection only'],
  ['ldap','LDAP injection only'],
  ['xpath','XPath injection only'],
  ['crlf','CRLF injection only'],
  ['redirect','Open redirect only']
];
Object.assign(trText,{
 'Passive response review':'Pasif yanıt incelemesi','API security review':'API güvenlik incelemesi','Quick bounded scan':'Hızlı sınırlı tarama','OWASP-oriented review':'OWASP odaklı inceleme',
 'Deep bounded scan of the supplied paths':'Verilen yollarda derin sınırlı tarama',
 'Every implemented family runs against the supplied paths only, with per-target limits.':'Uygulanmış her aile yalnızca verilen yollarda, hedef başına sınırlarla çalışır.',
 'Discovery and selected checks run in batches as new inputs are found.':'Yeni girdiler bulundukça keşif ve seçili kontroller gruplar halinde çalışır.',
 'Discovery and checks use the profile budgets.':'Keşif ve kontroller profil bütçeleriyle çalışır.',
 'Profile budgets':'Profil bütçeleri','pages':'sayfa','requests':'istek','seconds':'saniye',
 'Input reflection':'Girdi yansıması','Reflected HTML markup':'Yansıtılan HTML işaretlemesi','SQL errors':'SQL hataları',
 'Discovery requests and passive response checks; injection checks are disabled.':'Keşif istekleri ve pasif yanıt kontrolleri çalışır; enjeksiyon kontrolleri kapalıdır.',
 'Reviews discovered API query inputs and eligible declared GET operations. Role and business-logic checks require configured test sessions.':'Keşfedilen API sorgu girdilerini ve uygun tanımlanmış GET işlemlerini inceler. Rol ve iş mantığı kontrolleri yapılandırılmış test oturumları gerektirir.',
 'A bounded discovery and verification pass. Remaining work is unassessed when a budget is reached.':'Sınırlı keşif ve doğrulama geçişidir. Bütçe dolduğunda kalan işler değerlendirilmemiş olarak kalır.',
 'Runs the supported automated families. This profile is a review aid, not complete OWASP coverage or compliance certification.':'Desteklenen otomatik kontrol ailelerini çalıştırır. İncelemeye yardımcı olur; tam OWASP kapsamı veya uyumluluk sertifikası sağlamaz.'
});
const WEB_SCAN_FAMILIES=['headers','xss','sqli','sql_diff','sql_timing','traversal','template','nosql','ssrf','xss_execution','command','ldap','xpath','crlf','redirect'];
const WEB_SCAN_FAMILY_LABELS={passive_policy:'Headers/cookie policy',reflection:'Input reflection',markup:'Reflected HTML markup',sql:'SQL errors',headers:'Headers/cookie policy',xss:'XSS',sqli:'SQL injection',sql_diff:'SQL error-based differential',sql_timing:'SQL timing',traversal:'Path traversal',template:'Template checks',nosql:'NoSQL injection',ssrf:'SSRF',xss_execution:'XSS execution',command:'Command injection',ldap:'LDAP injection',xpath:'XPath injection',crlf:'CRLF injection',redirect:'Open redirect'};
const WEB_SCAN_PROFILE_FAMILIES={full:WEB_SCAN_FAMILIES,discovery:[],passive:['passive_policy'],api:['passive_policy','sql','sql_diff','nosql','ssrf','command','crlf'],quick:['reflection','sql','crlf'],redirect:['redirect'],owasp:['passive_policy','reflection','markup','sql','sql_diff','traversal','template','nosql','ssrf','xss_execution','command','crlf','redirect']};
const WEB_SCAN_PROFILE_DETAILS={
  passive:'Discovery requests and passive response checks; injection checks are disabled.',
  api:'Reviews discovered API query inputs and eligible declared GET operations. Role and business-logic checks require configured test sessions.',
  quick:'A bounded discovery and verification pass. Remaining work is unassessed when a budget is reached.',
  owasp:'Runs the supported automated families. This profile is a review aid, not complete OWASP coverage or compliance certification.'
};
for(const [profile] of WEB_SCAN_PROFILES)if(!Object.prototype.hasOwnProperty.call(WEB_SCAN_PROFILE_FAMILIES,profile))WEB_SCAN_PROFILE_FAMILIES[profile]=[profile];
let webScanWorkspace='';
let webScanTaskId='';
let webScanKnownTaskIds=[];
let webScanPreview=null;
let webScanError='';
let webScanBusy=false;
let webScanReportBusy=false;
let webScanPollTimer=null;
let webScanRequestGeneration=0;
function webScanDraftDefaults(){return {name:'',targets:'',scheme:'auto',port:'',nuclei:false,profile:'full'};}
function webScanFilterDefaults(taskId=''){return {task:taskId,search:'',source:'all',severity:'all',status:'all',family:'all',sort:'severity',dir:'asc',page:0};}
let webScanDraft=webScanDraftDefaults();
let webScanFilters=webScanFilterDefaults();
function webScanProfileKeys(){return WEB_SCAN_PROFILES.map(([value])=>value);}
function webScanProfileLabel(value){const match=WEB_SCAN_PROFILES.find(([key])=>key===value);return match?match[1]:String(value||'full');}
function webScanFamilyLabel(value){return WEB_SCAN_FAMILY_LABELS[value]||String(value);}
function webScanProfileFamilies(profile){
  const key=Object.prototype.hasOwnProperty.call(WEB_SCAN_PROFILE_FAMILIES,profile)?profile:'full';
  return WEB_SCAN_PROFILE_FAMILIES[key].slice();
}
function webScanUtf8Length(text){
  let bytes=0;
  for(const character of String(text??'')){const code=character.codePointAt(0);bytes+=code<0x80?1:code<0x800?2:code<0x10000?3:4;}
  return bytes;
}
// Targets are entered one per line, or separated with commas/semicolons. Tokens that
// contain `://` are kept whole so commas and semicolons inside a URL query or path are
// not mistaken for separators. Parsing is local only and never sends the raw text anywhere.
function parseWebScanTargetText(text){
  const targets=[],seen=new Set();
  const values=[];
  for(const token of String(text??'').split(/\s+/)){
    if(token.includes('://'))values.push(token.replace(/[,;]+$/,''));
    else values.push(...token.split(/[,;]+/));
  }
  for(const token of values){
    const value=token.trim();
    if(!value)continue;
    if(value.length>WEB_SCAN_MAX_TARGET_LENGTH)throw new Error(tr('A target is longer than 2048 characters.'));
    if(seen.has(value))continue;
    seen.add(value);targets.push(value);
  }
  return targets;
}
function parseWebScanTargetFile(text){
  const value=String(text??'');
  if(value.includes('\u0000'))throw new Error(tr('The selected file contains binary or NUL content.'));
  if(webScanUtf8Length(value)>WEB_SCAN_MAX_FILE_BYTES)throw new Error(tr('The selected file is larger than 1 MiB.'));
  let suspicious=0;
  for(const character of value){const code=character.codePointAt(0);if((code<32&&code!==9&&code!==10&&code!==13)||code===127||code===0xfffd)suspicious+=1;}
  if(value.length&&suspicious/value.length>0.05)throw new Error(tr('The selected file contains binary or NUL content.'));
  const declaredLines=value.split(/\r?\n/).filter(line=>line.trim()).length;
  if(declaredLines>WEB_SCAN_MAX_FILE_LINES)throw new Error(tr('The selected file has more than 1000 target lines.'));
  const targets=parseWebScanTargetText(value);
  if(!targets.length)throw new Error(tr('The selected file did not contain any targets.'));
  if(targets.length>WEB_SCAN_MAX_TARGETS)throw new Error(tr('A web scan supports at most 1000 targets.'));
  return targets;
}
function webScanTargetCount(text=webScanDraft.targets){
  try{return parseWebScanTargetText(text).length;}catch{return 0;}
}
function updateWebScanTargetCount(){
  const element=document.getElementById('web-scan-target-count');
  if(element&&'textContent' in element)element.textContent=String(webScanTargetCount());
}
async function readWebScanTargetFile(file){
  if(file.size>WEB_SCAN_MAX_FILE_BYTES)throw new Error(tr('The selected file is larger than 1 MiB.'));
  if(typeof file.text==='function')return file.text();
  if(typeof FileReader==='undefined')throw new Error(tr('This browser cannot read local files.'));
  return new Promise((resolve,reject)=>{
    const reader=new FileReader();
    reader.onerror=()=>reject(new Error(tr('The selected file could not be read.')));
    reader.onload=()=>resolve(String(reader.result??''));
    reader.readAsText(file);
  });
}
function appendWebScanTargets(targets){
  const merged=parseWebScanTargetText(webScanDraft.targets);
  for(const target of targets)if(!merged.includes(target))merged.push(target);
  if(merged.length>WEB_SCAN_MAX_TARGETS)throw new Error(tr('A web scan supports at most 1000 targets.'));
  webScanDraft.targets=merged.join('\n');
  const area=document.getElementById('web-scan-targets');
  if(area&&typeof area.value==='string')area.value=webScanDraft.targets;
  updateWebScanTargetCount();
  return merged.length;
}
// Created web-scan ids are remembered per workspace so reloads still recognise tasks
// whose custom name no longer carries the default prefix. Each workspace owns its key.
function webScanTaskMemoryKey(workspaceId=currentWorkspaceId()){return `cumo.webScanTaskIds.${workspaceId||'default'}`;}
function webScanRememberedTaskIds(workspaceId=currentWorkspaceId()){
  try{
    const parsed=JSON.parse(localStorage.getItem(webScanTaskMemoryKey(workspaceId))||'[]');
    if(!Array.isArray(parsed))return [];
    return parsed.filter(value=>typeof value==='string'&&value).slice(0,WEB_SCAN_TASK_MEMORY_LIMIT);
  }catch{return [];}
}
function rememberWebScanTaskId(id,workspaceId=currentWorkspaceId()){
  if(!id)return;
  const list=webScanRememberedTaskIds(workspaceId).filter(value=>value!==id);
  list.unshift(String(id));
  const bounded=list.slice(0,WEB_SCAN_TASK_MEMORY_LIMIT);
  try{localStorage.setItem(webScanTaskMemoryKey(workspaceId),JSON.stringify(bounded));}catch{}
  webScanKnownTaskIds=bounded;
}
function webScanStopPolling(){
  if(webScanPollTimer==null)return;
  if(typeof clearInterval==='function')clearInterval(webScanPollTimer);
  webScanPollTimer=null;
}
function resetWebScanView(){
  webScanWorkspace=currentWorkspaceId();webScanRequestGeneration+=1;
  webScanTaskId='';webScanKnownTaskIds=webScanRememberedTaskIds(webScanWorkspace);webScanPreview=null;webScanError='';webScanBusy=false;webScanReportBusy=false;
  webScanDraft=webScanDraftDefaults();webScanFilters=webScanFilterDefaults();webScanTab='overview';webScanLaunchOpen=false;webScanSiteSearch='';webScanSitePage=0;webScanSiteOrigin='all';
  webScanStopPolling();
}
function syncWebScanScope(){
  const workspace=currentWorkspaceId();
  if(webScanWorkspace!==workspace)resetWebScanView();
  if(webScanTaskId&&!state.tasks.some(task=>task.id===webScanTaskId))webScanTaskId='';
}
function isWebScanTask(task){
  if(!task)return false;
  if(task.web_scan||task.webScan||task.web_only===true||task.engine_only===true)return true;
  // The launcher names tasks "Web scan · <host>"; this survives reloads even when a run
  // produced no findings and no explicit marker field is present.
  if(String(task.name||'').trim().toLowerCase().startsWith('web scan ·'))return true;
  const marker=String(task.kind||task.task_kind||task.scan_kind||task.scan_type||task.mode||task.profile||'').toLowerCase();
  return WEB_SCAN_MARKERS.has(marker);
}
// Source tags are derived from the recorded finding type, never from a port or title.
function webScanFindingSource(finding){
  const type=String(finding?.finding_type||'');
  if(type==='nuclei_template_match')return 'nuclei';
  if(type.startsWith('web_'))return 'cumo';
  if(String(finding?.id||'').startsWith('nuclei-'))return 'nuclei';
  return '';
}
function webScanFindingFamily(finding){
  return String(finding?.rule_id||finding?.template_id||finding?.finding_type||'unknown');
}
function webScanFindingsFor(task){
  return (task?.findings||[]).map(finding=>({...finding,webScanSource:webScanFindingSource(finding),webScanFamily:webScanFindingFamily(finding)})).filter(finding=>finding.webScanSource);
}
function taskHasWebFindings(task){
  return (task?.findings||[]).some(finding=>webScanFindingSource(finding));
}
function webScanCandidateTasks(){
  const known=new Set(webScanKnownTaskIds);
  const active=task=>['running','paused','queued'].includes(task.status)?0:1;
  return state.tasks.filter(task=>known.has(task.id)||isWebScanTask(task)||taskHasWebFindings(task)).slice().sort((left,right)=>active(left)-active(right)||Number(right.created_at||0)-Number(left.created_at||0));
}
function currentWebScanTask(){
  let task=state.tasks.find(candidate=>candidate.id===webScanTaskId);
  if(!task){task=webScanCandidateTasks()[0]||null;webScanTaskId=task?.id||'';}
  return task;
}
function webScanTaskLabel(task){
  return `${String(task?.name||task?.id||'')} · ${String(task?.status||'')}`;
}
function webScanInputValue(id,fallback){
  const element=document.getElementById(id);
  return element&&typeof element.value==='string'?element.value:fallback;
}
function readWebScanForm(){
  const nucleiElement=document.getElementById('web-scan-nuclei');
  webScanDraft={
    name:webScanInputValue('web-scan-name',webScanDraft.name),
    targets:webScanInputValue('web-scan-targets',webScanDraft.targets),
    scheme:webScanInputValue('web-scan-scheme',webScanDraft.scheme),
    port:webScanInputValue('web-scan-port',webScanDraft.port),
    nuclei:nucleiElement&&typeof nucleiElement.checked==='boolean'?nucleiElement.checked:webScanDraft.nuclei,
    builds:webScanInputValue('web-scan-build-digests',webScanDraft.builds||''),
    profile:webScanInputValue('web-scan-profile',webScanDraft.profile)
  };
  // Editing the form invalidates a previously prepared request; a stale preview must not
  // be presented as the request that would be sent.
  webScanPreview=null;
  return webScanDraft;
}
function webScanRequestFromForm(){
  const draft=readWebScanForm();
  const targets=parseWebScanTargetText(draft.targets);
  if(!targets.length)throw new Error(tr('Enter at least one target. Use one target per line, or separate targets with commas or semicolons.'));
  for(const target of targets){
    const issue=webTargetIssue(target);
    if(issue)throw new Error(`${issue} (${target})`);
  }
  if(targets.length>WEB_SCAN_MAX_TARGETS)throw new Error(tr('A web scan supports at most 1000 targets.'));
  const name=String(draft.name||'').trim();
  if(name.length>WEB_SCAN_MAX_NAME_LENGTH)throw new Error(tr('The scan name must be 120 characters or fewer.'));
  const scheme=['auto','http','https'].includes(draft.scheme)?draft.scheme:'auto';
  const rawPort=String(draft.port||'').trim();
  let port=null;
  if(rawPort){
    port=Number(rawPort);
    if(!Number.isInteger(port)||port<1||port>65535)throw new Error(tr('Port must be a whole number between 1 and 65535.'));
  }
  const profile=webScanProfileKeys().includes(draft.profile)?draft.profile:'full';
  const digests=String(draft.builds||'').split(/\s+/).filter(Boolean);
  return {name:name||undefined,targets,scheme,port,nuclei:Boolean(draft.nuclei),profile,...(digests.length?{reviewed_build_sha256:digests}:{})};
}
async function prepareWebScanRequest(){
  const body=webScanRequestFromForm();
  const result=await api('/api/web-scan/prepare',body,30000);
  if(!result||typeof result!=='object'||!result.request||typeof result.request!=='object')throw new Error(tr('The prepare response did not include a task request.'));
  return result;
}
function webScanRequestIsCurrent(generation,workspace){
  return generation===webScanRequestGeneration&&workspace===currentWorkspaceId();
}
async function previewWebScan(){
  if(webScanBusy)return;
  const generation=webScanRequestGeneration,workspace=currentWorkspaceId();
  webScanBusy=true;webScanError='';render();
  try{
    const result=await prepareWebScanRequest();
    if(!webScanRequestIsCurrent(generation,workspace))return;
    webScanPreview=result;
    toast(tr('Web scan request prepared'));
  }catch(error){if(!webScanRequestIsCurrent(generation,workspace))return;webScanError=error.message;webScanPreview=null;}
  finally{if(generation===webScanRequestGeneration){webScanBusy=false;if(page==='web-scan')render();}}
}
async function startWebScan(statusElement=null){
  if(webScanBusy)return;
  const generation=webScanRequestGeneration,workspace=currentWorkspaceId();
  webScanBusy=true;webScanError='';webScanPreview=null;render();
  try{
    // The prepare response owns the task payload; it is posted unchanged.
    const prepared=await prepareWebScanRequest();
    if(!webScanRequestIsCurrent(generation,workspace))return;
    // Prepare is deliberately workspace-read-only, so enqueue-time policy and limit
    // checks run here before creating anything. This surfaces a rejection up front
    // instead of after the operator pressed Start.
    await api('/api/scan/preview',prepared.request,30000);
    if(!webScanRequestIsCurrent(generation,workspace))return;
    const created = await api('/api/tasks', prepared.request, 30000);
    if(!webScanRequestIsCurrent(generation,workspace))return;
    const id=created?.id||created?.task?.id||prepared.request?.id||'';
    if(!id)throw new Error(tr('The task response did not include a task id.'));
    webScanPreview=prepared;
    webScanTaskId=id;webScanLaunchOpen=false;webScanTab='overview';document.querySelector('.web-scan-new-draft')?.removeAttribute('open');
    rememberWebScanTaskId(id);
    if(!webScanKnownTaskIds.includes(id))webScanKnownTaskIds.unshift(id);
    webScanFilters=webScanFilterDefaults(id);
    await refresh();
    if(!webScanRequestIsCurrent(generation,workspace))return;
    toast(tr('Web scan queued'));
    // A launcher invoked from another page reports success in its own dialog.
    if(statusElement?.isConnected){dialog.close();render();}
  }catch(error){if(!webScanRequestIsCurrent(generation,workspace))return;webScanError=error.message;
    if(statusElement?.isConnected)statusElement.textContent=error.message;}
  finally{if(generation===webScanRequestGeneration){webScanBusy=false;if(page==='web-scan')render();}}
}
/// Start a web scan from another page: the draft owns every launcher value, so a
/// compact form can reuse the same prepare/enqueue path as the full launcher.
function webScanStartFromDraft(overrides, statusElement=null){
  webScanDraft={...webScanDraft,...overrides};
  webScanPreview=null;
  return startWebScan(statusElement);
}
function webScanTaskServices(task){
  return (task?.assets||[]).flatMap(asset=>(asset.services||[]).map(service=>({...service,host:asset.host})));
}
function webScanPageCount(task){
 if(!task||!Array.isArray(task.assets))return task?.live_scan?.web?.length?task.live_scan.web.reduce((sum,row)=>sum+Number(row.pages||0),0):null;
 const identities=new Set(),covered=new Set(),captures=new Set();
 for(const service of webScanTaskServices(task)){
  for(const page of service.web_pages||[])if(page?.url)captures.add(page.url);
  for(const report of service.fingerprint?.web_scans||[])for(const page of report.pages||[]){
   if(page.kind&&page.kind!=='page')continue;
   let url=page.url;try{if(!url&&report.origin&&page.path)url=new URL(page.path,report.origin).href;}catch{}
   if(url)covered.add(url);
   if(page.identity_hash)identities.add((report.origin||'')+'|'+page.identity_hash);else if(url)identities.add(url);
  }
 }
 for(const url of captures)if(!covered.has(url))identities.add(url);
 return Math.max(identities.size,(task.live_scan?.web||[]).reduce((sum,row)=>sum+Number(row.pages||0),0));
}
function webScanRequestCounts(task){
  if(!task)return null;
  let cumo=0,nuclei=0,reported=false;
  for(const service of webScanTaskServices(task))for(const report of service.fingerprint?.web_scans||[]){reported=true;cumo+=Number(report?.requests||0);}
  if(task.nuclei_report&&task.nuclei_report.requests!=null){nuclei=Number(task.nuclei_report.requests||0);if(nuclei>0||task.nuclei_report.status==='running')reported=true;}
  if(task.live_scan?.web?.length){reported=true;cumo=Math.max(cumo,task.live_scan.web.reduce((sum,row)=>sum+Number(row.requests||0),0));}
  return reported?{cumo,nuclei,total:cumo+nuclei}:null;
}
function webScanFindingCounts(task){
  if(!task||!Array.isArray(task.findings))return null;
  const findings=webScanFindingsFor(task);
  return {cumo:findings.filter(finding=>finding.webScanSource==='cumo').length,nuclei:findings.filter(finding=>finding.webScanSource==='nuclei').length,total:findings.length};
}
function webScanRecentFindings(task){
  const timestamp=finding=>Number(finding?.created_at??finding?.observed_at??finding?.detected_at??0)||0;
  return webScanFindingsFor(task).map((finding,index)=>({finding,index}))
    .sort((left,right)=>timestamp(right.finding)-timestamp(left.finding)||right.index-left.index)
    .slice(0,WEB_SCAN_FEED_LIMIT).map(entry=>entry.finding);
}
function webScanElapsed(task){
  const start=Number(task?.created_at||0),finished=Number(task?.finished_at||0);
  const end=finished||(['running','paused'].includes(task?.status)?Math.floor(Date.now()/1000):0);
  if(!start||!end||end<start)return '';
  const seconds=end-start,hours=Math.floor(seconds/3600),minutes=Math.floor((seconds%3600)/60),rest=seconds%60;
  return hours?`${hours}h ${minutes}m`:`${minutes}m ${rest}s`;
}
function webScanNotReported(){return `<span class="muted">${esc(tr('Not reported yet'))}</span>`;}
function webScanReported(value,render){
  if(value===undefined||value===null||value===''||(Array.isArray(value)&&!value.length))return webScanNotReported();
  return render?render(value):esc(String(value));
}
const WEB_SCAN_PHASES=[['queued','Queued'],['crawling','Crawler discovery'],['detection','Cumo security checks'],['completed','Completed']];
const WEB_SCAN_TERMINAL_STATUSES=['completed','failed','stopped','cancelled','canceled','interrupted','limited','partial'];
// Full-site discovery and verification alternate. Unknown phases do not establish coverage.
function webScanChecksStarted(task){
  return (task?.live_scan?.web||[]).some(row=>row.phase==='detection'||(row.families||[]).some(family=>['running','partial','evaluated'].includes(family.state)||Number(family.evaluated)>0));
}
function webScanPhaseIndex(task){
  const status=String(task?.status||'').toLowerCase();
  if(status==='completed')return 3;
  if(status==='queued')return 0;
  const live=task?.live_scan?.web||[];
  if(webScanChecksStarted(task)||live.some(row=>row.phase==='detection'))return 2;
  if(live.some(row=>['crawl','browser'].includes(row.phase)))return 1;
  const phase=String(task?.phase||'').toLowerCase();
  if(/detect|nuclei|assess|injection|crawl_done|scan/.test(phase))return 2;
  if(/crawl|discover|resolve|service|fingerprint|capture|screenshot|target/.test(phase))return 1;
  return ['running','paused'].includes(status)?1:0;
}
function webScanTerminalTone(status){
  if(status==='completed')return 'success';
  if(status==='failed')return 'error';
  return 'warning';
}
function webScanTimeline(task){
  const status=String(task?.status||'').toLowerCase();
  const index=webScanPhaseIndex(task);
  const terminal=WEB_SCAN_TERMINAL_STATUSES.includes(status);
  const steps=WEB_SCAN_PHASES.map(([key,defaultLabel],position)=>{
    let label=defaultLabel;
    let stateName='pending';
    if(position<index)stateName='done';
    else if(position===index)stateName=terminal?`terminal ${webScanTerminalTone(status)}`:'active';
    if(key==='crawling'&&!terminal&&webScanChecksStarted(task)&&(task.live_scan?.web||[]).some(row=>Number(row.pending)>0)){stateName='pending';label='Discovery continues after checks';}
    const current=position===index?' aria-current="step"':'';
    if(position===index&&terminal&&status!=='completed')label=status;
    return `<li class="web-scan-phase ${stateName}" data-phase="${attr(key)}"${current}><span class="web-scan-phase-dot" aria-hidden="true"></span><span>${esc(tr(label))}</span></li>`;
  }).join('');
  return `<ol class="web-scan-timeline" aria-label="${attr(tr('Scan phases'))}">${steps}</ol>`;
}
function webScanProbeRatio(task){
  if(!task||task.total===undefined||task.total===null)return null;
  const total=Math.max(0,Number(task.total)||0),checked=Math.max(0,Number(task.checked)||0);
  return {checked,total,percent:total?Math.min(100,checked/total*100):0};
}
function webScanProbesPanel(task){
  const ratio=webScanProbeRatio(task);
  if(!ratio)return `<div class="web-scan-probes"><div class="web-scan-probes-head"><span>${tr('Probes')}</span>${webScanNotReported()}</div></div>`;
  return `<div class="web-scan-probes"><div class="web-scan-probes-head"><span>${tr('Probes')}</span><span class="mono">${ratio.checked} / ${ratio.total}</span></div>
    <div class="progress" role="progressbar" aria-label="${attr(tr('Probes'))}" aria-valuemin="0" aria-valuemax="${ratio.total||1}" aria-valuenow="${Math.min(ratio.checked,ratio.total||ratio.checked)}"><i style="width:${ratio.percent}%"></i></div></div>`;
}
function webScanStateNotice(task){
  const messages={
    queued:['Scan queued','Scan is queued. No probes have run yet.',''],
    running:['Scan in progress','Scan is running. Counts are partial and coverage is not established until it finishes.',''],
    paused:['Scan paused','Scan is paused. Counts are partial and coverage is not established until it finishes.','warning'],
    completed:['Scan completed','The scan finished. Counts reflect recorded evidence; completion does not prove every route was reachable.',''],
    failed:['Scan failed','The scan failed. Only recorded evidence is shown; coverage is incomplete.','error'],
    stopped:['Scan stopped','The scan stopped before completion. Only recorded evidence is shown; coverage is incomplete.','warning'],
    cancelled:['Scan cancelled','The scan was cancelled before completion. Only recorded evidence is shown; coverage is incomplete.','warning'],
    canceled:['Scan cancelled','The scan was cancelled before completion. Only recorded evidence is shown; coverage is incomplete.','warning'],
    interrupted:['Scan interrupted','The scan was interrupted before completion. Only recorded evidence is shown; coverage is incomplete.','warning'],
    limited:['Scan limited','The scan stopped at a configured limit. Omitted work is unassessed, not clean.','warning'],
    partial:['Scan partial','The scan ended with partial coverage. Omitted work is unassessed, not clean.','warning']
  };
  const [title,text,tone]=messages[String(task?.status||'')]||['Scan state not recorded','No completion record is available; counts may be partial.','warning'];
  return `<div class="notice web-scan-state ${tone}">${icon('info')}<div><strong>${esc(tr(title))}</strong><span>${esc(tr(text))}</span></div></div>`;
}
function webScanWarnings(result){
  const candidates=[result?.warnings,result?.summary?.warnings,result?.request?.warnings];
  const warnings=candidates.find(value=>Array.isArray(value))||[];
  return warnings.map(warning=>typeof warning==='string'?warning:String(warning?.message||warning?.detail||JSON.stringify(warning))).filter(Boolean);
}
function webScanEffectiveState(result=webScanPreview){
  const request=result?.request&&typeof result.request==='object'?result.request:{};
  const effective=result?.effective&&typeof result.effective==='object'?result.effective:{};
  const requestTargets=Array.isArray(request.targets)?request.targets:(typeof request.targets==='string'?parseWebScanTargetText(request.targets):(request.target?[request.target]:[]));
  const targets=Array.isArray(effective.targets)&&effective.targets.length?effective.targets:requestTargets;
  const ports=Object.prototype.hasOwnProperty.call(effective,'ports')?effective.ports:(Object.prototype.hasOwnProperty.call(request,'ports')?request.ports:request.port);
  const scheme=effective.scheme??request.scheme??null;
  const profile=effective.profile??request.profile??webScanDraft.profile;
  const families=Array.isArray(effective.families)?effective.families:null;
  const crawl=typeof effective.crawl==='boolean'?effective.crawl:(effective.crawl&&typeof effective.crawl==='object'?effective.crawl.enabled===true||effective.crawl.paths===true:null);
  const nuclei=typeof effective.nuclei==='boolean'?effective.nuclei:(typeof request.nuclei==='boolean'?request.nuclei:null);
  const config=request.advanced?.web_scanner;
  const mode=effective.mode||(config?(config.full_site?'whole_site':'bounded'):(profile==='quick'?'bounded':'whole_site'));
  const limits=effective.limits||(mode==='bounded'&&config?{pages:config.max_pages,requests:config.max_requests,seconds:config.max_seconds}:null);
  return {request,name:request.name??result?.name??webScanDraft.name??'',targets,ports,scheme,profile,families,crawl,nuclei,mode,limits};
}
function webScanPolicyState(){
  const effective=webScanEffectiveState();
  const profile=webScanProfileKeys().includes(effective.profile)?effective.profile:(webScanProfileKeys().includes(webScanDraft.profile)?webScanDraft.profile:'full');
  return {profile,families:Array.isArray(effective.families)?effective.families:webScanProfileFamilies(profile),crawl:typeof effective.crawl==='boolean'?effective.crawl:true,mode:effective.mode,limits:effective.limits||(profile==='quick'?{pages:32,requests:256,seconds:120}:null)};
}
function webScanFamilyChips(families,emptyLabel='Crawl and path discovery only'){
  if(!families.length)return `<span class="web-scan-chip muted-chip" data-family="none">${esc(tr(emptyLabel))}</span>`;
  return families.map(family=>`<span class="web-scan-chip" data-family="${attr(family)}">${esc(tr(webScanFamilyLabel(family)))}</span>`).join('');
}
function webScanBudgetSummary(limits){
  if(!limits)return '';
  const values=[['pages','pages'],['requests','requests'],['seconds','seconds']].filter(([key])=>Number.isSafeInteger(limits[key])&&limits[key]>0);
  return values.length?`<p class="muted web-scan-budgets">${esc(tr('Profile budgets'))}: ${values.map(([key,label])=>`${limits[key]} ${esc(tr(label))}`).join(' · ')}</p>`:'';
}
function webScanPolicyCard(){
  const policy=webScanPolicyState();
  return `<aside class="web-scan-policy" aria-label="${attr(tr('Profile policy'))}">
    <div class="web-scan-policy-head"><strong>${tr('Profile policy')}</strong><span class="badge outline">${esc(tr(webScanProfileLabel(policy.profile)))}</span></div>
    <p class="muted">${esc(tr(policy.crawl?(policy.mode==='bounded'?'Discovery and checks use the profile budgets.':'Discovery and selected checks run in batches as new inputs are found.'):'Crawl and path discovery are disabled for this profile.'))}</p>
    ${WEB_SCAN_PROFILE_DETAILS[policy.profile]?`<p class="muted">${esc(tr(WEB_SCAN_PROFILE_DETAILS[policy.profile]))}</p>`:''}
    ${webScanBudgetSummary(policy.limits)}
    <div class="web-scan-chips">${webScanFamilyChips(policy.families)}</div></aside>`;
}
function webScanUpdatePreviewDom(){
  const policy=document.getElementById('web-scan-policy');
  if(policy)policy.innerHTML=webScanPolicyCard();
  const preview=document.getElementById('web-scan-preview');
  if(preview)preview.innerHTML=webScanPreviewPanel();
}
function webScanPreviewPanel(){
  if(!webScanPreview)return `<p class="muted web-scan-preview-empty">${esc(tr('Preview the prepared request before starting. Preview never contacts the target.'))}</p>`;
  const effective=webScanEffectiveState();
  const warnings=webScanWarnings(webScanPreview);
  const families=Array.isArray(effective.families)?effective.families:webScanProfileFamilies(effective.profile);
  const portsLabel=effective.ports==null||(Array.isArray(effective.ports)&&!effective.ports.length)?tr('Auto'):webScanReported(effective.ports,value=>esc(Array.isArray(value)?value.join(', '):String(value)));
  const flagLabel=value=>value===true?tr('On'):value===false?tr('Off'):esc(tr('Not reported yet'));
  return `<section class="web-scan-summary" aria-label="${attr(tr('Prepared request'))}"><div class="web-scan-summary-grid">
    <div><span>${tr('Name')}</span><strong>${webScanReported(effective.name,value=>esc(String(value)))}</strong></div>
    <div><span>${tr('Target count')}</span><strong class="mono">${effective.targets.length}</strong></div>
    <div><span>${tr('Effective targets')}</span><strong class="mono">${webScanReported(effective.targets,value=>esc(value.join(', ')))}</strong></div>
    <div><span>${tr('Effective ports')}</span><strong class="mono">${portsLabel}</strong></div>
    <div><span>${tr('Scheme')}</span><strong>${webScanReported(effective.scheme,value=>esc(String(value)))}</strong></div>
    <div><span>${tr('Profile')}</span><strong>${esc(tr(webScanProfileLabel(effective.profile)))}</strong></div>
    <div><span>${tr('Crawl and path discovery')}</span><strong>${flagLabel(effective.crawl)}</strong></div>
    <div><span>${tr('Nuclei')}</span><strong>${flagLabel(effective.nuclei)}</strong></div>
  </div>
  ${effective.mode==='bounded'?webScanBudgetSummary(effective.limits):''}
  <div class="web-scan-summary-families"><span>${tr('Enabled families')}</span><div class="web-scan-chips">${webScanFamilyChips(families,'No detection families')}</div></div>
  <div class="notice web-scan-source-note">${icon('info')}<span>${esc(tr(effective.nuclei===false?'Nuclei is off: every finding from this scan is tagged Cumo; no Nuclei source is recorded.':effective.nuclei===true?'Nuclei is enabled: Cumo engine findings are tagged Cumo; Nuclei template matches are tagged Nuclei.':'Nuclei state was not declared in the prepared request; source tags follow the recorded request.'))}</span></div>
  ${warnings.length?`<div class="web-scan-warnings"><h3>${tr('Warnings')}</h3><ul>${warnings.map(warning=>`<li>${esc(warning)}</li>`).join('')}</ul></div>`:''}
  <details class="web-scan-request"><summary>${tr('Prepared task request')}</summary><pre>${esc(JSON.stringify(webScanPreview.request,null,2)||'{}')}</pre></details>
  <p class="muted">${esc(tr('The prepared request is sent unchanged when the scan starts.'))}</p></section>`;
}
function webScanLauncherPanel(){
  const draft=webScanDraft,busyDisabled=webScanBusy?'disabled':'';
  // Invalid targets block both Preview and Start while the message is visible.
  const targetMessage=webScanTargetValidationMessage(draft.targets),disabled=webScanBusy||targetMessage?'disabled':'';
  const schemeOptions=[['auto','Auto'],['http','HTTP'],['https','HTTPS']].map(([value,label])=>`<option value="${value}" ${draft.scheme===value?'selected':''}>${tr(label)}</option>`).join('');
  const profileOptions=WEB_SCAN_PROFILES.map(([value,label])=>`<option value="${value}" ${draft.profile===value?'selected':''}>${esc(tr(label))}</option>`).join('');
  return `<section class="panel web-scan-launcher" aria-label="${attr(tr('Web scan launcher'))}"><div class="panel-header"><div><h2>${tr('Web scan launcher')}</h2><p>${esc(tr('Whole-site discovery follows reachable links on the selected origin. You can stop the scan at any time.'))}</p></div></div>
    <div id="web-scan-form" class="web-scan-form web-scan-quick-start">
      <div class="field web-scan-target-field"><label for="web-scan-targets">${tr('Targets (one per line or comma/semicolon separated)')}</label><textarea id="web-scan-targets" name="targets" rows="3" placeholder="https://example.com" spellcheck="false" autocomplete="off" aria-invalid="${targetMessage?'true':'false'}" ${busyDisabled}>${esc(draft.targets)}</textarea>
        <div class="web-scan-target-meta"><span><strong id="web-scan-target-count">${webScanTargetCount(draft.targets)}</strong> ${tr('targets')}</span><button type="button" class="button small" data-action="web-scan-load-file" ${busyDisabled}>${tr('Load target file')}</button><input id="web-scan-target-file" type="file" accept=".txt,.csv,text/plain,text/csv" hidden></div>
        <p class="error-inline target-input-error" id="web-scan-target-error" role="alert" aria-live="polite">${esc(targetMessage)}</p>
      </div>
      <p class="error-inline" id="web-scan-error" role="alert">${esc(webScanError)}</p>
      <div class="actions">${button('web-scan-start',tr('Start web scan'),'play',true,disabled)}</div>
      <p class="muted web-evidence-policy">${tr('Web scans retain bounded HTTP evidence for review and reports. Credential headers are redacted; authenticated and binary bodies are omitted.')}</p><details class="web-scan-advanced" data-view-key="web-scan-advanced"><summary>${tr('Advanced options')}</summary>
       <div class="field-row web-scan-primary-fields">
        <div class="field"><label for="web-scan-name">${tr('Scan name (optional)')}</label><input id="web-scan-name" name="name" type="text" maxlength="${WEB_SCAN_MAX_NAME_LENGTH}" value="${attr(draft.name)}" autocomplete="off" ${busyDisabled}></div>
        <div class="field"><label for="web-scan-scheme">${tr('Scheme')}</label><select id="web-scan-scheme" name="scheme" ${busyDisabled}>${schemeOptions}</select></div>
        <div class="field"><label for="web-scan-port">${tr('Port (optional)')}</label><input id="web-scan-port" name="port" type="number" min="1" max="65535" value="${attr(draft.port)}" ${busyDisabled}></div>
       </div>
       <div class="field"><label for="web-scan-build-digests">${tr('Reviewed build digests')}</label><textarea id="web-scan-build-digests" rows="2" maxlength="4160" spellcheck="false" ${busyDisabled}>${esc(draft.builds||'')}</textarea><small>${tr('One SHA-256 per line from cumo --review-build-artifact FILE.')}</small></div>
       <div class="field-row web-scan-profile-row"><div class="field"><label for="web-scan-profile">${tr('Scan profile')}</label><select id="web-scan-profile" name="profile" ${busyDisabled}>${profileOptions}</select></div>
        <label class="checkbox-label web-scan-nuclei"><input id="web-scan-nuclei" name="nuclei" type="checkbox" ${draft.nuclei?'checked':''} ${busyDisabled}><span><strong>${tr('Nuclei (optional)')}</strong><small>${tr('Adds Nuclei template matching to this scan. Nuclei findings are tagged separately from the Cumo engine.')}</small></span></label></div>
       <div id="web-scan-policy">${webScanPolicyCard()}</div>
       <div class="actions">${button('web-scan-preview',tr('Preview'),'search',false,disabled)}</div>
       <div id="web-scan-preview" aria-live="polite">${webScanPreviewPanel()}</div>
      </details>
    </div></section>`;
}
function webScanLiveFeed(task){
  const findings=webScanRecentFindings(task);
  return `<section class="web-scan-feed" aria-label="${attr(tr('Latest findings'))}"><div class="web-scan-feed-head"><h3>${tr('Latest findings')}</h3><span class="muted">${tr('Latest 10 findings, newest first')}</span></div>
    ${findings.length?`<ul>${findings.map(finding=>`<li><button type="button" class="web-scan-feed-item" data-action="finding-detail" data-task="${attr(task.id)}" data-id="${attr(finding.id)}">${badge(finding.severity||'info')}<span class="badge outline web-scan-source-badge ${attr(finding.webScanSource)}" data-source="${attr(finding.webScanSource)}">${esc(tr(finding.webScanSource==='nuclei'?'Nuclei':'Cumo engine'))}</span><strong>${esc(finding.title||finding.rule_id||tr('Untitled finding'))}</strong><span class="mono">${esc(finding.host??'')}${finding.port!=null?':'+esc(finding.port):''}</span></button></li>`).join('')}</ul>`:`<p class="muted">${tr('No findings recorded yet.')}</p>`}</section>`;
}
function webScanSuggestionsPanel(task){
 const rows=new Map();
 const reports=[...webScanReports(task),...(task.live_scan?.web||[])];
 for(const report of reports)for(const suggestion of report.suggestions||[]){
  const prior=rows.get(suggestion.origin);rows.set(suggestion.origin,prior?{...prior,observations:Math.max(prior.observations,suggestion.observations)}:suggestion);
 }
 if(!rows.size)return '';
 return `<section class="web-scan-suggestions"><h3>${tr('Suggested targets')}</h3><p class="muted">${tr('Suggestions are passive observations. External addresses are scanned only after you start a separate scan.')}</p><ul>${[...rows.values()].map(row=>`<li><div><strong class="mono">${esc(row.origin)}</strong><small>${tr(row.kind==='subdomain'?'Subdomain':'Linked address')} · ${esc(row.source)} · ${esc(row.source_path)} · ${Number(row.observations)||1}</small></div>${button('web-scan-suggestion',tr('Use as a new target'),'plus',false,`data-origin="${attr(row.origin)}"`)}</li>`).join('')}</ul></section>`;
}
// A task workspace keeps configuration separate from investigation.
Object.assign(trText,{
 'Scan overview':'Tarama özeti','Site structure':'Site yapısı','Scan statistics':'İstatistikler','Scan events':'Olaylar',
 'New web scan':'Yeni web taraması','Highest reported severity':'Raporlanan en yüksek önem',
 'Results pending':'Sonuçlar bekleniyor','No findings reported':'Bulgu raporlanmadı',
 'Findings need review; severity is not proof of exploitability.':'Bulgular inceleme gerektirir; önem derecesi istismar kanıtı değildir.',
 'Live activity':'Canlı etkinlik','Discovered pages':'Keşfedilen sayfa','Measured speed':'Ölçülen hız',
 'Target information':'Hedef bilgisi','Scope':'Kapsam','Same origin':'Aynı kaynak adresi','Authentication':'Kimlik doğrulama',
 'Anonymous':'Anonim','Configured sessions':'Yapılandırılmış oturumlar','Recorded services':'Kaydedilen servisler',
 'No estimated completion percentage is shown while the crawl frontier is growing.':'Keşif kapsamı büyürken tahmini tamamlanma yüzdesi gösterilmez.',
 'Open live speed controls':'Canlı hız ayarlarını aç','Search discovered paths':'Keşfedilen yollarda ara',
 'No page inventory yet':'Henüz sayfa envanteri yok','Page inventory will appear as observations are published.':'Gözlemler yayımlandıkça sayfa envanteri burada görünür.',
 'Live preview shows recent observations; counters cover the full scan. The full inventory remains available in the saved results.':'Canlı önizleme son gözlemleri gösterir; sayaçlar taramanın tamamını kapsar. Envanterin tamamı kaydedilen sonuçlarda kullanılabilir.',
 'Origin':'Kaynak adresi','Path':'Yol','HTTP status':'HTTP durumu','Content type':'İçerik türü',
 'Recorded coverage':'Kaydedilen kapsam','Pending paths':'Bekleyen yollar','Transport failures':'İletişim hataları',
 'No task events recorded yet':'Henüz tarama olayı kaydedilmedi','Only events for the selected task are shown.':'Yalnızca seçilen taramanın olayları gösterilir.',
 'Page details':'Sayfa ayrıntıları','Observation identity':'Gözlem kimliği','Identifiers are redacted; distinct observations are retained.':'Tanımlayıcılar gizlenir; farklı gözlemler ayrı tutulur.',
 'Loading vulnerability catalog':'Güvenlik kataloğu yükleniyor',
 'Assessment is incomplete. Findings and coverage may change.':'Değerlendirme tamamlanmadı. Bulgular ve kapsam değişebilir.',
 'Discovery desk':'Web keşfi','Recent discovered paths':'Son keşfedilen yollar','View all discovered paths':'Tüm keşfedilen yolları incele',
 'Successful responses':'Başarılı yanıtlar','Redirects':'Yönlendirmeler','HTTP errors':'HTTP hataları','Observed content':'Gözlenen içerik',
 'Engine reporting':'Motor veri gönderiyor','Waiting for engine activity':'Motor etkinliği bekleniyor','Live updates delayed':'Canlı veri gecikti',
 'Last successful update':'Son başarılı güncelleme','Active requests':'Etkin istekler','Current stage':'Geçerli aşama',
 'Waiting for the first page response. Discovery results will appear here as the engine publishes them.':'İlk sayfa yanıtı bekleniyor. Motor gözlemleri yayımladıkça bulunan yollar burada görünecek.',
 'Response distribution covers the visible inventory, not all requests.':'Yanıt dağılımı görünen envanteri kapsar; tüm isteklerin dağılımı değildir.',
 'Scan status is unavailable until the engine reconnects.':'Motorla bağlantı kurulana kadar güncel tarama durumu bilinmiyor.',
 'Recorded results are partial.':'Kaydedilen sonuçlar kısmidir.','Browser event preview':'Tarayıcı olay önizlemesi',
 'Download the evidence export for the full ledger.':'Tam kayıt için kanıtları dışa aktarın.',
 "Crawler discovery":"Crawler · sayfa keşfi",
 "Cumo security checks":"Cumo · güvenlik kontrolleri",
 "Discovering pages and inputs":"Sayfalar ve girdiler keşfediliyor",
 "Page and input inventory":"Sayfa ve girdi envanteri",
 "Links, forms and response checks are collected during discovery.":"Keşif sırasında bağlantılar, formlar ve yanıt kontrolleri toplanır.",
 "Full-site checks run as inputs are discovered. Discovery continues between check batches.":"Tam site kontrolleri girdiler keşfedildikçe çalışır. Kontrol grupları arasında keşif sürer.",
 "Rule execution evidence":"Kural çalışma kayıtları",
 "Evaluating rules":"Kurallar değerlendiriliyor",
 "Response checks":"Yanıt kontrolü",
 "Risk indicators":"Risk göstergesi",
 "Observations":"Gözlem",
 "Catalog evaluations":"Katalog değerlendirmesi",
 "Observations are not vulnerabilities. No match does not prove safety; unavailable evidence is not a passed check.":"Gözlemler güvenlik açığı değildir. Eşleşme olmaması güvenli olduğunu kanıtlamaz; eksik kanıt başarılı kontrol sayılmaz.",
 "No execution evidence recorded yet.":"Henüz kural çalışma kaydı yok.",
 "Check execution details":"Kontrol ayrıntıları",
 "No eligible inputs":"Uygun girdi yok",
 "eligible inputs":"uygun girdi",
 "No match in recorded evidence":"Kayıtlı kanıtta eşleşme yok",
 'Discovery continues after checks':'Kontrollerden sonra keşif sürecek',
 'Scan controls':'Tarama kontrolleri','Review findings':'Bulguları incele','Report':'Rapor'
});
let webScanUpdatedAt=0;
const webScanTaskUpdatedAt=new Map();
let webScanTab='overview',webScanLaunchOpen=false,webScanSiteSearch='',webScanSiteOrigin='all',webScanSitePage=0;
const WEB_SCAN_TABS=[['overview','Scan overview','scan-overview'],['findings','Findings explorer','findings'],['structure','Site structure','scan-structure'],['statistics','Scan statistics','analysis'],['events','Scan events','activity']];
function webScanReports(task){return webScanTaskServices(task).flatMap(service=>(service.fingerprint?.web_scans||[]).map(report=>({...report,host:service.host,port:service.port})));}
function webScanInventory(task){
 const rows=new Map();
 for(const report of webScanReports(task))for(const observation of report.pages||[]){
  if(observation.kind&&observation.kind!=='page')continue;
  const origin=report.origin||'',key=origin+'|'+(observation.identity_hash||observation.url||observation.path);
  rows.set(key,{...observation,key,origin,source:'Cumo engine'});
 }
 for(const report of task?.live_scan?.web||[])for(const observation of report.preview||[]){
  const key=report.origin+'|'+(observation.identity_hash||observation.path);
  if(!rows.has(key))rows.set(key,{...observation,key,origin:report.origin,source:'Cumo engine'});
 }
 return [...rows.values()];
}
function webScanControls(task){
 const extra=`data-id="${attr(task.id)}"`,buttons=[];
 if(task.status==='running')buttons.push(button('task-pause',tr('Pause scan'),'scan-pause',false,extra));
 if(task.status==='paused')buttons.push(button('task-resume',tr('Resume scan'),'scan-start',true,extra));
 if(['running','paused','queued'].includes(task.status))buttons.push(button('task-stop',tr('Stop scan'),'scan-stop',false,extra));
 buttons.push(button('task-restart',tr('Restart scan'),'scan-restart',false,extra+(task.restart_pending?' disabled':'')));
 return buttons.join('');
}
function webScanWorkspaceHeader(task){
 const candidates=webScanCandidateTasks();if(!candidates.some(row=>row.id===task.id))candidates.unshift(task);
 return `<header class="web-scan-workspace-head"><div class="web-scan-task-heading"><span class="section-index">CUMO / WEB SCAN</span><h2>${esc(task.name||task.id)}</h2><p class="mono">${esc(task.targets)}</p></div><div class="web-scan-workspace-actions"><label class="web-scan-task-picker"><span>${tr('Web scan task')}</span><select id="web-scan-task-select" aria-label="${attr(tr('Select web scan task'))}">${candidates.map(row=>`<option value="${attr(row.id)}" ${row.id===task.id?'selected':''}>${esc(webScanTaskLabel(row))}</option>`).join('')}</select></label><div class="actions" aria-label="${attr(tr('Scan controls'))}">${badge(task.status)}${webScanControls(task)}${['running','paused'].includes(task.status)?button('web-scan-speed',tr('Live speed'),'scan-speed'):''}</div></div></header>`;
}
function webScanRiskPanel(task){
 const rows=webScanFindingsFor(task),open=rows.filter(row=>!['resolved','not_applicable','accepted'].includes(row.status)),levels=['critical','high','medium','low','info'];
 const counts=levels.map(level=>open.filter(row=>row.severity===level).length),highest=levels.find((_,index)=>counts[index])||'',active=['queued','running','paused'].includes(task.status);
 const title=highest?tr(highest):tr(active?'Results pending':'No findings reported');
 return `<section class="panel web-scan-risk" data-severity="${attr(highest||'unassessed')}"><div class="panel-body"><p class="section-index">${tr('Highest reported severity')}</p><div class="web-scan-risk-title">${icon('scan-overview')}<h3>${esc(title)}</h3></div><p class="muted">${tr(highest?'Findings need review; severity is not proof of exploitability.':active?'Assessment is incomplete. Findings and coverage may change.':'No findings recorded yet.')}</p><div class="web-severity-strip" aria-label="${attr(tr('Findings by severity'))}">${levels.map((level,index)=>`<button type="button" data-action="web-scan-severity" data-severity="${level}" class="severity-count ${level}" aria-label="${attr(tr(level)+' '+counts[index])}"><strong>${counts[index]}</strong><span>${esc(tr(level))}</span></button>`).join('')}</div><button class="text-link" data-action="web-scan-tab" data-tab="findings">${tr('Review findings')} ${icon('arrow')}</button></div></section>`;
}
function webScanCurrentPhase(task){
 const active=(task.live_scan?.web||[]).filter(row=>row.phase!=='complete');
 const phases=[...new Set(active.map(row=>row.phase))];
 return phases.length?phases.map(phase=>tr(({crawl:'Crawler discovery',browser:'Isolated browser discovery',detection:'Cumo security checks'})[phase]||phase)).join(' · '):tr(task.phase||'discovery');
}
function webScanTargetPanel(task){
 const reports=webScanReports(task),services=webScanTaskServices(task),sessions=task.advanced?.web_scanner?.sessions||[];
 const facts=[['Targets',task.targets],['Scope',reports.length?Array.from(new Set(reports.map(report=>report.origin))).join('\n'):tr('Same origin')],['Authentication',sessions.length?tr('Configured sessions')+' · '+sessions.length:tr('Anonymous')],['Recorded services',String(services.length)],['Created',date(task.created_at)]];
 return `<section class="panel web-scan-target-info"><div class="panel-header"><h3>${tr('Target information')}</h3></div><dl class="web-scan-facts">${facts.map(([label,value])=>`<div><dt>${esc(tr(label))}</dt><dd>${esc(value||tr('Not reported yet'))}</dd></div>`).join('')}</dl></section>`;
}
function webScanSummaryMetrics(task){
 const requests=webScanRequestCounts(task),pages=webScanPageCount(task),metrics=task.live_scan,rate=metrics?(task.phase==='nuclei'?metrics.nuclei_rate:metrics.operations_per_second):null;
 const values=[['Elapsed',webScanElapsed(task)||null],['Requests',requests?.total],['Measured speed',rate==null?null:Number(rate).toLocaleString(undefined,{maximumFractionDigits:1})],['Discovered pages',pages]];
 return `<div class="web-scan-summary-metrics">${values.map(([label,value])=>`<div><span>${esc(tr(label))}</span><strong>${value==null?webScanNotReported():esc(typeof value==='number'?value.toLocaleString():value)}</strong>${label==='Measured speed'?`<small>${tr('operations/s')}</small>`:''}</div>`).join('')}</div>`;
}
const WEB_COVERAGE_LABELS={not_requested:'Not requested',pending:'Pending',running:'Running',paused:'Paused',complete:'Selected assessment completed',partial:'Partial coverage',unassessed:'Coverage unassessed',historical:'Historical coverage'};
const WEB_EXECUTION_LABELS={reflection:'Reflection',markup:'HTML injection',sql:'SQL errors',sql_diff:'SQL differential (boolean/timing)',traversal:'Path traversal',template:'Template injection',nosql:'NoSQL',ssrf:'SSRF',xss_execution:'Browser XSS',command:'Command injection',crlf:'HTTP header injection',redirect:'Open redirect',ldap:'LDAP',xpath:'XPath',xxe:'XML external entities',stored_xss:'Stored XSS',authorization:'Authorization expectations',bfla:'BFLA expectations'};
function webScanAssessmentCoverage(task){
 const supplied=task?.web_coverage;
 if(supplied&&Object.hasOwn(WEB_COVERAGE_LABELS,supplied.state))return supplied;
 const reports=webScanReports(task||{}),live=['queued','running','paused'].includes(task?.status);
 // Legacy records have no authoritative aggregate. Missing family metadata must
 // never turn their zero finding count into a completed assessment verdict.
 let status=live?({queued:'pending',running:'running',paused:'paused'})[task.status]:'unassessed';
 if(!live&&reports.length){
  if(task.status==='imported')status='historical';
  else if(task.status!=='completed'||task.error||reports.some(report=>report.status!=='complete'))status='partial';
 }
 return {state:status,reports:reports.length,responses:reports.reduce((sum,report)=>sum+(report.status==='unassessed'?0:(report.pages||[]).length),0)};
}
function webScanCoveragePanel(task){
 const coverage=webScanAssessmentCoverage(task),live=task.live_scan?.web||[],contexts=live.length?live:(task.web_execution||[]);
 const states={pending:'Pending',running:'Running',disabled:'Not selected',no_candidates:'No eligible inputs',not_assessed:'Not assessed',partial:'Partial',evaluated:'Executed'};
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'—';
 let shown=0,total=0;
 const groups=contexts.map(context=>{
  const families=Array.isArray(context.families)?context.families:[];total+=families.length;
  const visible=families.slice(0,Math.max(0,256-shown));shown+=visible.length;
  const rows=visible.map(row=>`<tr data-family="${attr(row.id)}" data-state="${attr(row.state)}"><td>${esc(tr(WEB_EXECUTION_LABELS[row.id]||row.id))}</td><td>${esc(tr(states[row.state]||'Not assessed'))}</td><td class="mono">${count(row.evaluated)}</td><td class="mono">${count(row.candidates)}</td><td class="mono">${count(row.omitted)}</td></tr>`);
  return rows.length?`<div class="web-coverage-context"><h4 class="mono">${esc(context.origin||tr('Origin not reported'))}</h4><p class="muted">${esc(tr(context.role?'Role':'Role not reported'))}${context.role?': '+esc(context.role):''}${context.assessed_at?' · '+esc(date(context.assessed_at)):''}${context.status?' · '+esc(tr(context.status)):''}</p>${table(['Check family','Assessment state','Evaluated','Eligible inputs','Omitted'].map(tr),rows)}</div>`:'';
 }).join('');
 return `<section class="panel web-assessment-coverage" aria-label="${attr(tr('Assessment coverage'))}" data-coverage-state="${attr(coverage.state)}"><div class="panel-header"><div><h3>${tr('Assessment coverage')}</h3><p>${tr('Task lifecycle and assessment coverage are separate.')}</p></div><span class="badge outline">${esc(tr(WEB_COVERAGE_LABELS[coverage.state]))}</span></div><div class="panel-body"><p>${tr('Executed checks and zero findings do not prove the absence of vulnerabilities. No eligible inputs means the family had no inputs to assess.')}</p><p class="muted">${tr('This matrix summarizes recorded native family ledgers. Browser, typed-input, sensitive-discovery and external-engine detail remains in individual reports.')}</p><p class="muted">${tr('Recorded engine reports')}: ${count(coverage.reports)} · ${tr('Recorded responses')}: ${count(coverage.responses)}</p>${total>shown?`<p class="notice">${tr('Family coverage rows shown')}: ${shown} / ${total}. ${tr('Additional rows remain in detailed reports.')}</p>`:''}${groups||`<p class="notice">${tr('No family execution ledger is available. Coverage remains unassessed.')}</p>`}</div></section>`;
}
Object.assign(trText,{'Family coverage rows shown':'Gösterilen aile kapsam satırı','Additional rows remain in detailed reports.':'Ek satırlar ayrıntılı raporlarda korunur.','This matrix summarizes recorded native family ledgers. Browser, typed-input, sensitive-discovery and external-engine detail remains in individual reports.':'Bu matris kayıtlı yerel aile kayıtlarını özetler. Tarayıcı, türlenmiş girdi, hassas keşif ve haricî motor ayrıntıları ilgili raporlarda kalır.','Assessment coverage':'Değerlendirme kapsamı','Selected assessment completed':'Seçili değerlendirme tamamlandı','Partial coverage':'Kısmi kapsam','Coverage unassessed':'Kapsam değerlendirilmedi','Historical coverage':'Tarihî kapsam','Not requested':'İstenmedi','Not selected':'Seçilmedi','Executed':'Çalıştırıldı','Check family':'Kontrol ailesi','Assessment state':'Değerlendirme durumu','Evaluated':'Değerlendirilen','Eligible inputs':'Uygun girdiler','Omitted':'Atlanan','Recorded engine reports':'Kayıtlı motor raporları','Recorded responses':'Kayıtlı yanıtlar','Role not reported':'Rol bildirilmedi','Origin not reported':'Kaynak bildirilmedi','SQL differential (boolean/timing)':'SQL farkı (boolean/zamanlama)','Task lifecycle and assessment coverage are separate.':'Görevin çalışma durumu ve değerlendirme kapsamı ayrıdır.','Executed checks and zero findings do not prove the absence of vulnerabilities. No eligible inputs means the family had no inputs to assess.':'Çalıştırılan kontroller ve sıfır bulgu, açık bulunmadığını kanıtlamaz. Uygun girdi yoksa o ailede değerlendirilecek girdi bulunamamıştır.','No family execution ledger is available. Coverage remains unassessed.':'Aile bazlı yürütme kaydı yok. Kapsam değerlendirilmemiş olarak kalır.','Scan completed · partial coverage':'Tarama tamamlandı · kapsam kısmi','Scan completed · coverage unassessed':'Tarama tamamlandı · kapsam değerlendirilmedi','Scan completed · historical coverage':'Tarama tamamlandı · tarihî kapsam','Some assessment work is incomplete or unavailable. Review coverage before interpreting findings.':'Bazı değerlendirmeler eksik veya kullanılamıyor. Bulguları yorumlamadan önce kapsamı inceleyin.'});
function webScanStatusParts(task){
 const observedAt=webScanTaskUpdatedAt.get(task.id)||webScanUpdatedAt;
 const stale=disconnected||(['queued','running','paused'].includes(task.status)&&observedAt>0&&Date.now()-observedAt>15000),running=task.status==='running',metrics=task.live_scan;
 const receiving=running&&metrics&&(Number(metrics.in_flight)>0||Number(metrics.operations_per_second)>0);
 let title=stale?'Live updates delayed':({running:'Scan in progress',paused:'Scan paused',queued:'Scan queued',completed:'Scan completed',interrupted:'Scan interrupted',stopped:'Scan stopped',failed:'Scan failed',cancelled:'Scan cancelled',canceled:'Scan cancelled',limited:'Scan limited',partial:'Scan partial'})[task.status]||task.status;
 const coverage=webScanAssessmentCoverage(task),incomplete=!stale&&task.status==='completed'&&['partial','unassessed','historical'].includes(coverage.state);
 if(incomplete)title=coverage.state==='partial'?'Scan completed · partial coverage':coverage.state==='historical'?'Scan completed · historical coverage':'Scan completed · coverage unassessed';
 const detail=incomplete?'Some assessment work is incomplete or unavailable. Review coverage before interpreting findings.':stale?'Scan status is unavailable until the engine reconnects.':task.status==='queued'?(task.waiting_reason||'Waiting for the engine'):running?(receiving?'Engine reporting':'Waiting for engine activity'):task.status==='completed'?'The scan finished. Counts reflect recorded evidence; completion does not prove every route was reachable.':'Recorded results are partial.';
 return {status:stale?'stale':task.status,children:[`<div class="web-scan-status-symbol">${icon(stale?'activity':running?'scan-start':task.status==='paused'?'scan-pause':'scan-overview')}</div>`,`<div class="web-scan-status-copy"><h3>${esc(tr(title))}</h3><p>${esc(tr(detail))}</p></div>`,`<dl aria-live="off"><div><dt>${tr('Current stage')}</dt><dd>${esc(webScanCurrentPhase(task))}</dd></div><div><dt>${tr('Active requests')}</dt><dd>${metrics?Number(metrics.in_flight||0):'—'}</dd></div><div><dt>${tr('Last successful update')}</dt><dd>${observedAt?new Date(observedAt).toLocaleTimeString(state.settings?.language==='tr'?'tr-TR':'en-GB'):'—'}</dd></div></dl>`]};
}
function webScanStatusBanner(task){const parts=webScanStatusParts(task);return `<section id="web-scan-status-banner" class="web-scan-status-banner" data-status="${attr(parts.status)}" aria-label="${attr(tr('Scan status'))}" aria-live="polite">${parts.children.join('')}</section>`;}
// Patch changed children in place: replacing the live region itself would suppress announcements.
function updateWebScanStatus(){const node=document.getElementById('web-scan-status-banner'),task=node&&currentWebScanTask();if(!task)return;const parts=webScanStatusParts(task),previous=node.__statusParts;if(node.getAttribute('data-status')!==parts.status)node.setAttribute('data-status',parts.status);parts.children.forEach((html,index)=>{const child=node.children?.[index];if(child&&html!==(previous?previous[index]:child.outerHTML))child.outerHTML=html;});node.__statusParts=parts.children;}
setInterval(updateWebScanStatus,1000);
function webScanDiscoveryDesk(task){
 const inventory=webScanInventory(task),recent=inventory.slice(-8).reverse();
 const distribution=[['Successful responses',inventory.filter(row=>row.status>=200&&row.status<300).length,'success'],['Redirects',inventory.filter(row=>row.status>=300&&row.status<400).length,'redirect'],['HTTP errors',inventory.filter(row=>row.status>=400).length,'error']];
 const types=[...new Set(inventory.map(row=>row.media_type).filter(Boolean))];
 return `<section class="panel web-discovery-desk"><div class="panel-header"><div><span class="section-index">${tr('Discovery desk')}</span><h3>${tr('Recent discovered paths')}</h3></div><button class="button" data-action="web-scan-tab" data-tab="structure">${tr('View all discovered paths')}${icon('arrow')}</button></div><div class="web-discovery-distribution" aria-label="${attr(tr('HTTP status'))}">${distribution.map(([label,count,tone])=>`<div class="${tone}"><strong>${count.toLocaleString()}</strong><span>${tr(label)}</span><div class="web-response-track"><i style="width:${inventory.length?count/inventory.length*100:0}%"></i></div></div>`).join('')}</div><p class="web-discovery-caption">${tr('Response distribution covers the visible inventory, not all requests.')}</p>${recent.length?`<ul class="web-discovery-paths">${recent.map(row=>`<li><span class="http-code http-${Math.floor(Number(row.status||0)/100)}">${esc(row.status||'—')}</span><button class="text-link" data-action="web-scan-page" data-key="${attr(row.key)}"><strong class="mono">${esc(row.path||'/')}</strong><span>${esc(row.origin)}</span></button><span class="web-content-type">${esc(row.media_type||'—')}</span></li>`).join('')}</ul>`:empty('scan-structure',tr('No page inventory yet'),tr('Waiting for the first page response. Discovery results will appear here as the engine publishes them.'))}${types.length?`<footer><span>${tr('Observed content')}</span>${types.map(type=>`<span class="badge outline">${esc(type)}</span>`).join('')}</footer>`:''}</section>`;
}
function webScanExecutionPanel(task){
 const live=task.live_scan?.web||[],contexts=live.length?live:(task.web_execution||[]);
 const checks=contexts.flatMap(row=>row.rule_checks||[]);
 const ledger=webScanTaskServices(task).flatMap(service=>service.fingerprint?.rule_evaluations||[]);
 const total=key=>checks.reduce((sum,row)=>sum+Number(row[key]||0),0);
 const labels={pending:'Pending',running:'Running',disabled:'Disabled',no_candidates:'No eligible inputs',not_assessed:'Not assessed',partial:'Partial',evaluated:'Evaluated'};
 const titles=WEB_EXECUTION_LABELS;
 const active=live.filter(row=>row.phase!=='complete'),crawling=active.some(row=>['crawl','browser'].includes(row.phase)),detecting=active.some(row=>row.phase==='detection');
 return `<section class="panel web-execution"><div class="web-execution-stages"><div class="${crawling?'is-active':''}"><span class="section-index">01 · ${tr('Crawler discovery')}</span><h3>${tr(crawling?'Discovering pages and inputs':'Page and input inventory')}</h3><p>${tr('Links, forms and response checks are collected during discovery.')}</p></div><div class="${detecting?'is-active':''}"><span class="section-index">02 · ${tr('Cumo security checks')}</span><h3>${detecting?esc(active.filter(row=>row.active_check).map(row=>titles[row.active_check]||row.active_check).join(' · ')||tr('Evaluating rules')):tr('Rule execution evidence')}</h3><p>${tr('Full-site checks run as inputs are discovered. Discovery continues between check batches.')}</p></div></div><div class="web-execution-counts">${[['Response checks',total('evaluated')],['Risk indicators',total('indicators')],['Observations',total('observed')],['Not assessed',total('unassessed')],['Catalog evaluations',ledger.length]].map(([label,count])=>`<div><strong>${count.toLocaleString()}</strong><span>${tr(label)}</span></div>`).join('')}</div><p class="web-execution-note">${tr('Observations are not vulnerabilities. No match does not prove safety; unavailable evidence is not a passed check.')}</p>${!contexts.length&&!ledger.length?`<p class="web-execution-note">${tr('No execution evidence recorded yet.')}</p>`:''}<details><summary>${tr('Check execution details')}</summary>${contexts.map(context=>`<h4 class="mono">${esc(context.origin)}</h4><div class="web-check-families">${(context.families||[]).map(row=>`<div data-state="${attr(row.state)}"><strong>${esc(titles[row.id]||row.id)}</strong><span>${tr(labels[row.state]||'Not assessed')}</span><small>${row.evaluated==null?'—':Number(row.evaluated)} / ${row.candidates==null?'—':Number(row.candidates)} ${tr('eligible inputs')}</small></div>`).join('')}</div>${(context.rule_checks||[]).length?table([tr('Rule'),tr('Response checks'),tr('Risk indicators'),tr('Observations'),tr('Not assessed')],context.rule_checks.map(row=>`<tr><td>${esc(row.title)}</td><td>${Number(row.evaluated)}</td><td>${Number(row.indicators)}</td><td>${Number(row.observed)}</td><td>${Number(row.unassessed)}</td></tr>`)):''}`).join('')}${ledger.length?table([tr('Rule'),tr('Result')],ledger.map(row=>`<tr><td>${esc(row.title)}</td><td>${tr(row.matched?'Matched':'No match in recorded evidence')}</td></tr>`)):''}</details></section>`;
}
function webScanOverview(task){
 return `${webScanSummaryMetrics(task)}${webScanCoveragePanel(task)}${webScanExecutionPanel(task)}<div class="web-scan-main-grid"><div class="web-scan-discovery-column">${webScanDiscoveryDesk(task)}${webScanSuggestionsPanel(task)}</div><aside class="web-scan-evidence-column">${webScanRiskPanel(task)}<section class="panel web-scan-recent-findings"><div class="panel-body">${webScanLiveFeed(task)}</div></section></aside></div>${['running','paused','queued'].includes(task.status)?liveSpeedPanel(task):''}<details class="web-scan-target-details"><summary>${tr('Target information')}</summary>${webScanTargetPanel(task)}</details>`;
}
function webScanSitePanel(task){
 const all=webScanInventory(task),origins=[...new Set(all.map(row=>row.origin))],query=webScanSiteSearch.toLowerCase();
 const rows=all.filter(row=>(webScanSiteOrigin==='all'||row.origin===webScanSiteOrigin)&&(!query||[row.origin,row.path,row.status,row.media_type].join(' ').toLowerCase().includes(query))).sort((a,b)=>(a.origin+a.path).localeCompare(b.origin+b.path));
 const pages=Math.max(1,Math.ceil(rows.length/50));webScanSitePage=Math.min(webScanSitePage,pages-1);
 const visible=rows.slice(webScanSitePage*50,webScanSitePage*50+50);
 return `<section class="panel web-scan-site"><div class="panel-header"><div><h3>${tr('Site structure')}</h3><p>${tr('Identifiers are redacted; distinct observations are retained.')}</p>${(task.live_scan?.web||[]).some(row=>row.pages>row.preview?.length)?`<p>${tr('Live preview shows recent observations; counters cover the full scan. The full inventory remains available in the saved results.')}</p>`:''}</div><span class="badge outline">${rows.length.toLocaleString()}</span></div><div class="web-scan-site-toolbar"><label><span>${tr('Search discovered paths')}</span><input id="web-scan-site-search" type="search" value="${attr(webScanSiteSearch)}" placeholder="/products/"></label><label><span>${tr('Origin')}</span><select id="web-scan-site-origin"><option value="all">${tr('All targets')}</option>${origins.map(origin=>`<option value="${attr(origin)}" ${origin===webScanSiteOrigin?'selected':''}>${esc(origin)}</option>`).join('')}</select></label></div>${visible.length?table([tr('Path'),tr('HTTP status'),tr('Content type'),tr('Origin')],visible.map(row=>`<tr><td><button class="text-link mono" data-action="web-scan-page" data-key="${attr(row.key)}">${icon('scan-structure')}${esc(row.path||'/')}</button></td><td><span class="http-code http-${Math.floor(Number(row.status||0)/100)}">${esc(row.status??tr('Not reported yet'))}</span></td><td>${esc(row.media_type||tr('Not reported yet'))}</td><td class="mono">${esc(row.origin)}</td></tr>`),'web-scan-site-table'):empty('scan-structure',tr('No page inventory yet'),tr('Page inventory will appear as observations are published.'))}<div class="web-scan-pagination"><span>${rows.length.toLocaleString()} ${tr('Discovered pages')} · ${webScanSitePage+1}/${pages}</span><div class="actions">${button('web-scan-site-page',tr('Previous'),'arrow',false,`data-page="${webScanSitePage-1}" ${webScanSitePage===0?'disabled':''}`)}${button('web-scan-site-page',tr('Next'),'arrow',false,`data-page="${webScanSitePage+1}" ${webScanSitePage+1>=pages?'disabled':''}`)}</div></div></section>`;
}
function webScanStatistics(task){
 const reports=webScanReports(task),coverage={};
 for(const report of reports)for(const [key,value] of Object.entries(report.coverage||{}))if(typeof value==='number')coverage[key]=(coverage[key]||0)+value;
 const counters=[['Requests',reports.reduce((sum,report)=>sum+Number(report.requests||0),0)],['Discovered pages',webScanPageCount(task)],['Pending paths',coverage.pending],['Transport failures',coverage.failures]];
 return webScanAnalysisPanel(task)+`<section class="panel web-scan-coverage"><div class="panel-header"><h3>${tr('Recorded coverage')}</h3></div><div class="web-scan-summary-metrics">${counters.map(([label,value])=>`<div><span>${tr(label)}</span><strong>${value==null||!reports.length?webScanNotReported():Number(value).toLocaleString()}</strong></div>`).join('')}</div>${reports.map(report=>`<details><summary>${esc(report.origin||tr('Not reported yet'))} · ${esc(tr(report.status||'Not reported yet'))}</summary><ul>${(report.limitations||[]).map(reason=>`<li>${esc(reason)}</li>`).join('')}</ul></details>`).join('')}</section>`+reports.filter(report=>report.sensitive).map(report=>`<section class="panel web-scan-sensitive"><div class="panel-header"><div><h3>${tr('Sensitive discovery')}</h3><p class="mono">${esc(report.origin||tr('Not reported yet'))}</p></div></div><div class="panel-body">${nativeSensitivePanel(report.sensitive)}</div></section>`).join('');
}
function webScanEventBelongs(event,id){
 if(!id)return false;
 const message=String(event.message||'');
 // Match the same Unicode-aware task-id boundaries as task_log::belongs.
 const boundary=value=>!value||!/[\p{Alphabetic}\p{N}_-]/u.test(value);
 let at=message.indexOf(id);
 while(at!==-1){if(boundary([...message.slice(0,at)].at(-1))&&boundary([...message.slice(at+id.length)][0]))return true;at=message.indexOf(id,at+id.length);}
 return false;
}
function webScanTaskEvents(task){return (state.events||[]).filter(event=>webScanEventBelongs(event,task.id)).slice().sort((a,b)=>Number(b.timestamp)-Number(a.timestamp));}
function webScanEventsPanel(task){
 const events=webScanTaskEvents(task);
 return `<section class="panel web-scan-events"><div class="panel-header"><div><h3>${tr('Scan events')}</h3><p>${tr('Only events for the selected task are shown.')}</p></div>${button('task-log-toggle',tr('Show live task log'),'activity',false,`data-id="${attr(task.id)}"`)}</div>${events.length?`<ol>${events.map(event=>`<li><time>${date(event.timestamp)}</time><span>${esc(localizeText(event.message))}</span></li>`).join('')}</ol>`:empty('activity',tr('No task events recorded yet'),tr('Only events for the selected task are shown.'))}</section>`;
}
function webScanActivateTab(tab,focus=false){
 if(!WEB_SCAN_TABS.some(([key])=>key===tab))return;
 webScanTab=tab;
 for(const button of document.querySelectorAll('[data-scan-tab]')){const selected=button.dataset.scanTab===tab;button.setAttribute('aria-selected',String(selected));button.tabIndex=selected?0:-1;if(selected&&focus)button.focus();}
 for(const panel of document.querySelectorAll('[data-web-scan-panel]'))panel.hidden=panel.dataset.webScanPanel!==tab;
}
function webScanTaskWorkspace(task){
 const panels={overview:webScanOverview(task),findings:webScanFindingsPanel(task),structure:webScanSitePanel(task),statistics:webScanStatistics(task),events:webScanEventsPanel(task)};
 return `<section class="web-scan-workspace web-scan-live" data-task="${attr(task.id)}" aria-label="${attr(tr('Live scan flow'))}">${webScanWorkspaceHeader(task)}${webScanStatusBanner(task)}${webScanTimeline(task)}<nav class="web-scan-tabs" role="tablist" aria-label="${attr(tr('Web scan'))}">${WEB_SCAN_TABS.map(([key,label,ico])=>`<button type="button" id="web-scan-tab-${key}" role="tab" data-scan-tab="${key}" data-action="web-scan-tab" data-tab="${key}" aria-controls="web-scan-panel-${key}" aria-selected="${webScanTab===key}" tabindex="${webScanTab===key?0:-1}">${icon(ico)}${esc(tr(label))}${key==='findings'?`<span class="tab-count">${webScanFindingsFor(task).length}</span>`:''}</button>`).join('')}</nav>${WEB_SCAN_TABS.map(([key])=>`<div role="tabpanel" id="web-scan-panel-${key}" data-web-scan-panel="${key}" aria-labelledby="web-scan-tab-${key}" ${webScanTab===key?'':'hidden'}>${panels[key]}</div>`).join('')}</section>`;
}
document.addEventListener('input',event=>{if(event.target.id==='web-scan-site-search'){webScanSiteSearch=event.target.value;webScanSitePage=0;const panel=document.getElementById('web-scan-panel-structure');const at=event.target.selectionStart;panel.innerHTML=webScanSitePanel(currentWebScanTask());const input=document.getElementById('web-scan-site-search');input.focus();if(at!=null)input.setSelectionRange(at,at);}});
document.addEventListener('change',event=>{if(event.target.id==='web-scan-site-origin'){webScanSiteOrigin=event.target.value;webScanSitePage=0;render();}});
document.addEventListener('keydown',event=>{
 const tab=event.target.dataset?.scanTab;if(!tab||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
 event.preventDefault();const keys=WEB_SCAN_TABS.map(([key])=>key),index=keys.indexOf(tab);
 webScanActivateTab(event.key==='Home'?keys[0]:event.key==='End'?keys.at(-1):keys[(index+(event.key==='ArrowRight'?1:-1)+keys.length)%keys.length],true);
});

function webScanLivePanel(task){
  if(!task)return `<section class="panel web-scan-live" aria-label="${attr(tr('Live scan flow'))}"><div class="panel-header"><div><h2>${tr('Live scan flow')}</h2></div></div>${empty('globe',tr('No web-scan tasks yet'),tr('Start a web scan above. The live flow and explorer activate when a web-scan task exists.'),button('web-scan-start','Start web scan','play',true))}</section>`;
  return webScanTaskWorkspace(task);
}
function webScanSortHeader(key,label){
  const active=webScanFilters.sort===key,direction=active?(webScanFilters.dir==='asc'?'ascending':'descending'):'none';
  return `<th scope="col" aria-sort="${direction}"><button type="button" class="web-scan-sort" data-action="web-scan-sort" data-sort="${attr(key)}">${esc(tr(label))}<span aria-hidden="true">${active?(webScanFilters.dir==='asc'?'▲':'▼'):'↕'}</span></button></th>`;
}
function webScanFilterSelect(id,label,options,value){
  return `<label class="web-scan-filter"><span>${tr(label)}</span><select id="${id}" aria-label="${attr(tr(label))}">${options.map(([key,text])=>`<option value="${attr(key)}" ${key===value?'selected':''}>${esc(tr(text))}</option>`).join('')}</select></label>`;
}
function webScanScopeRows(task){
  if(!task)return [];
  const query=webScanFilters.search.trim().toLowerCase();
  return webScanFindingsFor(task).filter(finding=>{
    if(webScanFilters.source!=='all'&&finding.webScanSource!==webScanFilters.source)return false;
    if(webScanFilters.severity!=='all'&&finding.severity!==webScanFilters.severity)return false;
    if(webScanFilters.status!=='all'&&finding.status!==webScanFilters.status)return false;
    if(webScanFilters.family!=='all'&&finding.webScanFamily!==webScanFilters.family)return false;
    if(!query)return true;
    return [finding.title,finding.host,finding.port,finding.webScanFamily,finding.finding_type,finding.evidence,finding.rule_id].join(' ').toLowerCase().includes(query);
  });
}
function webScanSortRows(rows){
  const ranks={critical:0,high:1,medium:2,low:3,info:4};
  const sorters={
    severity:(left,right)=>(ranks[left.severity]??5)-(ranks[right.severity]??5)||String(left.title||'').localeCompare(String(right.title||'')),
    source:(left,right)=>left.webScanSource.localeCompare(right.webScanSource)||String(left.title||'').localeCompare(String(right.title||'')),
    endpoint:(left,right)=>`${left.host}:${left.port}`.localeCompare(`${right.host}:${right.port}`),
    family:(left,right)=>left.webScanFamily.localeCompare(right.webScanFamily)||String(left.title||'').localeCompare(String(right.title||'')),
    status:(left,right)=>String(left.status||'').localeCompare(String(right.status||''))||String(left.title||'').localeCompare(String(right.title||'')),
    title:(left,right)=>String(left.title||'').localeCompare(String(right.title||''))
  };
  const sorter=sorters[webScanFilters.sort]||sorters.severity;
  return rows.slice().sort((left,right)=>webScanFilters.dir==='desc'?sorter(right,left):sorter(left,right));
}
function webScanFindingsPanel(task){
  if(!task)return '';
  const all=webScanFindingsFor(task);
  const families=Array.from(new Set(all.map(finding=>finding.webScanFamily))).sort();
  const rows=webScanSortRows(webScanScopeRows(task));
  const pages=Math.max(1,Math.ceil(rows.length/WEB_SCAN_PAGE_SIZE));
  const page=Math.min(webScanFilters.page,pages-1);
  webScanFilters.page=page;
  const visible=rows.slice(page*WEB_SCAN_PAGE_SIZE,page*WEB_SCAN_PAGE_SIZE+WEB_SCAN_PAGE_SIZE);
  const sourceFilters=[['all','All sources'],['cumo','Cumo engine'],['nuclei','Nuclei']];
  const severityOptions=[['all','All severities'],...['critical','high','medium','low','info'].map(value=>[value,value])];
  const statusOptions=[['all','All statuses'],...['open','reviewed','accepted','resolved','not_applicable'].map(value=>[value,value])];
  const familyOptions=[['all','All rules / families'],...families.map(value=>[value,value])];
  const body=visible.map(finding=>`<tr class="web-scan-row" data-action="finding-detail" data-task="${attr(task.id)}" data-id="${attr(finding.id)}" tabindex="0"><td data-label="${attr(tr('Finding'))}"><button type="button" class="text-link" data-action="finding-detail" data-task="${attr(task.id)}" data-id="${attr(finding.id)}"><strong>${esc(finding.title)}</strong></button><small class="mono">${esc(finding.rule_id||finding.finding_type||'—')}</small></td><td data-label="${attr(tr('Severity'))}">${badge(finding.severity)}</td><td data-label="${attr(tr('Source'))}"><span class="badge outline web-scan-source-badge ${attr(finding.webScanSource)}" data-source="${attr(finding.webScanSource)}">${esc(tr(finding.webScanSource==='nuclei'?'Nuclei':'Cumo engine'))}</span></td><td data-label="${attr(tr('Endpoint'))}" class="mono">${esc(finding.host)}:${esc(finding.port??'—')}</td><td data-label="${attr(tr('Family / rule'))}"><span>${esc(finding.webScanFamily)}</span><small>${esc(tr(finding.finding_type||'—'))}</small></td><td data-label="${attr(tr('Status'))}">${badge(finding.status)}</td></tr>`).join('');
  return `<section class="panel web-scan-explorer" aria-label="${attr(tr('Findings explorer'))}"><div class="panel-header"><div><h2>${tr('Findings explorer')}</h2><p>${tr('Recorded Cumo engine and Nuclei findings for the selected web-scan task.')}</p></div><span class="badge outline">${rows.length} ${tr('Findings in view')}</span></div>
    <div class="toolbar web-scan-toolbar"><div class="toolbar-left web-scan-filters">
      <label class="web-scan-filter web-scan-search"><span>${tr('Search')}</span><input id="web-scan-search" type="search" value="${attr(webScanFilters.search)}" placeholder="${attr(tr('Search findings, rules, hosts or evidence'))}" aria-label="${attr(tr('Search findings, rules, hosts or evidence'))}"></label>
      ${webScanFilterSelect('web-scan-source-filter','Source',sourceFilters,webScanFilters.source)}
      ${webScanFilterSelect('web-scan-severity-filter','Severity',severityOptions,webScanFilters.severity)}
      ${webScanFilterSelect('web-scan-status-filter','Review status',statusOptions,webScanFilters.status)}
      ${webScanFilterSelect('web-scan-family-filter','Rule / family',familyOptions,webScanFilters.family)}
    </div><div class="actions">${button('web-scan-filter-reset','Clear filters','refresh')}</div></div>
    ${rows.length?`<div class="table-wrap"><table class="record-table web-scan-register"><thead><tr>${webScanSortHeader('title','Finding')}${webScanSortHeader('severity','Severity')}${webScanSortHeader('source','Source')}${webScanSortHeader('endpoint','Endpoint')}${webScanSortHeader('family','Family / rule')}${webScanSortHeader('status','Status')}</tr></thead><tbody>${body}</tbody></table></div><div class="panel-footer web-scan-footer"><span>${tr('Findings in view')}: ${rows.length} · ${page+1} / ${pages}</span><div class="actions"><button type="button" class="button small" data-action="web-scan-page" data-page="${page-1}" ${page===0?'disabled':''}>${tr('Previous')}</button><button type="button" class="button small" data-action="web-scan-page" data-page="${page+1}" ${page===pages-1?'disabled':''}>${tr('Next')}</button></div></div>`:empty('shield',tr('No web findings for this task'),tr(all.length?'Change the filters or search text.':'Run a web scan or choose another task to inspect recorded web findings.'))}</section>`;
}
function webScanAnalysisPanel(task){
  if(!task)return '';
  const rows=webScanFindingsFor(task);
  const group=selector=>{
    const counts=new Map();
    for(const finding of rows){const key=String(selector(finding)||'');if(!key)continue;counts.set(key,(counts.get(key)||0)+1);}
    return Array.from(counts).sort((left,right)=>right[1]-left[1]||left[0].localeCompare(right[0]));
  };
  const sourceCounts=group(finding=>finding.webScanSource);
  const severityCounts=group(finding=>finding.severity);
  const familyCounts=group(finding=>finding.webScanFamily).slice(0,10);
  const rank={critical:0,high:1,medium:2,low:3,info:4};
  const focus=rows.filter(finding=>finding.status==='open').sort((left,right)=>(rank[left.severity]??5)-(rank[right.severity]??5)||String(left.title||'').localeCompare(String(right.title||''))).slice(0,5);
  const list=(entries,renderKey)=>`<ul class="web-scan-counts">${entries.length?entries.map(([key,count])=>`<li>${renderKey(key)}<strong class="mono">${count}</strong></li>`).join(''):`<li class="muted">${tr('None recorded')}</li>`}</ul>`;
  return `<section class="panel web-scan-analysis" aria-label="${attr(tr('Web scan analysis'))}"><div class="panel-header"><div><h2>${tr('Web scan analysis')}</h2><p>${tr('New Cumo web findings require a retained HTTP exchange. Other checks remain in scan coverage.')}</p></div><span class="badge outline">${rows.length}</span></div><div class="web-scan-analysis-grid">
    <section><h3>${tr('Findings by source')}</h3>${list(sourceCounts,key=>`<span class="badge outline web-scan-source-badge ${attr(key)}">${esc(tr(key==='nuclei'?'Nuclei':'Cumo engine'))}</span>`)}</section>
    <section><h3>${tr('Findings by severity')}</h3>${list(severityCounts,key=>badge(key))}</section>
    <section class="web-scan-family-counts"><h3>${tr('Findings by rule / family')}</h3>${list(familyCounts,key=>`<span class="mono">${esc(key)}</span>`)}</section>
    <section class="web-scan-focus"><h3>${tr('Current focus')}</h3><p class="muted">${tr('Highest-severity open items in this task.')}</p>${focus.length?focus.map(finding=>`<button type="button" class="web-scan-focus-item" data-action="finding-detail" data-task="${attr(task.id)}" data-id="${attr(finding.id)}">${badge(finding.severity)}<span class="badge outline web-scan-source-badge ${attr(finding.webScanSource)}" data-source="${attr(finding.webScanSource)}">${esc(tr(finding.webScanSource==='nuclei'?'Nuclei':'Cumo engine'))}</span><strong>${esc(finding.title)}</strong><span class="mono">${esc(finding.host)}:${esc(finding.port??'—')}</span></button>`).join(''):`<p class="muted">${tr('No open items.')}</p>`}</section>
  </div></section>`;
}
function webScanExportPanel(task){
  const disabled=task?'':'disabled';
  return `<section class="panel web-scan-exports" aria-label="${attr(tr('Web-scan report'))}"><div class="panel-header"><div><h2>${tr('Web-scan report')}</h2><p>${tr('Exports use the selected task and the web report template.')}</p></div><span class="badge outline">${tr('Web-scan report')}</span></div><div class="panel-body web-scan-export-body"><p class="muted">${esc(tr('HTML and PDF reports render the selected web-scan task with template=web.'))}</p><div class="actions">${button('web-scan-report-html','HTML report','download',false,disabled)}${button('web-scan-report-pdf','PDF report','download',false,disabled)}</div></div></section>`;
}
function webScanView(){
  syncWebScanScope();
  const task=currentWebScanTask();
  if(webScanFilters.task!==(task?.id||''))webScanFilters=webScanFilterDefaults(task?.id||'');
  const running=Boolean(task&&['queued','running','paused'].includes(task.status));
  const stage=running?1:(task?2:0);
  const steps=[[0,'Configure','Targets, profile and reachable scope'],[1,'Run scan','Phases, requests and live progress'],[2,'Review results','Findings, pages and exports']];
  return heading(tr('Web scan'),tr('Scan one or more targets with a profile, follow the phases live, and review Cumo and optional Nuclei findings.'),button('web-scan-open-launcher',tr('New web scan'),'plus',true)+button('web-scan-refresh','Refresh status','refresh'))+
    `<ol class="web-scan-steps" aria-label="${attr(tr('Web scan steps'))}">${steps.map(([index,label,help])=>`<li class="web-scan-step ${index===stage?'is-current':''}" ${index===stage?'aria-current="step"':''}><span class="web-scan-step-index" aria-hidden="true">${index+1}</span><span><strong>${tr(label)}</strong><small>${tr(help)}</small></span></li>`).join('')}</ol>`+
    `<div class="web-scan-workflow">`+
    (task?`<details class="web-scan-new-draft" data-view-key="web-scan-new-draft" ${webScanLaunchOpen?'open':''}><summary>${tr('New web scan')}</summary>${webScanLauncherPanel()}</details>`:webScanLauncherPanel())+webScanLivePanel(task)+webScanExportPanel(task)+`</div>`;
}
function selectWebScanTask(id){
  webScanTaskId=state.tasks.some(task=>task.id===id)?id:'';
  webScanFilters=webScanFilterDefaults(webScanTaskId);webScanSitePage=0;webScanSiteOrigin='all';webScanSiteSearch='';
  if(page==='web-scan')render();
}
async function refreshWebScanTask(){
 const selected=currentWebScanTask();if(!selected)return;
 const generation=refreshGeneration,sequence=++refreshSequence,id=selected.id,workspace=currentWorkspaceId();
 refreshInFlight++;
 try{
  const result=await api(`/api/tasks/${encodeURIComponent(id)}/workspace`);
  if(generation!==refreshGeneration||sequence!==refreshSequence||workspace!==currentWorkspaceId()||currentWebScanTask()?.id!==id)return;
  if(result.task?.id!==id)throw new Error('Invalid task workspace response');
  const next=result.task;
  for(const preview of next.web_event_previews||[]){const browser=next.assets?.[preview.asset_index]?.services?.[preview.service_index]?.fingerprint?.web_scans?.[preview.report_index]?.browser;if(browser)Object.defineProperty(browser,'event_preview_total',{value:preview.event_count,enumerable:false});}
  notifyTaskCompletions(state,{tasks:[next]});
  state.tasks=state.tasks.map(task=>task.id===id?next:task);
  state.events=[...(state.events||[]).filter(event=>!webScanEventBelongs(event,id)),...(result.events||[])];
  webScanTaskUpdatedAt.set(id,Date.now());disconnected=false;updateRunningTaskCount();
  document.getElementById('connection-status').textContent=tr('Engine connected');
  if(page==='web-scan')render();updateLiveSpeedCharts();
 }catch(error){
  if(generation!==refreshGeneration||sequence!==refreshSequence||workspace!==currentWorkspaceId()||currentWebScanTask()?.id!==id)return;
  disconnected=true;document.getElementById('connection-status').textContent=tr('Engine disconnected');updateWebScanStatus();
 }finally{refreshInFlight--;}
}
function webScanLifecycle(){
  if(page!=='web-scan'){webScanStopPolling();return;}
  const task=currentWebScanTask();
  const active=!document.hidden&&task&&['queued','running','paused'].includes(task.status)&&!webScanBusy;
  if(!active){webScanStopPolling();return;}
  if(webScanPollTimer!=null)return;
  if(typeof setInterval!=='function')return;
  webScanPollTimer=setInterval(()=>{
    if(page!=='web-scan'||document.hidden||webScanBusy){webScanStopPolling();return;}
    const selected=currentWebScanTask();
    if(!selected||!['queued','running','paused'].includes(selected.status)){webScanStopPolling();return;}
    if(!busy&&!refreshInFlight)refreshWebScanTask();
  },2000);
}
async function downloadWebScanReport(kind){
  const task=currentWebScanTask();
  if(!task){toast(tr('Select a web-scan task before generating a report.'));return;}
  const workspaceId=currentWorkspaceId(),headers={};
  if(workspaceId)headers['X-Cumo-Workspace']=workspaceId;
  const response=await fetch(`/api/report.${kind}?tasks=${encodeURIComponent(task.id)}&template=web`,{headers,signal:AbortSignal.timeout(180000)});
  if(!response.ok){const message=await response.text();throw new Error(message.slice(0,300)||tr('Web-scan report could not be created'));}
  const blob=await response.blob();
  const url=URL.createObjectURL(blob);
  const link=document.createElement('a');
  link.href=url;link.download=kind==='pdf'?'cumo-web-scan-report.pdf':'cumo-web-scan-report.html';
  document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
  toast(tr(kind==='pdf'?'Web-scan PDF report downloaded':'Web-scan HTML report downloaded'));
}
document.addEventListener('click',async event=>{
  const element=event.target.closest('[data-action]');if(!element)return;
  const action=element.dataset.action;if(!action?.startsWith('web-scan-'))return;
  event.preventDefault?.();
  try{
    if(action==='web-scan-tab'){webScanActivateTab(element.dataset.tab);return;}
    if(action==='web-scan-speed'){webScanActivateTab('overview');document.querySelector('[data-speed-task] [data-speed-key=operations_per_second]:not(:disabled),[data-speed-task] [data-speed-key=concurrency]')?.focus();return;}
    if(action==='web-scan-open-launcher'){webScanLaunchOpen=true;const draft=document.querySelector('.web-scan-new-draft');if(draft)draft.open=true;document.getElementById('web-scan-targets')?.focus();return;}
    if(action==='web-scan-severity'){webScanFilters.severity=element.dataset.severity;webScanFilters.page=0;webScanTab='findings';render();return;}
    if(action==='web-scan-site-page'){webScanSitePage=Math.max(0,Number(element.dataset.page)||0);render();return;}
    if(action==='web-scan-page'){
      const row=webScanInventory(currentWebScanTask()).find(row=>row.key===element.dataset.key);if(!row)return;
      showDialog(dialogHeader(tr('Page details'),esc(row.origin))+`<div class="dialog-body"><h3 class="mono">${esc(row.path)}</h3><dl class="web-scan-facts"><div><dt>${tr('HTTP status')}</dt><dd>${esc(row.status)}</dd></div><div><dt>${tr('Content type')}</dt><dd>${esc(row.media_type||tr('Not reported yet'))}</dd></div><div><dt>${tr('Observation identity')}</dt><dd class="mono">${esc(row.identity_hash||tr('Not reported yet'))}</dd></div></dl><p class="muted">${tr('Identifiers are redacted; distinct observations are retained.')}</p></div>`);return;
    }
    if(action==='web-scan-preview'){await previewWebScan();return;}
    if(action==='web-scan-start'){await startWebScan();return;}
    if(action==='web-scan-load-file'){document.getElementById('web-scan-target-file')?.click();return;}
    if(action==='web-scan-refresh'){if(!refreshInFlight)await refresh();return;}
    if(action==='web-scan-sort'){
      const key=String(element.dataset.sort||'');
      if(webScanFilters.sort===key)webScanFilters.dir=webScanFilters.dir==='asc'?'desc':'asc';
      else{webScanFilters.sort=['title','source','endpoint','family','status','severity'].includes(key)?key:'severity';webScanFilters.dir='asc';}
      webScanFilters.page=0;render();return;
    }
    if(action==='web-scan-page'){
      const pageNumber=Number(element.dataset.page);
      if(Number.isInteger(pageNumber)&&pageNumber>=0){webScanFilters.page=pageNumber;render();}
      return;
    }
    if(action==='web-scan-filter-reset'){webScanFilters=webScanFilterDefaults(webScanTaskId);render();return;}
    if(action==='web-scan-report-html'||action==='web-scan-report-pdf'){
      if(webScanReportBusy)return;
      webScanReportBusy=true;element.disabled=true;
      try{await downloadWebScanReport(action==='web-scan-report-pdf'?'pdf':'html');}
      catch(error){toast(error.message);}
      finally{webScanReportBusy=false;if(element.isConnected)element.disabled=false;}
    }
  }catch(error){toast(error.message);}
});
document.addEventListener('input',event=>{
  const element=event.target;
  if(element.id==='web-scan-search'){webScanFilters.search=element.value;webScanFilters.page=0;render();return;}
  if(['web-scan-name','web-scan-targets','web-scan-port','web-scan-build-digests'].includes(element.id)){
    readWebScanForm();webScanUpdatePreviewDom();
    if(element.id==='web-scan-targets'){updateWebScanTargetCount();updateWebScanTargetValidation();}
  }
  if(element.id==='scan-targets'||element.id==='scan-exclusions'){updateScanTargetValidation();return;}
});
document.addEventListener('change',async event=>{
  const element=event.target;
  if(element.id==='web-scan-task-select'){selectWebScanTask(element.value);return;}
  if(element.id==='web-scan-scheme'||element.id==='web-scan-nuclei'||element.id==='web-scan-profile'){readWebScanForm();webScanUpdatePreviewDom();return;}
  if(element.id==='web-scan-target-file'){
    const file=element.files&&element.files[0];
    element.value='';
    if(!file)return;
    try{
      readWebScanForm();
      appendWebScanTargets(parseWebScanTargetFile(await readWebScanTargetFile(file)));
      webScanError='';
      toast(tr('Targets loaded from file.'));
      if(page==='web-scan')render();
    }catch(error){webScanError=error.message;if(page==='web-scan')render();}
    return;
  }
  if(['web-scan-source-filter','web-scan-severity-filter','web-scan-status-filter','web-scan-family-filter'].includes(element.id)){
    const key={source:'source',severity:'severity',status:'status',family:'family'}[element.id.split('-')[2]];
    if(key){webScanFilters[key]=element.value;webScanFilters.page=0;render();}
  }
});
document.addEventListener('keydown',event=>{
  const row=event.target.closest?.('.web-scan-row[data-action]');
  if(!row||event.target!==row||!['Enter',' '].includes(event.key))return;
  event.preventDefault?.();row.click();
});
document.addEventListener('visibilitychange',()=>webScanLifecycle());

function factoryProfile(matched){return (state.factory_credentials?.profiles||[]).find(p=>p.id===matched.factory_profile);}
function credentialOrigin(matched){return matched.factory_profile?'Factory default':matched.dictionary_profile?'Bundled dictionary':'Custom credentials';}
function factoryProfilePanel(){const profiles=state.factory_credentials?.profiles||[];return profiles.length?`<details class="panel space-top"><summary class="panel-header"><span>Documented factory credential profiles</span> · ${profiles.length}</summary><div class="notice">${icon('shield')}<span>Matching product defaults run first when credential auditing is enabled. The same attempt budget, delay, trust checks and cancellation apply. Unique device-label passwords and unsupported login forms are not guessed.</span></div>${table(['Product','Protocol','Scope / conditions','Reference'],profiles.map(p=>{const ref=safeHttpUrl(p.reference);return `<tr><td>${technologyIcon(p.product)}${esc(p.product)}</td><td>${p.protocols.map(esc).join(' / ')}</td><td>${esc(tr(p.condition))}</td><td>${ref?`<a href="${attr(ref)}" target="_blank" rel="noopener noreferrer">${esc(tr('Manufacturer documentation'))}</a>`:esc(tr('Manufacturer documentation'))}</td></tr>`;}))}</details>`:'';}
function accountsView(){const rows=selectedTasks().flatMap(task=>task.assets.flatMap(asset=>asset.services.flatMap(service=>(service.audit?.matches||[]).map(match=>({task,asset,service,match}))))).filter(x=>matches(x.asset.host,x.match.protocol,x.match.username,x.task.name,x.match.factory_profile,factoryProfile(x.match)?.product,credentialOrigin(x.match),tr(credentialOrigin(x.match))));const defaults=rows.filter(x=>x.match.factory_profile).length;return heading('Accounts','Accepted credential audit results, separated from findings and exposure.')+`<section class="panel"><div class="panel-header"><div><h2>Accepted account checks</h2><p>Passwords are never retained or displayed.</p></div><span class="badge outline">${rows.length} <span>accepted</span> · ${defaults} <span>factory defaults</span></span></div>${toolbar()}${rows.length?table(['Host','Service','Protocol','Username','Credential type','Product / profile','Task','Result'],rows.map(({task,asset,service,match})=>`<tr><td><button class="text-link" data-action="port-detail" ${dataAttrs(task.id,asset.host)} data-port="${service.port}">${esc(asset.host)}</button></td><td>${serviceIdentityIcon(service)}${service.port}</td><td>${esc(match.protocol)}</td><td>${esc(match.username||'Community / password entry')}</td><td><span class="badge ${match.factory_profile?'high':'outline'}">${esc(tr(credentialOrigin(match)))}</span></td><td>${match.factory_profile?esc(factoryProfile(match)?.product||match.factory_profile):'—'}</td><td>${esc(task.name)}</td><td>${badge('accepted')}</td></tr>`)):empty('shield','No accepted credentials','Enable an authorized credential audit on a scan to review results here.')}</section>${factoryProfilePanel()}`;}

function nvdScanWaiting(task){const mirror=state.vulnerability_intel_status?.mirror;return task.status==='queued'&&!task.safe_discovery&&task.assessments!==false&&Boolean(mirror?.running)&&(mirror.phase==='loading'||!mirror.catalog_complete);}
let taskLogSession=null;
function runningTaskCount(){return state.tasks.filter(task=>task.status==='running').length;}
function runningTaskBadge(){const count=runningTaskCount();return `<span id="running-task-count" class="nav-count nav-count-running" title="${attr(tr('Running scans'))}" aria-label="${attr(tr('Running scans'))}: ${count}" ${count?'':'hidden'}>${count}</span>`;}
function updateRunningTaskCount(){const badge=document.getElementById('running-task-count');if(!badge)return;const count=runningTaskCount();badge.textContent=String(count);badge.hidden=count===0;badge.title=tr('Running scans');badge.setAttribute?.('aria-label',`${tr('Running scans')}: ${count}`);}
function updateWorkspaceChrome(){
  const name=state.workspace?.name||tr('Local workspace');
  const label=document.getElementById('workspace-current-name');if(label)label.textContent=name;
  const select=document.getElementById('workspace-switcher');
  if(select){
    const list=state.workspaces||[];
    select.innerHTML=list.map(ws=>`<option value="${attr(ws.id)}" ${ws.id===state.workspace?.id?'selected':''}>${esc(ws.name)}${ws.running?` (${ws.running})`:''}</option>`).join('');
  }
  const avatar=document.querySelector('.workspace-avatar');
  if(avatar)avatar.textContent=(name.trim()[0]||'L').toUpperCase();
}
function taskLogVisible(session){return taskLogSession===session&&document.getElementById('task-log-console')?.dataset?.task===session.id&&dialog.open;}
function renderTaskLog(){
  const session=taskLogSession;if(!session||!taskLogVisible(session))return;
  const task=session.task;const report=task.nuclei_report||{};
  const summary=document.getElementById('task-log-summary');
  summary.innerHTML=`${badge(task.status)}<span>${esc(tr('Phase:'))} ${esc(localizeText(task.phase||'discovery'))}</span><span>${Number(task.checked||0)} / ${Number(task.total||0)} ${tr('probes')}</span><span>${Number(task.asset_count??task.assets?.length??0)} ${tr('assets')}</span><span>${Number(task.finding_count??task.findings?.length??0)} ${tr('findings')}</span>${report.status?`<span>Nuclei · ${esc(tr(report.status))} · ${Number(report.requests||0)} ${tr('requests')} · ${Number(report.matches||0)} ${tr('template matches')} · ${Number(report.percent||0)}% · ${Number(report.templates||0)} ${tr('templates')} · ${Number(report.errors||0)} ${tr('errors')}${report.last_template_id?` · ${tr('last match')} <span class="mono">${esc(report.last_template_id)}</span>`:''}</span>`:''}`;
  document.getElementById('task-log-connection').textContent=tr(session.error?'Live log connection lost. Retrying…':session.paused?'Live updates paused; the scan continues.':'Live · updates every 2 seconds');
  document.getElementById('task-log-monitor-toggle').textContent=tr(session.paused?'Resume live updates':'Pause live updates');
  document.getElementById('task-log-error').textContent=session.error||task.error||report.error||'';
  document.getElementById('task-log-retention').textContent=session.dropped?`${Number(session.dropped)} ${tr('older entries are outside the retained log window.')}`:tr('Task events are retained across application restarts.');
  const key=JSON.stringify([session.cursor,session.generation,session.filter,state.settings.language]);
  if(session.renderKey===key)return;session.renderKey=key;
  const log=document.getElementById('task-log-entries');const top=log.scrollTop||0;
  const filter=session.filter.toLocaleLowerCase();const rows=session.entries.filter(entry=>localizeText(entry.message).toLocaleLowerCase().includes(filter));
  log.innerHTML=rows.length?rows.map(entry=>`<div class="task-console-row tone-${attr(taskLogTone(entry.message))}"><time>${esc(date(entry.timestamp))}</time><span>${esc(localizeText(entry.message))}</span></div>`).join(''):`<p class="muted panel-body">${tr(filter?'No matching log entries.':'Waiting for task events…')}</p>`;
  log.scrollTop=session.follow?log.scrollHeight:top;
}
async function pollTaskLog(){
  const session=taskLogSession;if(!session||!taskLogVisible(session)||session.paused||session.loading)return;
  session.loading=true;
  try{
    const result=await api(`/api/tasks/${encodeURIComponent(session.id)}/logs?after=${session.cursor}${session.generation===null?'':'&generation='+session.generation}`);
    if(!taskLogVisible(session))return;
    session.entries=result.reset?result.entries:[...session.entries,...result.entries];
    session.entries=session.entries.slice(-Math.min(Number(result.limit)||1000,1000));session.cursor=result.cursor;session.generation=result.generation;session.dropped=result.dropped;session.task=result.task;session.error='';renderTaskLog();
  }catch(error){if(taskLogVisible(session)){session.error=error.message;renderTaskLog();}}
  finally{session.loading=false;}
}
async function openTaskLog(id){
  const task=state.tasks.find(task=>task.id===id);if(!task)return;
  taskLogSession={id,task,cursor:0,generation:null,entries:[],dropped:0,filter:'',paused:false,follow:true,loading:false,error:''};
  showDialog(dialogHeader(`${esc(task.name)} · ${tr('Live scan logs')}`,'Follow discovery, service analysis, credential checks, web capture and Nuclei.')+`<div class="dialog-body" id="task-log-console" data-task="${attr(id)}"><div id="task-log-summary" class="task-console-summary" role="status"></div><div class="task-console-controls"><label class="field" for="task-log-filter"><span>Filter task logs</span><input id="task-log-filter" type="search" autocomplete="off" placeholder="Phase, service or message…"></label><label class="checkbox-label"><input id="task-log-follow" type="checkbox" checked>Follow latest</label><button id="task-log-monitor-toggle" class="button" data-action="task-log-monitor">Pause live updates</button><button class="button" data-action="task-log-download">${icon('download')}Download task log</button></div><p id="task-log-connection" class="status-line"></p><p id="task-log-error" class="error-inline" role="alert"></p><div id="task-log-entries" class="task-console-output" role="log" aria-label="Live scan logs" aria-live="off" tabindex="0"></div><small id="task-log-retention"></small></div><div class="dialog-footer">${button('close','Close','close')}</div>`);
  dialog.classList.add('asset-dialog');renderTaskLog();await pollTaskLog();
}

let taskStatusScope='all',taskPage=0;
Object.assign(trText,{
 'Scan activity':'Tarama etkinliği','Matching scan task':'Eşleşen tarama görevi','Matching scan tasks':'Eşleşen tarama görevleri','In progress':'Çalışıyor','Waiting':'Bekliyor','Needs attention':'İnceleme gerekiyor',
 'No active scans':'Etkin tarama yok','Recorded evidence':'Kaydedilen kanıtlar','Recorded findings':'Kaydedilen bulgular','Scan configuration':'Tarama yapılandırması',
 'Task status distribution':'Tarama durum dağılımı','Open scan details':'Tarama ayrıntılarını aç','No findings recorded':'Kaydedilmiş bulgu yok'
});
function scanActivitySummary(tasks){
 const groups=[['running','In progress','scan-start'],['waiting','Waiting','clock'],['completed','Completed','check'],['attention','Needs attention','findings']];
 const category=task=>task.status==='running'?'running':['queued','paused'].includes(task.status)?'waiting':task.status==='completed'?'completed':'attention';
 const counts=Object.fromEntries(groups.map(([key])=>[key,tasks.filter(task=>category(task)===key).length]));
 const active=tasks.filter(task=>['running','paused','queued'].includes(task.status)).slice(0,3);
 return `<section class="scan-activity-summary" aria-label="${attr(tr('Scan activity'))}"><div class="scan-activity-heading"><div><span class="section-index">CUMO / ${tr('Scan activity')}</span><h2>${tr('Task status distribution')}</h2></div><span>${countLabel(tasks.length,'Matching scan task','Matching scan tasks')}</span></div><div class="scan-status-chart" role="img" aria-label="${attr(groups.map(([key,label])=>tr(label)+': '+counts[key]).join(', '))}">${groups.filter(([key])=>counts[key]).map(([key])=>`<span class="tone-${key}" style="flex:${counts[key]}"></span>`).join('')}</div><div class="scan-status-legend">${groups.map(([key,label,ico])=>`<div class="tone-${key}"><span class="scan-legend-icon">${icon(ico)}</span><div><strong>${counts[key].toLocaleString()}</strong><span>${tr(label)}</span></div></div>`).join('')}</div>${active.length?`<div class="scan-active-list">${active.map(task=>`<button class="scan-active-task" data-action="task-detail" data-id="${attr(task.id)}"><span class="scan-active-mark tone-${category(task)}">${icon(task.web_scan?'globe':'network')}</span><span><strong>${esc(task.name||task.id)}</strong><small>${esc(tr(task.waiting_reason||task.phase||task.status))}</small></span>${badge(task.status)}${icon('arrow')}</button>`).join('')}</div>`:`<p class="scan-no-active">${icon('scan-pause')}${tr('No active scans')}</p>`}</section>`;
}
function scanEvidenceSummary(task){
 const summary=taskSummary(task),levels=['critical','high','medium','low','info'];
 return `<section id="scan-evidence-summary" class="scan-evidence-summary" aria-label="${attr(tr('Recorded evidence'))}"><div class="scan-evidence-counts">${[['assets',summary.assets,'Assets'],['network',summary.services,'Services'],['findings',summary.findings,'Recorded findings']].map(([ico,value,label])=>`<div>${icon(ico)}<strong>${Number(value).toLocaleString()}</strong><span>${tr(label)}</span></div>`).join('')}</div><div class="scan-evidence-severity"><h3>${tr('Findings by severity')}</h3><div class="scan-severity-chart" role="img" aria-label="${attr(levels.map(level=>tr(level)+': '+summary.severities[level]).join(', '))}">${levels.filter(level=>summary.severities[level]).map(level=>`<span class="severity-${level}" style="flex:${summary.severities[level]}"></span>`).join('')}</div>${summary.findings?`<div class="scan-severity-legend">${levels.map(level=>`<span class="severity-${level}"><i></i>${esc(tr(level))}<strong>${summary.severities[level]}</strong></span>`).join('')}</div>`:`<p class="muted">${tr('No findings recorded')}</p>`}</div></section>`;
}
function tasksView(){if(typeof smbScanRefresh==='function')smbScanRefresh();const tasks=state.tasks.filter(t=>matches(t.name,t.targets,t.status)&&(taskStatusScope==='all'||t.status===taskStatusScope)),pages=Math.max(1,Math.ceil(tasks.length/50));taskPage=Math.min(taskPage,pages-1);return heading('Scan tasks','Plan discoveries, follow progress, and revisit previous results.',button('import','Import tasks','upload')+button('compare-scans','Compare scans','compare')+button('tasks-scan-web',tr('Web scan'),'cumo-web-scan')+button('tasks-scan-smb',tr('SMB scan'),'cumo-smb-scan')+button('go-active-directory',tr('Active Directory scan'),'shield')+button('new-scan','New scan','plus',true))+(typeof scanCapabilityPanel==='function'?scanCapabilityPanel():'')+scanActivitySummary(state.tasks.filter(t=>matches(t.name,t.targets,t.status)))+(typeof smbTasksPanel==='function'?smbTasksPanel():'')+(typeof safeScanForm==='function'?safeScanForm():'')+`<section class="panel"><div class="panel-header"><h2>Task history & queue</h2><label class="task-status-filter">${tr('Task status')} <select id="task-status-scope" aria-label="${attr(tr('Task status'))}">${['all',...new Set([...state.tasks.map(t=>t.status),...(taskStatusScope==='all'?[]:[taskStatusScope])])].map(status=>`<option value="${attr(status)}" ${taskStatusScope===status?'selected':''}>${status==='all'?tr('All statuses'):esc(tr(status.charAt(0).toUpperCase()+status.slice(1)))}</option>`).join('')}</select></label><span class="badge outline">${countLabel(tasks.length,'task')}</span></div>${tasks.length?table(['Task / scope','Status','Last activity','Progress','Assets','Actions'],tasks.slice(taskPage*50,(taskPage+1)*50).map(t=>`<tr class="${['running','paused','queued'].includes(t.status)?'task-row-live':''}"><td><button class="text-link" data-action="task-detail" data-id="${attr(t.id)}"><strong>${esc(t.name)}</strong></button><small class="mono">${esc(t.targets.slice(0,55))}${t.targets.length>55?'…':''}</small></td><td>${badge(t.status)}${t.error?'<small class="error-inline">Scan error · open details</small>':''}${t.status==='running'&&t.phase?`<small>${esc(localizeText(t.phase))}</small>`:''}${nvdScanWaiting(t)?'<small>Waiting for the initial NVD catalog</small>':''}${t.ad_follow_up?`<small>${adText('AD follow-up','AD takip taraması')} · ${esc(tr(t.ad_follow_up.status))} · ${Number(t.ad_follow_up.processed)}/${Number(t.ad_follow_up.total)}</small>`:''}</td><td><div class="task-timing">${taskTiming(t)}</div></td><td>${scanProgressBar(t)}</td><td>${t.assets.length}</td><td><div class="task-row-actions">${nextScanAction(t)}${button('task-live-log','Live logs','activity',false,`data-id="${attr(t.id)}"`)}${scanActions(t,true)}</div></td></tr>`),'task-table'):empty('tasks',query||taskStatusScope!=='all'?'No matching tasks':'Ready for your first discovery',query||taskStatusScope!=='all'?'Change the search or task status filter.':'Enter a host, an IP range or a subnet. Your scan history will appear here.',button('new-scan','Create a scan task','plus',true))}${pages>1?`<div class="panel-footer"><span>${taskPage+1} / ${pages} · ${countLabel(tasks.length,'task')}</span><div class="actions">${button('task-page',tr('Previous'),'arrow',false,`data-delta="-1" ${taskPage===0?'disabled':''}`)}${button('task-page',tr('Next'),'arrow',false,`data-delta="1" ${taskPage+1>=pages?'disabled':''}`)}</div></div>`:''}</section>`;}
document.addEventListener('change',event=>{if(event.target.id==='task-status-scope'){taskStatusScope=event.target.value;taskPage=0;render();}});


function compareDialog(){
  const tasks=state.tasks.filter(task=>['completed','imported'].includes(task.status));
  const options=selected=>tasks.map(task=>`<option value="${attr(task.id)}" ${task.id===selected?'selected':''}>${esc(task.name)} · ${date(task.created_at)}</option>`).join('');
  showDialog(dialogHeader('Compare scan results','Choose two completed scans. Missing hosts and services are called removed only when scan scope and coverage match.')+`<form id="comparison-form"><div class="dialog-body"><div class="field-row"><div class="field"><label for="comparison-baseline">Baseline scan</label><select id="comparison-baseline" name="baseline" required>${options(tasks[1]?.id||tasks[0]?.id)}</select></div><div class="field"><label for="comparison-current">Current scan</label><select id="comparison-current" name="current" required>${options(tasks[0]?.id)}</select></div></div><p class="error-inline" id="comparison-error" role="alert"></p><div id="comparison-results" aria-live="polite"></div></div><div class="dialog-footer"><button class="button" type="button" data-action="close">Close</button><button class="button primary" type="submit" ${tasks.length<2?'disabled':''}>Compare</button></div></form>`);
  dialog.classList.add('comparison-dialog');
}

let comparisonResult=null,comparisonPages={};
function comparisonSource(task,label){return `<section><h3>${tr(label)}</h3><strong>${esc(task?.name||tr('Not recorded'))}</strong><time class="mono">${task?date(task.finished_at||task.created_at):'—'}</time>${task?`<dl><div><dt>${tr('Targets')}</dt><dd><pre>${esc(task.targets)}</pre></dd></div><div><dt>${tr('TCP ports')}</dt><dd class="mono">${esc(task.ports)}</dd></div><div><dt>${tr('Status')}</dt><dd>${badge(task.status)} · <span class="mono">${task.checked} / ${task.total}</span></dd></div><div><dt>${tr('Exclusions')}</dt><dd>${esc(task.exclusions||tr('None'))}</dd></div></dl><details><summary>${tr('Scan options')}</summary><pre>${esc(JSON.stringify({mode:task.discovery_mode||null,assessments:task.assessments,advanced:task.advanced||{},nuclei:task.nuclei?.enabled??null,credential_audit:task.audit?.enabled??null},null,2))}</pre></details>`:''}</section>`;}
function comparisonEvidence(task,item){const asset=task?.assets.find(a=>a.host===item.host);if(!asset)return tr('Not observed in this scan');const protocol=(item.protocol||'TCP').toUpperCase();if(protocol==='UDP'){const p=asset.discovery?.udp?.find(p=>p.port===item.port&&p.status==='responded');return p?p.evidence:tr('Not observed in this scan');}const service=asset.services.find(s=>s.port===item.port);return service?[service.basis,service.evidence,...(service.fingerprint?.evidence||[])].filter(Boolean).join('\n\n'):tr('Not observed in this scan');}
function comparisonView(result){
  const baseline=state.tasks.find(t=>t.id===result.baseline_id),current=state.tasks.find(t=>t.id===result.current_id);
  const list=(key,title,rows,render)=>{const pages=Math.max(1,Math.ceil(rows.length/25));comparisonPages[key]=Math.min(comparisonPages[key]||0,pages-1);const index=comparisonPages[key];if(!rows.length)return `<div class="diff-empty"><span>${tr(title)}</span><strong class="mono">0</strong><small>${tr('No changes.')}</small></div>`;return `<section class="panel space-top"><div class="panel-header"><h3>${tr(title)}</h3><span class="mono">${rows.length}</span></div>${rows.length?rows.slice(index*25,(index+1)*25).map(render).join(''):`<p class="muted panel-body">${tr('No changes.')}</p>`}${pages>1?`<div class="panel-footer"><span>${index+1} / ${pages}</span><div class="actions">${button('comparison-page',tr('Previous'),'arrow',false,`data-key="${key}" data-delta="-1" ${index===0?'disabled':''}`)}${button('comparison-page',tr('Next'),'arrow',false,`data-key="${key}" data-delta="1" ${index===pages-1?'disabled':''}`)}</div></div>`:''}</section>`;};
  const service=(item,kind)=>`<article class="service-diff ${kind}"><header><strong class="mono">${esc(item.host)}:${item.port}/${esc(item.protocol||'TCP')}</strong><span>${tr(kind==='added'?'Added services':kind==='missing'?'No longer observed services':'Changed services')}</span></header>${kind==='changed'?diffFingerprintRow(item.before||item.name,item.after||item.name):''}<div class="diff-columns"><section><h4>${tr('Baseline scan')}</h4><p>${esc(kind==='added'?tr('Not observed in this scan'):item.before||item.name)}</p><details><summary>${tr('Recorded evidence')}</summary><pre>${esc(comparisonEvidence(baseline,item))}</pre></details></section><section><h4>${tr('Current scan')}</h4><p>${esc(kind==='missing'?tr('Not observed in this scan'):item.after||item.name)}</p><details><summary>${tr('Recorded evidence')}</summary><pre>${esc(comparisonEvidence(current,item))}</pre></details></section></div></article>`;
  const scope=result.same_scope?'<div class="notice">The declared scan scopes and coverage match; missing observations are listed as no longer observed.</div>':'<div class="notice warning">The scan scope or completed coverage differs. Missing hosts, services, and findings are omitted because absence cannot be compared safely.</div>';
  const meaningful=result.meaningful_changes||[];
  const kindLabels={host_added:'Hosts added',host_removed:'Hosts removed',service_added:'Services added',service_removed:'Services removed',fingerprint_changed:'Fingerprints changed',tls_changed:'TLS changed',finding_opened:'Findings opened',finding_closed:'Findings no longer observed',finding_no_longer_observed:'Findings no longer observed',finding_status_changed:'Finding status'};
  const chips=Object.keys(kindLabels).map(kind=>{const count=meaningful.filter(row=>row.kind===kind).length;return count?('<span class="badge outline meaningful-chip" title="'+attr(tr(kindLabels[kind]))+'">'+esc(tr(kindLabels[kind]))+' · '+count+'</span>'):'';}).filter(Boolean).join('');
  const meaningfulRow=item=>{
    const before=item.before||item.before_status||'',after=item.after||item.after_status||item.detail||'';
    const showDiff=['fingerprint_changed','tls_changed','finding_status_changed','service_added','service_removed'].includes(item.kind);
    return `<div class="log-row meaningful-row kind-${attr(item.kind)}"><span class="badge outline">${esc(tr(kindLabels[item.kind]||item.kind))}</span><span class="mono">${esc(item.host)}${item.port!=null?':'+item.port:''}</span>${showDiff?diffFingerprintRow(before,after):`<small>${esc(item.detail)}</small>`}</div>`;
  };
  return scope+`<div class="comparison-context">${comparisonSource(baseline,'Baseline scan')}${comparisonSource(current,'Current scan')}</div><p><strong>${esc(result.baseline_name)}</strong> → <strong>${esc(result.current_name)}</strong></p>`+
    (chips?`<div class="meaningful-summary notice">${icon('compare')}<span>${tr('Meaningful drift')} · ${meaningful.length}</span><div class="meaningful-chips">${chips}</div></div>`:'')+
    (meaningful.length?list('meaningful','Meaningful changes',meaningful,meaningfulRow):'')+
    list('hosts-added','Added hosts',result.added_hosts,host=>`<div class="log-row mono">+ ${esc(host)}</div>`)+list('hosts-missing','No longer observed hosts',result.missing_hosts,host=>`<div class="log-row mono">− ${esc(host)}</div>`)+
    list('services-added','Added services',result.added_services,item=>service(item,'added'))+list('services-missing','No longer observed services',result.missing_services,item=>service(item,'missing'))+list('services-changed','Changed services',result.changed_services,item=>service(item,'changed'))+
    list('findings','Finding changes',result.finding_changes,item=>{const before=baseline?.findings.find(f=>f.host===item.host&&f.port===item.port&&f.rule_id===item.rule_id&&f.title===item.title),after=current?.findings.find(f=>f.host===item.host&&f.port===item.port&&f.rule_id===item.rule_id&&f.title===item.title);return `<article class="service-diff"><header><strong>${esc(item.title)}</strong><span>${esc(tr(item.change))}</span></header><p class="mono">${esc(item.host)}:${item.port} · ${esc(item.rule_id)}</p><div class="diff-columns">${[[before,'Baseline scan',item.before_status],[after,'Current scan',item.after_status]].map(([finding,label,status])=>`<section><h4>${tr(label)}</h4><p>${esc(tr(status||'Not observed in this scan'))}</p><details><summary>${tr('Recorded evidence')}</summary><pre>${esc(finding?.evidence||tr('Not recorded'))}</pre></details></section>`).join('')}</div></article>`;});
}

function networkView(){const rows=assets().filter(a=>assetMatchesProtocol(a)&&matches(a.host,a.taskName,...a.services.map(s=>s.name+':'+s.port),...(a.discovery?.udp||[]).map(p=>p.protocol)));return heading('Network map','A logical discovery map of the hosts in your workspace.',button('new-scan','New scan','plus',true))+protocolFilterChipBar()+`<section class="map-scope">${toolbar('',`<span class="muted">${countLabel(rows.length,'host record')}</span>`)}</section>`+topologyPanel(rows);}

let captureViewer=null,captureReturn=null,screenshotKind='web',screenshotFilter='all',screenshotPage=0;
let webLandscapeTab='overview',webFocus={kind:'',value:''};
function captureState(web,task){return web.screenshot?'Saved screenshot':web.screenshot_error?'Capture error':['running','queued','paused'].includes(task?.status)?'Capture pending':'No saved screenshot';}
function desktopCaptureEntries(service){return (Array.isArray(service.desktop_captures)?service.desktop_captures:[]).map((capture,index)=>({capture,index})).filter(({capture})=>capture&&['rdp','vnc'].includes(capture.kind));}
function desktopCaptureKey(taskId,host,port,capture,index){return JSON.stringify([taskId,host,Number(port),capture.kind,Number(capture.captured_at)||0,index]);}
function captureRecords(host,port,url,kind='web'){
  return state.tasks.flatMap(task=>task.assets.filter(a=>a.host===host).flatMap(asset=>asset.services.filter(s=>s.port===port).flatMap(service=>kind==='web'?(service.web_pages||[]).filter(web=>web.url===url).map(web=>({task,asset,service,web,kind:'web',key:JSON.stringify([task.id,host,port,url]),time:task.finished_at||task.created_at})):desktopCaptureEntries(service).filter(({capture})=>capture.kind===kind).map(({capture,index})=>({task,asset,service,web:{...capture,url:`${kind.toUpperCase()} ${host}:${port}`,title:tr(`${kind.toUpperCase()} desktop`)},kind,key:desktopCaptureKey(task.id,host,port,capture,index),time:Number(capture.captured_at)||task.finished_at||task.created_at}))))).sort((a,b)=>b.time-a.time||a.task.id.localeCompare(b.task.id)||a.key.localeCompare(b.key));
}
function capturePane(record,label){
  const remote=record.kind!=='web',protocol=remote?record.kind.toUpperCase():`HTTP ${record.web.status_code||'—'}`;
  const dimensions=remote&&record.web.width&&record.web.height?` · ${Number(record.web.width)} × ${Number(record.web.height)}`:'';
  const timeLabel=remote&&Number(record.web.captured_at)>0?'Captured at':'Scan observation time';
  return `<section><header><h3>${tr(label)}</h3><strong>${esc(record.task.name)}</strong><small>${tr(timeLabel)}: <time class="mono">${date(record.time)}</time></small><span>${tr(captureState(record.web,record.task))} · ${esc(protocol)}${dimensions}</span></header><div class="capture-surface ${captureViewer?.native?'native':''}">${record.web.screenshot?`<img data-capture-image src="${screenshotUrl(record.web.screenshot)}" alt="${attr(tr('Saved screenshot')+' · '+record.web.url)}">`:`<p class="capture-unavailable">${esc(record.web.screenshot_error||tr('No saved screenshot'))}</p>`}</div>${record.web.screenshot?`<a class="text-link" href="${screenshotUrl(record.web.screenshot)}" target="_blank" rel="noopener noreferrer">${tr('Open original image')} ↗</a>`:''}</section>`;
}
function openCapture(taskId,host,port,url,kind='web',key=''){
  if(!['web','rdp','vnc'].includes(kind))return;
  const records=captureRecords(host,Number(port),url,kind),current=records.find(r=>r.task.id===taskId&&(!key||r.key===key));if(!current)return;
  if(inspectionContext){saveInspectionDraft();captureReturn={context:{...inspectionContext},history:[...inspectionHistory],drafts:new Map(inspectionDrafts)};}else captureReturn=null;
  const previous=records.find(r=>r.time<current.time&&r.web.screenshot);
  captureViewer={host,port:Number(port),url,kind,current:current.key,baseline:previous?.key||'',native:false};renderCaptureViewer();
}
function renderCaptureViewer(){
  if(!captureViewer)return;const records=captureRecords(captureViewer.host,captureViewer.port,captureViewer.url,captureViewer.kind),current=records.find(r=>r.key===captureViewer.current);if(!current)return;
  if(captureViewer.baseline===current.key)captureViewer.baseline='';const baseline=records.find(r=>r.key===captureViewer.baseline);
  const options=(selected,baseline=false)=>`${baseline?`<option value="">${tr('No comparison')}</option>`:''}`+records.filter(r=>!baseline||r.key!==current.key).map(r=>`<option value="${attr(r.key)}" ${r.key===selected?'selected':''}>${esc(r.task.name)} · ${date(r.time)} · ${tr(captureState(r.web,r.task))}</option>`).join('');
  const history= current.kind==='web'?'History uses the same recorded host, port and URL across workspace scans. Times belong to source scans; an independent capture time was not recorded.':'History uses the same recorded host, port and remote desktop protocol across workspace scans. Capture timestamps are shown when recorded.';
  showDialog(dialogHeader(esc(current.web.title||'Web endpoint'),esc(current.web.url))+`<div class="dialog-body"><div class="capture-controls">${captureReturn?button('capture-return',tr('Back to evidence'),'arrow'):''}<label>${tr('Current scan')}<select id="capture-current">${options(current.key)}</select></label><label>${tr('Compare with')}<select id="capture-baseline">${options(baseline?.key||'',true)}</select></label>${button('capture-scale',tr(captureViewer.native?'Fit image':'Actual pixels'),'search')}</div><p class="muted capture-method">${tr(history)}</p><div class="capture-comparison ${baseline?'split':''}">${capturePane(current,'Current scan')}${baseline?capturePane(baseline,'Baseline scan'):''}</div>${!baseline?`<p class="muted">${tr('Select another recorded observation to compare. No missing image is interpreted as a service change.')}</p>`:''}</div><div class="dialog-footer">${button('close',tr('Close'),'close')}</div>`);
  dialog.classList.add('capture-dialog');
}
document.addEventListener('error',event=>{const image=event.target;if(!image.matches?.('img[data-capture-image]'))return;const message=document.createElement('p');message.className='capture-unavailable';message.setAttribute('role','status');message.textContent=tr('Saved image unavailable. The source task still contains its observation metadata.');image.replaceWith(message);},true);

function screenshotUrl(filename){const id=currentWorkspaceId();return `/screenshots/${encodeURIComponent(filename)}${id?`?workspace=${encodeURIComponent(id)}`:''}`;}
function screenshotCard(web,taskId,host,port){
  const task=state.tasks.find(t=>t.id===taskId);const f=task?.assets.find(a=>a.host===host)?.services.find(s=>s.port===port)?.fingerprint||{};const fid=f.web_fids?.[web.url]||f.fid;
  const status=Number(web.status_code);const auth=status===401||status===403;
  const sev=maxOpenSeverity(taskId,host,port);
  const cert=f.certificate;let tlsChip='';
  if(cert?.not_after!=null){const days=Math.floor((Number(cert.not_after)-Date.now()/1000)/86400);if(days<0)tlsChip=`<span class="capture-chip expired">${tr('Cert expired')}</span>`;else if(days<=30)tlsChip=`<span class="capture-chip expiring">${tr('Cert expiring')}</span>`;}
  const overlays=`<div class="capture-overlays" aria-hidden="true">${auth?`<span class="capture-chip auth">HTTP ${status}</span>`:`<span class="capture-chip">HTTP ${web.status_code||'—'}</span>`}${sev?`<span class="capture-chip severity-${sev}">${esc(tr(sev))}</span>`:''}${tlsChip}</div>`;
  const openUrl=safeHttpUrl(web.url);
  const headingLink=openUrl?`<a href="${attr(openUrl)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(web.url)} ↗</a>`:`<span class="mono">${esc(web.url)}</span>`;
  return `<article class="web-capture"><div class="capture-heading">${headingLink}<span class="badge outline">HTTP ${web.status_code}</span>${web.authenticated?`<span class="badge outline">${tr('Authenticated capture')}</span>`:''}</div><div class="capture-surface-wrap">${overlays}${web.screenshot?`<button type="button" class="capture-image" data-action="capture-open" ${dataAttrs(taskId,host)} data-port="${port}" data-url="${attr(web.url)}" aria-label="Open screenshot of ${attr(web.url)}"><img data-capture-image loading="lazy" src="${screenshotUrl(web.screenshot)}" alt="Captured web interface at ${attr(web.url)}"></button>`:`<div class="capture-placeholder">${icon('globe')}<span>${web.screenshot_error?esc(web.screenshot_error):tr(captureState(web,task))}</span></div>`}</div><div class="capture-caption"><div class="capture-source"><span class="mono">${esc(host)}:${port}</span><span>${tr(captureState(web,task))}</span><small>${tr('Scan observation time')}: ${date(task?.finished_at||task?.created_at)}</small></div><strong>${esc(web.title||'Web endpoint')}</strong>${serviceTechnologyBadges({fingerprint:f})}${fid?`<button type="button" class="text-link mono" data-action="fid-filter" data-fid="${attr(fid)}" title="${attr(fid)}">FID ${esc(fid.slice(-16))}</button>`:''}<small>${esc(web.content_type||'Content type not supplied')}</small>${button('capture-open',tr('Capture history'),'compare',false,`${dataAttrs(taskId,host)} data-port="${port}" data-url="${attr(web.url)}"`)}<button class="button small" data-action="port-detail" ${dataAttrs(taskId,host)} data-port="${port}">${icon('search')}Inspect port ${port}</button></div></article>`;
}
function webServerHaystack(service,web){
  const f=service.fingerprint||{};
  return [f.product,f.vendor,f.service_name,service.name,web?.title,web?.content_type,...(f.technologies||[]).flatMap(t=>[t.name,t.evidence]),...(f.evidence||[]),...(f.edge_services||[]).flatMap(e=>[e.kind,e.name])].filter(Boolean).join(' ');
}
const WEB_SERVER_FAMILY_RULES=[
  [/cloudflare/i,'Cloudflare'],[/openresty/i,'OpenResty'],[/nginx/i,'Nginx'],[/microsoft[- ]?iis|\biis(?:\/|\s|$)/i,'IIS'],
  [/\btomcat\b/i,'Tomcat'],[/\bjetty\b/i,'Jetty'],[/weblogic/i,'WebLogic'],[/websphere|liberty/i,'WebSphere'],[/wildfly|jboss/i,'JBoss'],
  [/apache|httpd/i,'Apache'],[/\bcaddy\b/i,'Caddy'],[/lighttpd/i,'Lighttpd'],[/litespeed|openlitespeed/i,'LiteSpeed'],
  [/traefik/i,'Traefik'],[/haproxy/i,'HAProxy'],[/varnish/i,'Varnish'],[/big[- ]?ip|\bf5\b/i,'F5 BIG-IP'],
  [/kestrel/i,'Kestrel'],[/http\.sys|httpapi/i,'HTTP.sys'],[/gunicorn|uvicorn|waitress|werkzeug|wsgi/i,'Python HTTP'],
  [/node\.?js|\bexpress\b/i,'Node.js'],[/gunicorn/i,'Gunicorn']
];
function classifyWebServerFamily(service,web){
  const hay=webServerHaystack(service,web);
  for(const [pattern,label] of WEB_SERVER_FAMILY_RULES)if(pattern.test(hay))return label;
  return 'Unclassified';
}
function webEndpointScheme(web){
  try{return new URL(web.url).protocol.replace(':','').toLowerCase()||'unknown';}catch{return 'unknown';}
}
function webEndpointTechnologies(service){
  const f=service.fingerprint||{},seen=new Set(),values=[];
  for(const value of [...(f.technologies||[]).map(t=>t.name),f.product,...(f.edge_services||[]).map(e=>e.name)]){
    if(!value)continue;const key=String(value).toLowerCase();if(seen.has(key))continue;seen.add(key);values.push(String(value));
  }
  return values;
}
function webLandscapeCount(values){
  const counts=new Map();for(const value of values)counts.set(value,(counts.get(value)||0)+1);
  return Array.from(counts,([label,count])=>({label,count})).sort((a,b)=>b.count-a.count||a.label.localeCompare(b.label));
}
function webLandscapeShare(count,total){return total?`${Math.round(count/total*100)}%`:'0%';}
function webLandscapeRing(rows,total,aria){
  if(!total)return `<div class="analysis-ring empty web-landscape-ring" aria-label="${attr(tr(aria))}"><div><strong class="mono">0</strong><small>${tr('Web endpoints')}</small></div></div>`;
  const palette=['#2f6fed','#0f8a6a','#c45c26','#7a5af8','#b23f45','#966619','#3d7ea6','#5b6b7a','#748575','#a34b22'];
  let cursor=0;const stops=[];
  rows.slice(0,palette.length).forEach((row,index)=>{const share=row.count/total*100;if(!share)return;const start=cursor;cursor+=share;stops.push(`${palette[index]} ${start}% ${cursor}%`);});
  if(cursor<100)stops.push(`var(--bg) ${cursor}% 100%`);
  return `<div class="analysis-ring web-landscape-ring" style="--ring:conic-gradient(${stops.join(',')})" aria-label="${attr(tr(aria))}"><div><strong class="mono">${total.toLocaleString()}</strong><small>${tr('Web endpoints')}</small></div></div>`;
}
function webLandscapeBars(rows,{action='',limit=10}={}){
  if(typeof analysisBars==='function')return analysisBars(rows.map(row=>({...row,value:row.label})),{action,limit});
  const max=Math.max(1,...rows.map(r=>r.count));
  if(!rows.some(r=>r.count))return `<p class="analysis-no-data">${tr('No observations in this scope.')}</p>`;
  return `<div class="analysis-bars">${rows.slice(0,limit).map(row=>{
    const tag=action?'button':'div';
    return `<${tag} class="analysis-bar" ${action?`data-action="${attr(action)}" data-value="${attr(row.label)}"`:''}><span class="analysis-bar-label" data-no-translate>${esc(tr(row.label))}</span><span class="analysis-bar-track" aria-hidden="true"><i style="width:${row.count/max*100}%"></i></span><strong class="mono">${row.count.toLocaleString()}</strong></${tag}>`;
  }).join('')}</div>${rows.length>limit?`<p class="analysis-chart-note">${tr('Showing the most frequent')} ${limit} / ${rows.length}</p>`:''}`;
}
function webLandscapeRecords(){
  return assets().flatMap(a=>a.services.flatMap(service=>(service.web_pages||[]).map(web=>{
    const technologies=webEndpointTechnologies(service);
    const edge=(service.fingerprint?.edge_services||[]).map(e=>e.name).filter(Boolean);
    return {
      asset:a,service,web,
      server:classifyWebServerFamily(service,web),
      scheme:webEndpointScheme(web),
      technologies,
      edge,
      status:Number(web.status_code)||0,
      auth:[401,403].includes(Number(web.status_code))
    };
  }))).filter(({asset:a,service:s,web,server,scheme,technologies,edge})=>matches(
    a.host,s.port,web.url,web.title,web.content_type,server,scheme,
    s.fingerprint?.web_fids?.[web.url],s.fingerprint?.fid,s.fingerprint?.product,s.fingerprint?.vendor,
    ...technologies,...edge,...(s.fingerprint?.edge_services||[]).map(e=>e.name)
  ));
}
function webLandscapeFocused(rows){
  if(!webFocus.kind||!webFocus.value)return rows;
  const value=webFocus.value;
  if(webFocus.kind==='server')return rows.filter(r=>r.server===value);
  if(webFocus.kind==='technology')return rows.filter(r=>r.technologies.includes(value));
  if(webFocus.kind==='scheme')return rows.filter(r=>r.scheme===value);
  if(webFocus.kind==='edge')return rows.filter(r=>r.edge.includes(value));
  if(webFocus.kind==='port')return rows.filter(r=>String(r.service.port)===String(value));
  return rows;
}
function webLandscapeRankTable(rows,total,action,labelKey){
  if(!rows.length)return `<p class="analysis-no-data">${tr('No observations in this scope.')}</p>`;
  return table([labelKey,'Endpoints','Hosts','Share',''],rows.map(row=>`<tr><td>${technologyIcon(row.label)}<strong data-no-translate>${esc(tr(row.label))}</strong></td><td class="mono">${row.count.toLocaleString()}</td><td class="mono">${Number(row.hosts||0).toLocaleString()}</td><td class="mono">${webLandscapeShare(row.count,total)}</td><td>${button(action,tr('Apply focus'),'search',false,`data-value="${attr(row.label)}"`)}</td></tr>`),'web-landscape-rank');
}
function webLandscapeEndpointTable(rows){
  if(!rows.length)return empty('globe','No matching web endpoints','Clear the focus filter or adjust search to see more endpoints.');
  return table(['Host','Port','URL','Server','Technology','Scheme','Status',''],rows.slice(0,100).map(({asset:a,service:s,web,server,technologies,scheme,status})=>{
    const tech=technologies.slice(0,3).map(name=>`<span class="technology-badge">${technologyIcon(name)}<span data-no-translate>${esc(name)}</span></span>`).join('')||`<span class="muted">—</span>`;
    return `<tr><td><button class="text-link mono" data-action="asset-detail" ${dataAttrs(a.taskId,a.host)}>${esc(a.host)}</button></td><td class="mono">${s.port}</td><td class="mono">${esc(web.url)}</td><td>${technologyIcon(server)}<span data-no-translate>${esc(tr(server))}</span></td><td><span class="service-technologies">${tech}</span></td><td class="mono">${esc(scheme)}</td><td class="mono">${status||'—'}</td><td class="actions">${button('port-detail',tr('Inspect port'),'search',false,`${dataAttrs(a.taskId,a.host)} data-port="${s.port}"`)}</td></tr>`;
  }),'web-landscape-endpoints')+(rows.length>100?`<p class="analysis-chart-note">${tr('Showing the most frequent')} 100 / ${rows.length}</p>`:'');
}
// The page actions are part of the heading on the dedicated page; the Analysis
// tab has its own heading, so it renders the same actions inside the body.
function webLandscapeActions(){
  return `<div class="actions space-top">${button('new-scan','Discover web endpoints','plus',true,'data-preset="All"')}${button('go-screenshots','Open screenshots','screenshots')}</div>`;
}
function webView(){
  return heading('Web landscape','Rank discovered HTTP(S) endpoints by web server family, recorded technologies, scheme and edge identity — not screenshots.',button('new-scan','Discover web endpoints','plus',true,'data-preset="All"')+button('go-screenshots','Open screenshots','screenshots'))+webLandscapeBody();
}
// The landscape without its page heading, so Analysis can embed it as a tab.
function webLandscapeBody(embedded){
  const all=webLandscapeRecords();
  const rows=webLandscapeFocused(all);
  const servers=webLandscapeCount(all.map(r=>r.server));
  const technologies=webLandscapeCount(all.flatMap(r=>r.technologies));
  const schemes=webLandscapeCount(all.map(r=>r.scheme));
  const edges=webLandscapeCount(all.flatMap(r=>r.edge));
  const ports=webLandscapeCount(all.map(r=>String(r.service.port)));
  const hosts=new Set(all.map(r=>r.asset.host)).size;
  const https=all.filter(r=>r.scheme==='https').length;
  const auth=all.filter(r=>r.auth).length;
  const unclassified=all.filter(r=>r.server==='Unclassified').length;
  const serverHosts=Object.fromEntries(servers.map(row=>[row.label,new Set(all.filter(r=>r.server===row.label).map(r=>r.asset.host)).size]));
  const techHosts=Object.fromEntries(technologies.map(row=>[row.label,new Set(all.filter(r=>r.technologies.includes(row.label)).map(r=>r.asset.host)).size]));
  const serverRows=servers.map(row=>({...row,hosts:serverHosts[row.label]||0}));
  const techRows=technologies.map(row=>({...row,hosts:techHosts[row.label]||0}));
  const tabs=[['overview','Overview'],['servers','Servers'],['technologies','Technologies'],['endpoints','Endpoints']];
  const focusChip=webFocus.kind&&webFocus.value?`<div class="web-landscape-focus" role="status"><span>${tr('Focus:')} <strong data-no-translate>${esc(tr(webFocus.kind))} · ${esc(tr(webFocus.value))}</strong></span>${button('web-focus-clear',tr('Clear web focus'),'close')}</div>`:'';
  const metrics=`<div class="web-landscape-metrics" aria-label="${attr(tr('Web landscape summary'))}">
    <div class="web-landscape-metric"><span>${tr('Web endpoints')}</span><strong class="mono">${all.length.toLocaleString()}</strong><small>${rows.length!==all.length?`${rows.length.toLocaleString()} ${tr('in focus')}`:tr('Verified HTTP(S) observations')}</small></div>
    <div class="web-landscape-metric"><span>${tr('Unique hosts')}</span><strong class="mono">${hosts.toLocaleString()}</strong><small>${tr('Serving discovered web URLs')}</small></div>
    <div class="web-landscape-metric"><span>${tr('Server families')}</span><strong class="mono">${servers.filter(r=>r.label!=='Unclassified').length.toLocaleString()}</strong><small>${unclassified} ${tr('Unclassified servers')}</small></div>
    <div class="web-landscape-metric"><span>${tr('Recorded technologies')}</span><strong class="mono">${technologies.length.toLocaleString()}</strong><small>${auth} ${tr('Auth challenges')}</small></div>
    <div class="web-landscape-metric"><span>${tr('HTTPS share')}</span><strong class="mono">${webLandscapeShare(https,all.length)}</strong><small>${https.toLocaleString()} / ${all.length.toLocaleString()}</small></div>
  </div>`;
  const tablist=`<div class="web-landscape-tabs" role="tablist" aria-label="${attr(tr('Web landscape sections'))}">${tabs.map(([id,label])=>`<button type="button" role="tab" id="web-tab-${id}" aria-selected="${webLandscapeTab===id}" aria-controls="web-landscape-panel" tabindex="${webLandscapeTab===id?0:-1}" data-action="web-landscape-tab" data-tab="${id}">${tr(label)}</button>`).join('')}</div>`;
  const overview=`<div class="web-landscape-hero">${webLandscapeRing(serverRows,all.length,'Web server families')}<div class="web-landscape-hero-copy"><h2>${tr('Web server families')}</h2><p>${tr('Counts are derived from product, technology and evidence text on each verified HTTP(S) endpoint.')}</p>${webLandscapeBars(serverRows,{action:'web-focus-server',limit:8})}</div></div>
    <div class="web-landscape-grid">
      <section class="panel"><div class="panel-header"><h2>${tr('Technology ranking')}</h2></div><p class="analysis-caption">${tr('Each technology counts once per endpoint; products and edge names can also appear.')}</p>${webLandscapeBars(techRows,{action:'web-focus-technology',limit:10})}</section>
      <section class="panel"><div class="panel-header"><h2>${tr('Scheme mix')}</h2></div><p class="analysis-caption">${tr('HTTP versus HTTPS among discovered web URLs.')}</p>${webLandscapeBars(schemes,{action:'web-focus-scheme',limit:6})}</section>
      <section class="panel"><div class="panel-header"><h2>${tr('Edge / CDN / WAF')}</h2></div><p class="analysis-caption">${tr('Advertised edge identities from fingerprint records.')}</p>${webLandscapeBars(edges,{action:'web-focus-edge',limit:8})}</section>
      <section class="panel"><div class="panel-header"><h2>${tr('TCP ports serving HTTP(S)')}</h2></div><p class="analysis-caption">${tr('Most frequent ports among verified web endpoints.')}</p>${webLandscapeBars(ports,{action:'web-focus-port',limit:8})}</section>
    </div>`;
  const serversPanel=`<section class="panel"><div class="panel-header"><div><h2>${tr('Ranked web server families')}</h2><p>${tr('Share of verified web endpoints attributed to each server family.')}</p></div>${webLandscapeRing(serverRows,all.length,'Web server families')}</div>${webLandscapeRankTable(serverRows,all.length,'web-focus-server','Family')}</section>`;
  const techPanel=`<section class="panel"><div class="panel-header"><div><h2>${tr('Ranked technologies')}</h2><p>${tr('Share of endpoints advertising each technology or product label.')}</p></div></div>${webLandscapeRankTable(techRows,all.length,'web-focus-technology','Technology')}</section>`;
  const endpointsPanel=`<section class="panel"><div class="panel-header"><div><h2>${tr('Web endpoint register')}</h2><p>${tr('Filterable inventory of discovered HTTP(S) interfaces. Open Screenshots for captured images.')}</p></div><div class="actions">${button('go-screenshots',tr('Open screenshots'),'screenshots')}</div></div>${toolbar('',`<span class="muted">${rows.length} ${tr('Web endpoints')}</span>`)}${webLandscapeEndpointTable(rows)}</section>`;
  const body=webLandscapeTab==='servers'?serversPanel:webLandscapeTab==='technologies'?techPanel:webLandscapeTab==='endpoints'?endpointsPanel:overview;
  if(!all.length)return `${embedded?webLandscapeActions():''}<div class="notice">${icon('globe')}<span>${tr('Interface captures belong on Screenshots. This view ranks how discovered web applications present themselves.')}</span></div>`+empty('globe','No web responses discovered yet','Run a new scan to identify HTTP(S) services. Screenshots live under Screenshots; this page ranks server and technology evidence.');
  return `${embedded?webLandscapeActions():''}<div class="notice">${icon('globe')}<span>${tr('Server family attributions use recorded product and technology evidence; they are not a guaranteed inventory of installed software.')}</span></div>${metrics}${focusChip}${tablist}<div id="web-landscape-panel" class="web-landscape-panel" role="tabpanel" aria-labelledby="web-tab-${webLandscapeTab}">${body}</div>`;
}

function desktopScreenshotCard(capture,taskId,host,port,index=0){
  const task=state.tasks.find(t=>t.id===taskId),kind=capture.kind,label=kind.toUpperCase(),key=desktopCaptureKey(taskId,host,port,capture,index);
  const attributes=`${dataAttrs(taskId,host)} data-port="${port}" data-kind="${kind}" data-capture-key="${attr(key)}"`;
  const time=Number(capture.captured_at)||task?.finished_at||task?.created_at;
  const dimensions=capture.width&&capture.height?`${Number(capture.width)} × ${Number(capture.height)}`:tr('Dimensions not recorded');
  return `<article class="web-capture desktop-capture"><div class="capture-heading"><strong class="mono">${label} · ${esc(host)}:${port}</strong><span class="badge outline">${label}</span></div><div class="capture-surface-wrap">${capture.screenshot?`<button type="button" class="capture-image" data-action="capture-open" ${attributes} aria-label="${attr(tr('Open screenshot')+' · '+label+' '+host+':'+port)}"><img data-capture-image loading="lazy" src="${screenshotUrl(capture.screenshot)}" alt="${attr(label+' '+tr('Saved desktop image')+' · '+host+':'+port)}"></button>`:`<div class="capture-placeholder">${icon('screenshots')}<span>${esc(capture.screenshot_error||tr(captureState(capture,task)))}</span></div>`}</div><div class="capture-caption"><div class="capture-source"><strong>${label} · ${esc(task?.name||'')}</strong><span>${tr(captureState(capture,task))}</span><small>${tr(Number(capture.captured_at)>0?'Captured at':'Scan observation time')}: ${date(time)}</small></div><small class="mono">${esc(dimensions)}</small>${button('capture-open',tr('Capture history'),'compare',false,attributes)}${button('port-detail',tr('Inspect port'),'search',false,`${dataAttrs(taskId,host)} data-port="${port}"`)}</div></article>`;
}
function screenshotGalleryRecords(kind){
  return selectedTasks().flatMap(task=>task.assets.flatMap(asset=>asset.services.flatMap(service=>kind==='web'?(service.web_pages||[]).map(capture=>({task,asset,service,capture,index:0})):desktopCaptureEntries(service).filter(({capture})=>capture.kind===kind).map(({capture,index})=>({task,asset,service,capture,index}))))).sort((a,b)=>(Number(b.capture.captured_at)||b.task.finished_at||b.task.created_at)-(Number(a.capture.captured_at)||a.task.finished_at||a.task.created_at));
}
Object.assign(trText,{
 'Remote desktop':'Uzak masaüstü','Remote desktop inventory':'Uzak masaüstü envanteri',
 'Review recorded RDP and VNC security evidence and saved captures.':'Kayıtlı RDP ve VNC güvenlik kanıtlarını ve ekran görüntülerini inceleyin.',
 'Import desktop report':'Masaüstü raporunu içe aktar','Report source':'Rapor kaynağı','Report JSON file':'JSON rapor dosyası',
 'Import recorded metadata':'Kayıtlı üst veriyi içe aktar','Importing desktop report…':'Masaüstü raporu içe aktarılıyor…',
 'Select a report of at most 4 MiB.':'En fazla 4 MiB boyutunda bir rapor seçin.','Invalid report JSON.':'Geçersiz JSON raporu.',
 'Use rdpshot hosts.json or a vncshot JSON results report. Images and credentials are excluded. No connection is started.':'rdpshot hosts.json dosyasını veya vncshot JSON sonuç raporunu kullanın. Görüntüler ve kimlik bilgileri kapsam dışıdır. Bağlantı başlatılmaz.',
 'Desktop protocol':'Masaüstü protokolü','Evidence source':'Kanıt kaynağı','Cumo observations':'Cumo gözlemleri',
 'Capture status':'Görüntü durumu','No capture recorded':'Görüntü kaydı yok','Capture unavailable':'Görüntü alınamadı',
 'Recorded security evidence':'Kayıtlı güvenlik kanıtı','No remote desktop observations':'Uzak masaüstü gözlemi yok',
 'Change the filters, open an existing scan, or import a desktop report.':'Filtreleri değiştirin, mevcut bir taramayı açın veya bir masaüstü raporu içe aktarın.',
 'Imported report':'İçe aktarılan rapor','Observed endpoint':'Gözlemlenen uç nokta','Source scan':'Kaynak tarama',
 'Selected protocol and advertisements describe the recorded exchange. Review policy and certificate trust independently.':'Seçilen protokol ve duyurular, kayıtlı alışverişi açıklar. Erişim politikasını ve sertifika güvenini ayrıca inceleyin.',
 'Desktop report imported':'Masaüstü raporu içe aktarıldı','Skipped rows':'Atlanan satırlar',
 'Reported as open':'Açık olarak raporlandı','Capture evidence':'Görüntü alma kanıtı',
 'Recorded security selection':'Kayıtlı güvenlik seçimi','Recorded negotiation rejection':'Kayıtlı müzakere reddi',
 'Reported TLS version':'Bildirilen TLS sürümü','Reported TLS cipher':'Bildirilen TLS şifre takımı',
 'Reported standard RDP encryption level':'Bildirilen standart RDP şifreleme düzeyi',
 'Reported security advertisements':'Bildirilen güvenlik seçenekleri','Reported access outcome':'Bildirilen erişim sonucu',
 'Reported encrypted security option':'Bildirilen şifreli güvenlik seçeneği','Reported screen size':'Bildirilen ekran boyutu',
 'Source observation (UTC)':'Kaynak gözlem zamanı (UTC)',
 'Remote desktop report must contain 1–1024 rows':'Uzak masaüstü raporu 1–1024 satır içermelidir.',
 'No observed RDP or VNC endpoints with valid IP addresses and ports were found':'Geçerli IP adresi ve bağlantı noktası olan bir RDP veya VNC gözlemi bulunamadı.',
 'Expected an rdpshot hosts.json array or a vncshot JSON results document matching the selected source':'Seçilen kaynağa uygun rdpshot hosts.json veya vncshot JSON sonuç dosyası yükleyin.'
});
let remoteDesktopPage=0,remoteDesktopProtocol='all',remoteDesktopSource='all',remoteDesktopCapture='all';
const desktopReportPhase='imported desktop evidence';
function remoteDesktopRows(){
 const rows=[];
 for(const task of selectedTasks())for(const asset of task.assets||[])for(const service of asset.services||[]){
  if(!service.port||String(service.protocol).toLowerCase()!=='tcp')continue;
  const fingerprint=service.fingerprint||{},checks=fingerprint.protocol_checks||[];
  const legacy=checks.find(row=>['imported-rdpshot','imported-vncshot'].includes(row.id));
  const detection=fingerprint.service_detection?.status==='confirmed'?String(fingerprint.service_detection.protocol).toLowerCase():'';
  const captures=desktopCaptureEntries(service);
  const kind=legacy?.id==='imported-rdpshot'?'rdp':legacy?.id==='imported-vncshot'?'vnc':
   ['rdp','vnc'].includes(detection)?detection:captures[0]?.capture.kind||
   (checks.some(row=>row.id==='native-vnc-info'&&Object.keys(row.details||{}).length)?'vnc':
    checks.some(row=>row.id==='native-rdp-ntlm-info'&&row.status==='observed')?'rdp':'');
  if(!kind)continue;
  const captured=captures.find(row=>row.capture.kind===kind);
  const source=legacy?legacy.id.slice('imported-'.length):'cumo';
  const postureCheck=kind==='rdp'?'native-rdp-ntlm-info':'native-vnc-info';
  const checksForProtocol=legacy?[legacy]:checks.filter(row=>row.id===postureCheck||row.id===`native-${kind}-screenshot`);
  const status=captured?.capture.screenshot?'saved':captured?.capture.screenshot_error?'error':'missing';
  rows.push({task,asset,service,kind,source,status,captured,checksForProtocol});
 }
 return rows;
}
function remoteDesktopSelect(key,label,options,value){
 return `<label class="mono">${tr(label)} <select id="desktop-${key}">${options.map(([id,title])=>`<option value="${id}" ${id===value?'selected':''}>${esc(tr(title))}</option>`).join('')}</select></label>`;
}
function remoteDesktopView(){
 const records=remoteDesktopRows().filter(row=>(remoteDesktopProtocol==='all'||row.kind===remoteDesktopProtocol)&&
  (remoteDesktopSource==='all'||row.source===remoteDesktopSource)&&(remoteDesktopCapture==='all'||row.status===remoteDesktopCapture)&&
  matches(row.task.name,row.asset.host,row.kind,row.source,String(row.service.port)));
 const pages=Math.max(1,Math.ceil(records.length/25));
 remoteDesktopPage=Math.min(remoteDesktopPage,pages-1);
 const statusNames={saved:'Saved screenshot',error:'Capture unavailable',missing:'No capture recorded'};
 const filters=remoteDesktopSelect('protocol','Desktop protocol',[['all','All'],['rdp','RDP'],['vnc','VNC']],remoteDesktopProtocol)+
  remoteDesktopSelect('source','Evidence source',[['all','All'],['cumo','Cumo observations'],['rdpshot','rdpshot'],['vncshot','vncshot']],remoteDesktopSource)+
  remoteDesktopSelect('capture','Capture status',[['all','All'],...Object.entries(statusNames)],remoteDesktopCapture);
 const rows=records.slice(remoteDesktopPage*25,(remoteDesktopPage+1)*25).map(({task,asset,service,kind,source,status,captured,checksForProtocol})=>{
  const endpoint=dataAttrs(task.id,asset.host)+` data-port="${service.port}"`;
  const capture=captured?.capture;
  const evidence=checksForProtocol.flatMap(check=>check.id===`native-${kind}-screenshot`&&check.evidence?
   [['Capture evidence',[check.evidence]]]:Object.entries(check.details||{})).filter(([key])=>key!=='Source');
  const detail=evidence.length?`<details><summary>${tr('Recorded security evidence')}</summary><dl>${evidence.map(([key,values])=>`<dt>${esc(tr(key))}</dt><dd data-no-translate>${esc(values.join(' · '))}</dd>`).join('')}</dl></details>`:'';
  const image=capture?.screenshot?button('capture-open',tr('Open screenshot'),'screenshots',false,`${endpoint} data-kind="${kind}" data-capture-key="${attr(desktopCaptureKey(task.id,asset.host,service.port,capture,captured.index))}" data-keep-visible="1"`):'';
  return `<tr><td><strong data-no-translate>${esc(asset.host)} · ${service.port}</strong><small>${kind.toUpperCase()}</small></td>
  <td><button type="button" class="text-link" data-action="task-detail" data-id="${attr(task.id)}">${esc(task.name)}</button><small>${source==='cumo'?'Cumo':tr('Imported report')+' · '+esc(source)}</small></td>
  <td>${detail||tr('Not recorded')}${service.fingerprint?.certificate?.not_after?`<small>${tr('Expires')} · ${date(service.fingerprint.certificate.not_after)}</small>`:''}</td>
  <td>${tr(statusNames[status])}${capture?.screenshot_error?`<small>${esc(capture.screenshot_error)}</small>`:''}</td>
  <td><div class="actions">${button('port-detail',tr('Inspect port'),'search',false,endpoint)}${image}</div></td></tr>`;
 });
 const pager=pages>1?`<div class="panel-footer"><span>${remoteDesktopPage+1} / ${pages}</span><div class="actions">${button('desktop-page',tr('Previous'),'arrow',false,`data-delta="-1" ${remoteDesktopPage===0?'disabled':''}`)}${button('desktop-page',tr('Next'),'arrow',false,`data-delta="1" ${remoteDesktopPage+1===pages?'disabled':''}`)}</div></div>`:'';
 return heading('Remote desktop inventory','Review recorded RDP and VNC security evidence and saved captures.',button('desktop-import',tr('Import desktop report'),'upload',true))+
  `<section class="panel">${toolbar(filters,button('desktop-gallery','RDP · '+tr('Screenshots'),'screenshots',false,'data-kind="rdp"')+button('desktop-gallery','VNC · '+tr('Screenshots'),'screenshots',false,'data-kind="vnc"'))}
  <p class="panel-body muted">${tr('Selected protocol and advertisements describe the recorded exchange. Review policy and certificate trust independently.')}</p>
  ${rows.length?table(['Observed endpoint','Source scan','Recorded security evidence','Capture status','Actions'],rows,'analysis-record-table'):empty('screenshots','No remote desktop observations','Change the filters, open an existing scan, or import a desktop report.')}${pager}</section>`;
}
function openRemoteDesktopImport(){
 showDialog(dialogHeader('Import desktop report','Remote desktop inventory')+
  `<form id="desktop-import-form"><div class="dialog-body"><p>${tr('Use rdpshot hosts.json or a vncshot JSON results report. Images and credentials are excluded. No connection is started.')}</p>
  <div class="field"><label for="desktop-report-source">${tr('Report source')}</label><select name="source" id="desktop-report-source"><option value="rdpshot">rdpshot</option><option value="vncshot">vncshot</option></select></div>
  <div class="field"><label for="desktop-report-file">${tr('Report JSON file')}</label><input type="file" name="report" id="desktop-report-file" accept=".json,application/json" required></div>
  <p id="desktop-import-status" class="error-inline" role="status" aria-live="polite"></p></div>
  <div class="dialog-footer">${button('close',tr('Cancel'),'close')}<button class="button primary" type="submit">${tr('Import recorded metadata')}</button></div></form>`);
}
document.addEventListener('change',event=>{
 switch(event.target.id){
  case 'desktop-protocol':remoteDesktopProtocol=event.target.value;break;
  case 'desktop-source':remoteDesktopSource=event.target.value;break;
  case 'desktop-capture':remoteDesktopCapture=event.target.value;break;
  default:return;
 }
 remoteDesktopPage=0;render();
});
document.addEventListener('submit',async event=>{
 const form=event.target;
 if(form.id!=='desktop-import-form')return;
 event.preventDefault();
 const submit=form.querySelector('[type=submit]');
 if(submit.disabled)return;
 const status=form.querySelector('#desktop-import-status'),workspace=currentWorkspaceId(),generation=refreshGeneration;
 const source=form.elements.source.value,file=form.elements.report.files[0];
 submit.disabled=true;
 try{
  if(!file||file.size>4*1024*1024)throw new Error(tr('Select a report of at most 4 MiB.'));
  status.textContent=tr('Importing desktop report…');
  let report;
  try{report=JSON.parse(await file.text());}catch{throw new Error(tr('Invalid report JSON.'));}
  if(!form.isConnected||!dialog.open||workspace!==currentWorkspaceId()||generation!==refreshGeneration)return;
  const result=await api('/api/import/remote-desktop',{source,document:report});
  if(workspace!==currentWorkspaceId()||generation!==refreshGeneration)return;
  if(form.isConnected&&dialog.open)dialog.close();
  taskFilter=result.task_id;remoteDesktopPage=0;remoteDesktopProtocol='all';remoteDesktopSource='all';remoteDesktopCapture='all';
  await refresh(true,true);
  toast(`${tr('Desktop report imported')} · ${result.imported} · ${tr('Skipped rows')} ${result.skipped}`);
 }catch(error){
  if(form.isConnected)status.textContent=localizeText(error.message);
 }finally{submit.disabled=false;}
});
Object.assign(trText,{
 'No confirmed RDP service in this scan':'Bu taramada doğrulanmış RDP hizmeti yok',
 'Check that the scan includes the active RDP port (usually TCP 3389).':'Taramanın etkin RDP portunu (genellikle TCP 3389) kapsadığını kontrol edin.',
 'RDP service confirmed; no capture attempted':'RDP doğrulandı; görüntü alma denemesi yok',
 'Review the task and the Remote desktop inventory for capture availability.':'Görüntü alma durumunu tarama görevinde ve Uzak masaüstü envanterinde inceleyin.'
});
function screenshotsView(){
  const all={web:screenshotGalleryRecords('web'),rdp:screenshotGalleryRecords('rdp'),vnc:screenshotGalleryRecords('vnc')};
  const selected=all[screenshotKind]||all.web;
  const filtered=selected.filter(({task,asset,service,capture})=>matches(task.name,asset.host,String(service.port),capture.url||'',capture.title||'',capture.screenshot_error||'',screenshotKind)).filter(({capture})=>screenshotFilter==='ok'?Boolean(capture.screenshot):screenshotFilter==='error'?!capture.screenshot||Boolean(capture.screenshot_error):true);
  const pages=Math.max(1,Math.ceil(filtered.length/24));screenshotPage=Math.min(screenshotPage,pages-1);
  const saved=selected.filter(row=>row.capture.screenshot).length;
  const errors=selected.filter(row=>!row.capture.screenshot&&row.capture.screenshot_error).length;
  const noRdpCaptures=screenshotKind==='rdp'&&!selected.length;
  const observedRdp=noRdpCaptures&&remoteDesktopRows().some(row=>row.kind==='rdp'&&row.source==='cumo');
  const emptyGallery=noRdpCaptures
    ?empty('screenshots',observedRdp?'RDP service confirmed; no capture attempted':'No confirmed RDP service in this scan',observedRdp?'Review the task and the Remote desktop inventory for capture availability.':'Check that the scan includes the active RDP port (usually TCP 3389).')
    :empty('screenshots','No matching screenshots','Change the scan, search or capture filter. Remote captures appear here after an authorized screenshot attempt.');
  const tabs=`<div class="capture-protocol-tabs" role="tablist" aria-label="${attr(tr('Screenshot protocol'))}">${[['web','Web'],['rdp','RDP'],['vnc','VNC']].map(([kind,label])=>`<button id="screenshots-tab-${kind}" role="tab" aria-selected="${screenshotKind===kind}" aria-controls="screenshots-results" tabindex="${screenshotKind===kind?0:-1}" data-action="screenshots-kind" data-kind="${kind}">${label} <span class="badge outline">${all[kind].length}</span></button>`).join('')}</div>`;
  const filters=`<div class="gallery-filters" role="group" aria-label="${attr(tr('Screenshot state'))}">${[['all','All'],['ok','Captured'],['error','Missing / error']].map(([value,label])=>`<button class="button small ${screenshotFilter===value?'primary':''}" aria-pressed="${screenshotFilter===value}" data-action="screenshots-filter" data-filter="${value}">${tr(label)}</button>`).join('')}</div>`;
  const cards=filtered.slice(screenshotPage*24,(screenshotPage+1)*24).map(({task,asset,service,capture,index})=>screenshotKind==='web'?screenshotCard(capture,task.id,asset.host,service.port):desktopScreenshotCard(capture,task.id,asset.host,service.port,index)).join('');
  const pagination=pages>1?`<div class="panel-footer"><span>${screenshotPage+1} / ${pages}</span><div class="actions">${button('screenshots-page',tr('Previous'),'arrow',false,`data-delta="-1" ${screenshotPage===0?'disabled':''}`)}${button('screenshots-page',tr('Next'),'arrow',false,`data-delta="1" ${screenshotPage+1>=pages?'disabled':''}`)}</div></div>`:'';
  return heading('Screenshots','Review recorded Web, RDP and VNC interfaces, capture errors and changes across scans.',button('go-remote-desktop',tr('Remote desktop'),'screenshots'))+`<div class="screenshots-summary" aria-label="${attr(tr('Capture summary'))}"><span>${icon('screenshots')}<strong>${saved}</strong> ${tr('Saved captures')}</span><span><strong>${errors}</strong> ${tr('Capture errors')}</span><span><strong>${selected.length-saved-errors}</strong> ${tr('Missing captures')}</span></div>${tabs}<section class="panel screenshot-gallery"><div class="panel-header">${filters}<span class="muted">${countLabel(filtered.length,'recorded observation')}</span></div>${toolbar()}<div id="screenshots-results" role="tabpanel" aria-labelledby="screenshots-tab-${screenshotKind}">${cards?`<div class="web-grid">${cards}</div>`:emptyGallery}</div>${pagination}</section>`;
}

function ruleDetail(id){const rule=rules.find(r=>r.id===id);if(!rule)return;const hits=findings().filter(f=>f.rule_id===id);showDialog(dialogHeader(esc(rule.name),esc(rule.id))+`<div class="dialog-body"><div class="dialog-meta">${badge(rule.severity)}<span class="badge outline">${esc(rule.category)}</span></div><p>${esc(rule.description)}</p><h3>Evidence required</h3><p>${esc(rule.evidence_basis)}</p><h3>Matcher definition</h3><pre>${esc(JSON.stringify(rule.matcher,null,2))}</pre><h3>Review guidance</h3><p>${esc(rule.recommendation)}</p><h3>Findings in current task scope · ${hits.length}</h3>${hits.map(f=>`<p>${esc(f.host)}:${f.port} · ${esc(f.status)}</p><pre>${esc(f.evidence)}</pre>`).join('')||'<p>No matching observations.</p>'}</div><div class="dialog-footer">${button('close','Close','close')}</div>`);}
function dictionaryView(){const entries=state.dictionaries?.files||[];return `<section class="panel space-top"><div class="panel-header"><div><h2>Bundled credential dictionaries</h2><p>Edit, replace or restore any profile for this workspace. Credential auditing still has to be enabled on a scan. Reports do not include these rows.</p></div><span class="badge outline">${countLabel(entries.length,'file')}</span></div>${table(['Profile','Entries','Source','Adapter',''],entries.map(d=>`<tr><td>${esc(d.profile)}<small>${esc(d.file)}</small></td><td>${d.lines}</td><td>${d.customized?'Workspace copy':'Bundled'}</td><td>${d.adapter_available?'Available':'Dictionary retained; adapter unavailable'}</td><td><button class="button small" data-action="dictionary-edit" data-profile="${attr(d.profile)}">Edit</button></td></tr>`))}</section>`;}
async function editDictionary(profile){const record=await api('/api/dictionaries/'+encodeURIComponent(profile));const pair=record.format==='username:password-per-line';const help=pair?'One username:password pair per line. The first colon separates them, and an empty password is kept.':'One password or community string per line.';showDialog(dialogHeader(`Edit ${esc(record.file)}`,record.customized?'This workspace copy replaces the shipped dictionary.':'This is the shipped dictionary. Saving a change stores a workspace copy.')+`<form id="dictionary-form" data-profile="${attr(record.profile)}"><div class="dialog-body"><div class="field"><label for="dictionary-content">Dictionary rows</label><textarea id="dictionary-content" name="content" rows="14" spellcheck="false" required>${esc(record.content)}</textarea><small>${help} At most 5,000 rows and 256 KiB. Saving the shipped rows clears the workspace copy.</small></div><p class="error" id="dictionary-error"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="dictionary-reset" data-profile="${attr(record.profile)}">Restore bundled</button><button class="button" type="button" data-action="dictionary-replace">Replace from file</button><button class="button" type="button" data-action="close">Cancel</button><button class="button primary" type="submit">Save dictionary</button></div></form>`);}
function unifiedCatalogView(){if(!unifiedCatalog.length)return `<div class="empty"><span class="empty-icon">${icon('rules')}</span><h3>Unified catalog not loaded</h3><p>Load all mandatory evidence rules and source records into one searchable inventory.</p>${button('unified-rules-load','Load 1,584 catalog entries','rules')}</div>`;const visible=unifiedCatalog.filter(r=>[r.name,r.id,r.kind,r.status,r.scan_status,r.exploit_status,r.source,(r.dependencies||[]).join(' ')].join(' ').toLowerCase().includes(unifiedQuery.toLowerCase()));const pages=Math.max(1,Math.ceil(visible.length/25));unifiedPage=Math.min(unifiedPage,pages-1);const rows=visible.slice(unifiedPage*25,(unifiedPage+1)*25);return `${table(['Rule / source record','Class','Execution status','Dependencies'],rows.map(r=>`<tr><td><button class="text-link" data-action="unified-entry-detail" data-id="${attr(r.id)}" data-kind="${attr(r.kind)}"><strong>${esc(r.name||r.id)}</strong></button><small class="mono">${esc(r.id)}</small>${r.source?`<small>${esc(r.source)}</small>`:''}</td><td>${esc(r.kind)}</td><td>${badge(r.status==='assessment_enabled_on_scan'?'info':r.scan_status==='portable_offline_fixtures_passed'?'completed':'paused')}<small>${esc(r.scan_status||r.status)}</small>${r.exploit_status?`<small>PoC: ${esc(r.exploit_status)}</small>`:''}</td><td>${esc(r.dependency||((r.dependencies||[]).join(', ')||'None reported'))}</td></tr>`))}${rows.length?'':empty('search','No matching rules','Change the search term.')}<div class="panel-footer"><span>${visible.length.toLocaleString()} matching entries · Page ${unifiedPage+1} of ${pages}</span><div class="actions">${button('unified-prev','Previous','arrow',false,unifiedPage===0?'disabled':'')}${button('unified-next','Next','arrow',false,unifiedPage>=pages-1?'disabled':'')}</div></div>`;}
function rulesView(){const mandatory=rules.filter(r=>!r.id.startsWith('custom-')).length;const refs=unifiedCatalog.filter(r=>r.kind==='recovered_reference').length;const custom=state.custom_rules||[];return heading('Rule workbench','When vulnerability scanning is enabled, all supported Rust checks run. All recovered source records share this searchable inventory.',button('custom-rules','Edit custom library','plus',true)+button('export-rules','Export custom rules','download'))+`<div class="rule-summary"><div><strong>${mandatory||62}</strong><span>Rust vulnerability checks · all when enabled</span></div><div><strong>${refs||1522}</strong><span>Recovered source records</span></div><div><strong>${custom.length}</strong><span>Workspace passive rules · run when enabled</span></div></div><section class="panel"><div class="panel-header"><div><h2>Unified rule catalog</h2><p>Mandatory checks, typed rule definitions and every recovered source record use one list. Support limits and dependencies remain visible.</p></div>${button('unified-rules-load','Load catalog','refresh')}</div><div class="toolbar"><div class="toolbar-left"><input id="unified-search" aria-label="Search rule catalog by name, ID, source, phase or dependency" placeholder="Search name, ID, source, phase" value="${attr(unifiedQuery)}"></div><span class="muted">${unifiedCatalog.length?`${unifiedCatalog.length.toLocaleString()} entries`: 'Catalog not loaded'}</span></div><div id="unified-rule-results">${unifiedCatalogView()}</div></section><details class="panel space-top"><summary class="panel-header">Local fixture PoC interpreter · explicit loopback only</summary>${pocRuntimeSection()}</details>${dictionaryView()}`;}

function unifiedEntryDetail(id,kind){if(kind==='mandatory_evidence'||kind==='workspace_passive'){ruleDetail(id);return;}const entry=unifiedCatalog.find(row=>row.id===id&&row.kind===kind);if(!entry)return;showDialog(dialogHeader(esc(entry.name||entry.id),'Recovered source metadata · execution status shown as inventoried')+`<div class="dialog-body"><div class="dialog-meta"><span class="badge outline">${esc(entry.status)}</span><span class="badge outline">Scan ${esc(entry.scan_status||'not portable')}</span><span class="badge outline">PoC ${esc(entry.exploit_status||'not portable')}</span></div><h3>Dependencies</h3><p>${esc((entry.dependencies||[]).join(', ')||'No external dependency was declared in the inventory.')}</p><h3>Reason codes</h3><pre>${esc(JSON.stringify(entry.reason_codes||[],null,2))}</pre><h3>Source</h3><p class="mono">${esc(entry.source||'Not supplied')}</p><p>${esc(entry.validation||'No independent runtime validation recorded.')}</p></div><div class="dialog-footer">${button('close','Close','close')}</div>`);}
function acceptReferenceCatalog(document){if(!document||!Array.isArray(document.rules))throw new Error('Reference catalog response must contain a rules array');referenceRules=document.rules;referenceLoaded=true;referencePage=0;}
function referenceText(value){return Array.isArray(value)?value.map(referenceText).join(', '):value===null||value===undefined?'':typeof value==='object'?JSON.stringify(value):String(value);}
function referenceInventoryRecords(index){return (referenceInventory?.examples||[]).filter(record=>record.catalog_index===index);}
function referenceInventorySummary(){if(!referenceInventory)return '';const summary=referenceInventory.summary||{};return `<div class="inventory-summary"><div><strong>${esc(summary.source_records??referenceInventory.examples.length)}</strong><span>Source examples inventoried</span></div><div><strong>${esc(summary.unique_catalog_objects??referenceRules.length)}</strong><span>Unique rule structures</span></div><div><strong>${referenceInventory.examples.filter(record=>record.execution_verified===true).length}</strong><span>Original examples verified as executed</span></div></div><div class="inventory-statuses">${Object.entries(summary.by_status||{}).map(([status,count])=>`<span class="tag">${esc(status)}: ${esc(count)}</span>`).join('')}</div>`;}
function referenceInventoryDetails(index){const records=referenceInventoryRecords(index);if(!records.length)return '<p class="muted">No source inventory entry is associated with this catalog object.</p>';return `<h3>Source verification & dependencies · ${records.length} records</h3><p>Safe Cumo probe correspondence describes partial behavior coverage; it does not confirm execution of the original PoC.</p>${records.map(record=>`<details class="technology-detail"><summary>${esc(record.id)} · ${esc(record.status)}</summary><dl class="fingerprint-facts"><div><dt>Source</dt><dd>${esc(record.source)}</dd></div><div><dt>Source kind</dt><dd>${esc(record.kind)}</dd></div><div><dt>Original execution verified</dt><dd>${record.execution_verified===true?'Yes':'No'}</dd></div><div><dt>Corresponding Cumo checks</dt><dd>${esc(referenceText(record.cumo_rule_ids)||'None')}</dd></div></dl><h3>Reason codes</h3><pre>${esc(referenceText(record.reason_codes)||'None recorded')}</pre><h3>Dependencies</h3><pre>${esc(referenceText(record.dependencies)||'None identified by source inspection; runtime availability remains unverified.')}</pre><h3>Validation evidence</h3><p>${esc(referenceText(record.validation))}</p></details>`).join('')}`;}
function referencePocStatus(rule){return rule.ExploitSteps&&( !Array.isArray(rule.ExploitSteps)||rule.ExploitSteps.length)?'steps preserved':rule.HasExp?'metadata only':'absent';}
function referenceSelection(){return referenceRules.map((rule,index)=>({rule,index})).filter(({rule:r})=>([r.Name,r.Product,r.Description,referenceText(r.CVEIDs)].join(' ').toLowerCase().includes(referenceQuery.toLowerCase()))&&(referenceMode==='all'||(referenceMode==='exploit'?Boolean(r.HasExp||r.ExploitSteps):Boolean(r.ScanSteps))));}
function referenceView(){if(!referenceLoaded)return empty('layers','Explore the original rule structures','Browse metadata, scan requests, response conditions and PoC definitions without executing them.');const filtered=referenceSelection();const pages=Math.max(1,Math.ceil(filtered.length/referencePageSize));referencePage=Math.min(referencePage,pages-1);const rows=filtered.slice(referencePage*referencePageSize,(referencePage+1)*referencePageSize);return `<div class="toolbar"><div class="toolbar-left"><input id="reference-search" aria-label="Search reference rules" placeholder="Name, product or CVE" value="${attr(referenceQuery)}"><select id="reference-mode" aria-label="Reference definition type">${[['all','All definitions'],['scan','Has scan steps'],['exploit','Has PoC / exploit']].map(([v,t])=>`<option value="${v}" ${referenceMode===v?'selected':''}>${t}</option>`).join('')}</select></div><div class="actions">${button('reference-export','Export filtered','download')}${button('reference-inventory-export','Complete source inventory','download',false,referenceInventory?'':'disabled')}</div></div>${referenceInventorySummary()}<div class="notice reference-notice">${icon('info')}<span>${referenceRules.length} recovered structures · ${filtered.length} match. Requests, callbacks and external dependencies are preserved as data. Rust support describes the compiled DSL subset. A successful local fixture run does not verify the original PoC against a real target.</span></div>${rows.length?table(['Reference rule','Product / CVE','Definitions','Status'],rows.map(({rule:r,index})=>`<tr><td><button class="text-link" data-action="reference-rule-detail" data-index="${index}"><strong>${esc(r.Name||'(Unnamed structure)')}</strong></button><small>${esc(r.Level||'Unspecified level')}</small></td><td>${esc(referenceText(r.Product)||'—')}<small>${esc(referenceText(r.CVEIDs))}</small></td><td><span class="tag">Scan: ${r.ScanSteps?'preserved':'absent'}</span><span class="tag">PoC: ${referencePocStatus(r)}</span></td><td><span class="badge outline">Reference only</span></td></tr>`)):empty('search','No matching reference rules','Try a different term or definition filter.')}<div class="panel-footer"><span>Page ${referencePage+1} of ${pages} · ${referencePageSize} per page</span><div class="actions">${button('reference-prev','Previous','arrow',false,referencePage===0?'disabled':'')}${button('reference-next','Next','arrow',false,referencePage>=pages-1?'disabled':'')}</div></div>`;}
function renderReference(){const focused=document.activeElement;const position=focused?.selectionStart;document.getElementById('reference-rule-results').innerHTML=referenceView();if(focused?.id==='reference-search'){const input=document.getElementById('reference-search');input.focus();if(position!==null&&position!==undefined)input.setSelectionRange(position,position);}}
function referenceDetail(index){const r=referenceRules[index];if(!r)return;showDialog(dialogHeader(esc(r.Name||'Unnamed reference structure'),'Recovered source structure · inert reference')+`<div class="dialog-body"><div class="dialog-meta"><span class="badge outline">Scan ${r.ScanSteps?'preserved':'absent'}</span><span class="badge outline">PoC ${referencePocStatus(r)}</span><span class="badge outline">Source inspection</span></div><p>${esc(referenceText(r.Description))}</p>${pocCapabilityDetail(index)}${referenceInventoryDetails(index)}<h3>Original runtime dependencies</h3><p>Original engine semantics and any callbacks, external services or native dependencies are required by these definitions. Original runtime availability has not been verified. The Rust interpreter capability and explicit local fixture runner are shown separately above.</p>${[['Scan steps',r.ScanSteps],['PoC / exploit steps',r.ExploitSteps],['PoC parameters',r.ExpParams],['PoC tips',r.ExpTips]].map(([title,value])=>`<details class="technology-detail"><summary>${title}</summary><pre>${esc(JSON.stringify(value??null,null,2))}</pre></details>`).join('')}<details class="technology-detail"><summary>Complete preserved structure</summary><pre>${esc(JSON.stringify(r,null,2))}</pre></details></div><div class="dialog-footer">${button('reference-export-one','Export this structure','download',false,`data-index="${index}"`)}${button('close','Close','close')}</div>`);}
function acceptPocCatalog(catalog){if(catalog.language!=='rust'||!Array.isArray(catalog.rules))throw new Error('Expected the Rust rule capability catalog');pocRules=catalog.rules;pocLoaded=true;pocPage=0;}
function pocCapabilityDetail(index){const rule=pocRules.find(rule=>rule.index===index);if(!rule)return '<div class="notice space-top">Rust capabilities have not been loaded for this rule. Open the Rust DSL workbench below to inspect support.</div>';return `<div class="poc-runner-context"><h3>Rust interpreter capability</h3><div class="poc-capabilities">${pocPhaseBadge(rule,'scan')}${pocPhaseBadge(rule,'exploit')}${rule.disabled?'<span class="badge outline">Source disabled</span>':''}</div><p>Supported phases can be debugged against an explicitly supplied local inert fixture. Capability does not establish execution or vulnerability confirmation.</p><div class="actions">${button('poc-debug','Open local fixture runner','play',false,`data-index="${index}"`)}${button('poc-typed-detail','Inspect typed Rust rule','rules',false,`data-index="${index}"`)}</div></div>`;}
function pocPhaseBadge(rule,phase){const supported=rule[phase+'_supported'];return `<span class="poc-phase ${supported?'supported':'unsupported'}">${phase==='scan'?'Scan':'PoC'}: ${supported?'Rust supported':'unsupported'} · ${esc(rule[phase+'_steps']??0)} steps</span>`;}
function pocFiltered(){return pocRules.filter(rule=>(referenceText(rule.name)+' '+referenceText(rule.id)).toLowerCase().includes(pocQuery.toLowerCase())&&(pocFilter==='all'||(pocFilter==='supported'?(rule.scan_supported||rule.exploit_supported):(!rule.scan_supported||!rule.exploit_supported))));}
function pocRuntimeSection(){return `<section class="panel space-top"><div class="panel-header"><div><h2>Rust DSL workbench</h2><p>Inspect compiled rule support and debug explicit local fixtures.</p></div>${button('poc-load',pocLoaded?'Reload capabilities':'Load Rust capabilities','rules')}</div><div id="poc-runtime-results">${pocRuntimeView()}</div></section>`;}
function pocRuntimeView(){if(!pocLoaded)return empty('rules','Inspect Rust rule support','Load the capability catalog to see which scan and exploit phases the Rust interpreter supports. No target requests are sent.');const filtered=pocFiltered();const pages=Math.max(1,Math.ceil(filtered.length/25));pocPage=Math.max(0,Math.min(pocPage,pages-1));return `<div class="toolbar poc-runtime-toolbar"><div class="toolbar-left"><input id="poc-search" aria-label="Search Rust rules" placeholder="Rule name or ID" value="${attr(pocQuery)}"><select id="poc-filter" aria-label="Rust capability filter">${[['all','All rules'],['supported','Any supported phase'],['unsupported','Any unsupported phase']].map(([value,label])=>`<option value="${value}" ${pocFilter===value?'selected':''}>${label}</option>`).join('')}</select></div><span class="muted">${pocRules.length} compiled rules · ${filtered.length} shown</span></div><div class="notice poc-runtime-warning">${icon('info')}<span>Support means the Rust DSL parser and evaluator recognize a phase. Original recovered PoCs have not all been executed. Native callbacks, Go code and opaque payloads remain unsupported where reported.</span></div>${filtered.length?table(['Rust rule','Capabilities',''],filtered.slice(pocPage*25,(pocPage+1)*25).map(rule=>`<tr><td class="poc-rule-name"><strong>${esc(rule.name||rule.id)}</strong><small>${esc(rule.id)}</small>${rule.disabled?'<span class="tag">Source disabled</span>':''}</td><td><div class="poc-capabilities">${pocPhaseBadge(rule,'scan')}${pocPhaseBadge(rule,'exploit')}</div></td><td>${button('poc-debug','Local fixture','play',false,`data-index="${rule.index}"`)}</td></tr>`)):empty('search','No matching Rust rules','Change the search or capability filter.')}<div class="panel-footer"><span>Page ${pocPage+1} of ${pages}</span><div class="actions">${button('poc-prev','Previous','arrow',false,pocPage===0?'disabled':'')}${button('poc-next','Next','arrow',false,pocPage>=pages-1?'disabled':'')}</div></div>`;}
function renderPocRuntime(){const focused=document.activeElement;const position=focused?.selectionStart;document.getElementById('poc-runtime-results').innerHTML=pocRuntimeView();if(focused?.id==='poc-search'){const input=document.getElementById('poc-search');input.focus();if(position!==null&&position!==undefined)input.setSelectionRange(position,position);}}
function pocDebug(index){const rule=pocRules.find(rule=>rule.index===index);if(!rule)return;const runnable=!rule.disabled&&(rule.scan_supported||rule.exploit_supported);showDialog(dialogHeader(esc(rule.name||rule.id),'Rust interpreter · explicit local inert fixture only')+`<form id="poc-run-form" data-index="${index}"><div class="dialog-body"><div class="notice space-top">${icon('info')}<span>Run only a local fixture you control. This sends the selected phase's HTTP requests when you press Run. No shell or original native callback is executed. Up to 32 steps and 15 seconds.</span></div><div class="poc-capabilities">${pocPhaseBadge(rule,'scan')}${pocPhaseBadge(rule,'exploit')}</div>${['scan','exploit'].map(phase=>`<details class="technology-detail"><summary>${phase==='scan'?'Scan':'PoC'} support issues</summary><pre>${esc(referenceText(rule[phase+'_issues'])||'No unsupported constructs reported by the Rust compiler.')}</pre></details>`).join('')}${rule.disabled?'<div class="error-box">This source rule is disabled.</div>':''}<div class="field space-top"><label for="poc-phase">Phase</label><select id="poc-phase" name="phase">${['scan','exploit'].map(phase=>`<option value="${phase}" ${!rule[phase+'_supported']||rule.disabled?'disabled':''} ${phase===(rule.scan_supported?'scan':'exploit')?'selected':''}>${phase==='scan'?'Scan':'PoC / exploit'} · ${rule[phase+'_supported']?'Rust supported':'unsupported'}</option>`).join('')}</select></div><div class="field"><label for="poc-target">Local fixture URL</label><input id="poc-target" name="target" placeholder="http://127.0.0.1:8080" required type="url"><small>Literal 127.0.0.1 or [::1] only. Use an inert test server designed for the selected requests.</small></div><p class="error-inline" id="poc-run-error" role="alert"></p><pre id="poc-run-result" class="poc-run-result" role="status" aria-live="polite">No requests sent.</pre></div><div class="dialog-footer">${button('poc-typed-detail','Inspect typed rule','rules',false,`data-index="${index}"`)}${button('close','Close','close')}<button class="button primary" type="submit" ${runnable?'':'disabled'}>Run local fixture</button></div></form>`);}
function localFixtureTarget(value){let url;try{url=new URL(value);}catch{throw new Error('Enter a complete local fixture URL, including http:// and the port');}if(!['http:','https:'].includes(url.protocol)||!['127.0.0.1','[::1]'].includes(url.hostname)||url.username||url.password||url.hash)throw new Error('Use an HTTP(S) fixture at 127.0.0.1 or [::1], without credentials or fragments');return url.href;}
function sampleCustomRule(){return {id:'custom-web-port',name:'Workspace web port',severity:'info',category:'Workspace observations',description:'A TCP connection was recorded on the selected port.',recommendation:'Review the recorded service evidence.',matcher:{kind:'port',ports:[8080]},evidence_basis:'Recorded TCP port; service identity remains unverified.',default_enabled:true};}
function customRuleEditor(){const document={version:1,rules:state.custom_rules||[]};const service={port:8080,protocol:'tcp',name:'unknown',evidence:'Offline example',basis:'port',web_pages:[]};showDialog(dialogHeader('Custom rule library','Edit versioned JSON, test against offline evidence, then save to this workspace.')+`<form id="custom-rules-form"><div class="dialog-body"><div class="notice space-top">${icon('info')}<span>Saving replaces the custom library. Bundled rules stay available. Up to 128 passive rules; IDs begin with custom-. Import loads a draft for review.</span></div><div class="field"><label for="custom-rules-json">Library JSON</label><textarea class="code-editor" id="custom-rules-json" name="document" rows="13" spellcheck="false" required>${esc(JSON.stringify(document,null,2))}</textarea><small>Supported examples: port, verified_service, header_present, header_equals, http_status. Active request and exploit definitions are rejected.</small></div><div class="actions">${button('custom-rules-example','Append example','plus')}${button('custom-rules-import','Load JSON file','upload')}${button('custom-rules-export','Export saved library','download')}</div><details class="technology-detail space-top"><summary>Offline evidence validator</summary><p>Evaluate a draft rule using supplied evidence. No network request is sent.</p><div class="field-row"><div class="field"><label for="custom-rule-index">Rule index (starting at 0)</label><input id="custom-rule-index" type="number" min="0" value="0"></div><div class="field"><label for="custom-rule-host">Evidence host label</label><input id="custom-rule-host" value="127.0.0.1"></div></div><div class="field"><label for="custom-rule-service">Recorded service JSON</label><textarea class="code-editor" id="custom-rule-service" rows="7" spellcheck="false">${esc(JSON.stringify(service,null,2))}</textarea></div>${button('custom-rules-validate','Validate offline','check')}<pre id="custom-rule-result" role="status" aria-live="polite">No validation run yet.</pre></details><p class="error-inline" id="custom-rules-error" role="alert"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">Cancel</button><button class="button primary" type="submit">Save custom library</button></div></form>`);}
function customDraft(){const value=JSON.parse(document.getElementById('custom-rules-json').value);if(value.version!==1||!Array.isArray(value.rules))throw new Error('Use a version 1 document containing a rules array');return value;}

Object.assign(trText,{
 'Loading workspace…':'Çalışma alanı yükleniyor…',
 'The engine returned a different workspace.':'Motor farklı bir çalışma alanı döndürdü.',
 'The task filter applies to reports, inventory and task exports. The location map uses the coordinates you enter.':'Görev filtresi raporlara, envantere ve görev dışa aktarımlarına uygulanır. Konum haritası girdiğiniz koordinatları kullanır.',
 'CSV of recorded services and host observations, with evidence, tags and source tasks.':'Kaydedilen servisleri ve sunucu gözlemlerini kanıt, etiket ve kaynak görev bilgileriyle birlikte içeren CSV.'
});
function reportsView(){
  const cards=[
  ['reports','PDF assessment','A paged A4 report with a cover, executive summary, scope, every recorded service, evidence, findings, credential outcomes without passwords, web screenshots and the activity log.','pdf-report','Download PDF'],
  ['reports','HTML assessment','The same assessment document as a self-contained HTML file, including embedded screenshots.','html-report','Download HTML'],
  ['assets','Asset inventory',tr('CSV of recorded services and host observations, with evidence, tags and source tasks.'),'csv','Download CSV'],
  ['findings','Remediation plan','A spreadsheet-friendly list of findings, evidence, recommended actions, review states and asset context. Passwords are never included.','remediation-export','Download remediation CSV'],
  ['network','Location map','Create a portable KML map from explicitly supplied IP coordinates. No geolocation lookup, network query or scan.','geolocation-kml','Prepare KML'],
  ['tasks','Task backup','A versioned JSON export of the selected tasks. Import it into another Cumo workspace to revisit the same inventory and findings.','json-export','Download JSON'],
  ['reports','Executive report pack','Risk summary by severity and task with verified versus unconfirmed counts, coverage limitations and an optional baseline trend. No per-finding payloads.','report-pack','Download executive pack','data-scope="executive"'],
  ['reports','Developer report pack','Per-finding technical detail: location, evidence hashes, verification state, remediation, CWE references and recheck history. Bodies and secrets are omitted.','report-pack','Download developer pack','data-scope="developer"'],
  ['reports','Compliance mapping pack','OWASP Top 10 and WSTG family mapping derived from existing CWE references. Mapping aid only — not a certification or audit result. PCI/ISO controls are listed as unmapped.','report-pack','Download compliance pack','data-scope="compliance"'],
  ['reports','Executive HTML','Cover and summary only for operator briefings.','html-report','Download executive HTML','data-template="executive"'],
  ['findings','Remediation HTML','Finding-focused remediation table.','html-report','Download remediation HTML','data-template="remediation"'],
].filter(([,title,description,,label])=>!query||matches(tr(title),tr(description),tr(label))).map(([ico,title,description,action,label,extra])=>`<section class="panel report-card"><div class="report-copy"><h2>${title}</h2><p>${description}</p></div>${button(action,label,'download',false,extra||'')}</section>`).join('');
  return heading('Reports & exports','Keep a portable record of your assessment, in the format you need.')+`<section class="panel space-top">${toolbar('',`<span class="muted">${tr('The task filter applies to reports, inventory and task exports. The location map uses the coordinates you enter.')}</span>`)}</section><div class="report-list space-top">${cards||empty('reports',tr('No matching reports'),tr('Try a different search.'))}</div><div class="notice space-top">${icon('info')}<span>Exports contain assessment data and omit passwords. JSON imports accept Cumo format version 1 (including bare task arrays). Proprietary third-party binaries and DOCX Word templates are not compatible; HTML/PDF covers can be branded in Settings.</span></div>`;}

function connectedServicesView(){return heading('Connected services','Optional enrichment with credentials supplied for this request only.')+`<div class="notice warning">${icon('info')}<span>FOFA results are third-party observations, not proof of authorization. Results are only staged as target text; a scan starts only after you review and create it. Credentials are sent to fofa.info over HTTPS and are not saved.</span></div><section class="panel"><div class="panel-header"><div><h2>FOFA search and subdomains</h2><p>Search hosts or collect domain-associated hostnames using your FOFA account.</p></div></div><form id="fofa-search-form"><div class="panel-body"><div class="field-row"><div class="field"><label for="fofa-email">FOFA account email</label><input id="fofa-email" name="email" type="email" autocomplete="username" required maxlength="256"></div><div class="field"><label for="fofa-key">FOFA API key</label><input id="fofa-key" name="key" type="password" autocomplete="off" required maxlength="512"></div></div><div class="field"><label for="fofa-query">FOFA query</label><input id="fofa-query" name="query" value="${attr(fofaQuery)}" required maxlength="2048" placeholder="domain=example.com"></div><div class="field-row"><div class="field"><label for="fofa-domain">Domain for subdomain lookup</label><input id="fofa-domain" maxlength="253" placeholder="example.com"></div><button class="button" type="button" data-action="fofa-subdomains">Build domain query</button></div><p class="error-inline" id="fofa-error" role="alert"></p><button class="button primary" type="submit">Search FOFA</button></div></form></section>${fofaResults.length?`<section class="panel space-top"><div class="panel-header"><div><h2>Search results</h2><p>${fofaResults.length} results shown · ${esc(fofaTotal)} total reported</p></div><button class="button primary" data-action="fofa-import">Stage selected targets</button></div>${table(['Use','Host','IP','Port','Title'],fofaResults.map(row=>`<tr><td><input type="checkbox" name="fofa-target" value="${attr(row.host||row.ip)}" checked aria-label="Select ${attr(row.host||row.ip)}"></td><td class="mono">${esc(row.host||'—')}</td><td class="mono">${esc(row.ip||'—')}</td><td>${esc(row.port||'—')}</td><td>${esc(row.title||'—')}</td></tr>`))}</section>`:''}<section class="panel space-top"><div class="panel-header"><h2>Other connected services</h2></div><div class="panel-body"><p>Remote Cumo server management, license/account actions, marketplace extensions and AI providers/task center are not connected. Their service endpoints and authentication contracts were not included with this project, so Cumo does not send credentials or display simulated connection state.</p></div></section>`;}

function activityView(){const rows=state.events.filter(e=>matches(e.message));return heading('Activity log','A local record of task actions, imports and workspace changes.',button('log-export','Export log','download'))+`<section class="panel"><div class="panel-header"><h2>Recent events</h2><span class="badge outline">${countLabel(rows.length,'event')}</span></div>${rows.length?rows.map(e=>`<div class="log-row">${icon('activity')}<div><strong>${esc(e.message)}</strong><small>${date(e.timestamp)}</small></div></div>`).join(''):empty('activity','No recorded events yet','Create a task or update your settings to see workspace activity here.')}<div class="panel-footer"><span>The latest 300 events are retained</span><span>Stored locally</span></div></section>`;}

const NUCLEI_SPEED_PRESETS={balanced:{rate_limit:100,concurrency:25,bulk_size:25,timeout_seconds:7,retries:1,max_host_errors:15},fast:{rate_limit:200,concurrency:40,bulk_size:40,timeout_seconds:5,retries:0,max_host_errors:8}};
function nucleiDefaults(){return {enabled:true,binary_path:'/usr/local/cumo/nuclei/nuclei',templates_path:'/usr/local/cumo/nuclei/templates',extra_template_paths:[],repositories:[],rate_limit:100,concurrency:25,bulk_size:25,timeout_seconds:7,retries:1,max_host_errors:15,max_minutes:60,headless:false,fuzzing:false,oast:false,interactsh_server:'',minimum_severity:'info',allow_unsigned:false,...state.settings.nuclei};}
function applyNucleiSpeedPreset(name){
  const preset=NUCLEI_SPEED_PRESETS[name];if(!preset)return;
  for(const [key,value] of Object.entries(preset)){const input=document.getElementById(`nuclei-${key}`);if(input)input.value=String(value);}
  toast(tr(name==='fast'?'Applied Fast Nuclei preset':'Applied Balanced Nuclei preset'));
}
function nucleiStatusContents(){const s=state.nuclei_status||{};const u=s.update||{};const community=s.community||[];const extras=s.extra_paths||[];const communityRows=community.length?`<ul class="nuclei-inventory">${community.map(item=>`<li><span class="mono">${esc(item.slug||item.url||'')}</span> · ${esc(tr(item.present?'Present on disk':'Not downloaded'))}${item.in_last_catalog?' · '+tr('In last catalog'):''}<br><small class="mono">${esc(item.url||'')}</small></li>`).join('')}</ul>`:`<p class="muted">${tr('No community repositories configured.')}</p>`;const extraRows=extras.length?`<ul class="nuclei-inventory">${extras.map(item=>`<li><span class="mono">${esc(item.path||'')}</span> · ${esc(tr(item.present?'Present':'Missing'))}</li>`).join('')}</ul>`:`<p class="muted">${tr('No additional local template paths.')}</p>`;return `<div class="panel-header"><h3>Nuclei template updates</h3><button class="button" type="button" data-action="nuclei-update" ${u.running?'disabled':''}>${icon('download')}<span>${u.running?'Updating templates':'Update official and community templates'}</span></button></div><div class="panel-body"><p><span>Executable:</span> ${esc(tr(s.binary_present?'Available':'Missing'))} · <span>Managed templates:</span> ${esc(tr(s.templates_present?'Available':'Missing'))}</p><p>${esc(tr(u.phase||'Not started'))} · <span>Last successful update:</span> ${u.last_success?date(u.last_success):tr('Never')}</p>${u.error?`<p class="error-box">${esc(u.error)}</p>`:''}<h4 class="space-top">${tr('Community repositories')}</h4>${communityRows}<h4 class="space-top">${tr('Additional template paths')}</h4>${extraRows}<div class="event-timeline nvd-update-log" role="log" aria-live="off">${(u.log||[]).slice(-12).map(line=>`<div class="log-row">${esc(localizeText(line))}</div>`).join('')}</div></div>`;}
function nucleiTaskContents(task){const r=task.nuclei_report||{};if(!task.nuclei&&!r.status)return '';const last=r.last_template_id?`<p>${tr('Last matched template:')} <span class="mono">${esc(r.last_template_id)}</span>${r.last_matched_host?` · <span class="mono">${esc(r.last_matched_host)}</span>`:''}</p>`:'';return `<h3>Nuclei web assessment</h3><p>${esc(tr(r.status||'queued'))} · ${Number(r.targets||0)} ${tr('web targets')} · ${Number(r.matches||0)} ${tr('template matches')} · ${Number(r.requests||0)} ${tr('requests')} · ${Number(r.errors||0)} ${tr('errors')} · ${Number(r.diagnostics||0)} ${tr('diagnostics')}</p><p>${Number(r.templates||0)} ${tr('templates')} · ${Number(r.percent||0)}%</p>${last}${r.rejected_records?`<p>${tr('Rejected output records:')} ${Number(r.rejected_records)}</p>`:''}${r.error?`<p class="error-box">${esc(r.error)}</p>`:''}`;}
function updateNucleiLive(){const status=document.getElementById('nuclei-update-live');if(status){status.innerHTML=nucleiStatusContents();localizeDom(status);}const live=document.getElementById('nuclei-task-live');if(live){const task=state.tasks.find(t=>t.id===live.dataset?.task);if(task){live.innerHTML=nucleiTaskContents(task);localizeDom(live);}}}
function nucleiSettingsPanel(){const n=nucleiDefaults();const checkbox=(key,label)=>`<label class="checkbox-label"><input type="checkbox" name="${key}" ${n[key]?'checked':''}><span>${label}</span></label>`;const field=(key,label,value)=>`<div class="field"><label for="nuclei-${key}">${label}</label><input id="nuclei-${key}" name="${key}" value="${attr(value)}" required maxlength="4096"></div>`;return `<section class="panel space-top"><div class="panel-header"><h2>Nuclei web assessment</h2><span class="badge outline">ProjectDiscovery</span></div><form id="nuclei-settings-form"><div class="panel-body"><p>Discovered web endpoints are assessed with applicable HTTP and TLS templates at every severity. Findings retain template matches, not raw responses or extracted secrets. Cumo skips Nuclei httpx re-probing because targets were already captured as HTTP(S).</p>${checkbox('enabled','Enable Nuclei by default for new scans')}${field('binary_path','Nuclei executable path',n.binary_path)}${field('templates_path','Managed template directory',n.templates_path)}<small>Updates replace this managed directory atomically. Keep your own templates in additional paths.</small><div class="field space-top"><label for="nuclei-extra">Additional local template paths · one per line</label><textarea id="nuclei-extra" name="extra_template_paths">${esc(n.extra_template_paths.join('\n'))}</textarea></div><div class="field"><label for="nuclei-repositories">Public GitHub template repositories · one URL per line</label><textarea id="nuclei-repositories" name="repositories" placeholder="https://github.com/owner/templates">${esc(n.repositories.join('\n'))}</textarea><small>Official templates are always included. Community repositories are downloaded only when you update; repository code and hooks are not executed.</small></div><div class="actions space-top"><button class="button" type="button" data-action="nuclei-preset-balanced">${tr('Balanced speed')}</button><button class="button" type="button" data-action="nuclei-preset-fast">${tr('Fast speed')}</button><small class="muted">${tr('Presets only fill the form; save to apply. Safety defaults (no OAST, signed templates, redirects off) stay unchanged.')}</small></div><div class="field-row">${[['rate_limit','Requests per second',1,500],['concurrency','Concurrent templates',1,50],['bulk_size','Hosts per template (bulk)',1,50],['timeout_seconds','Request timeout (seconds)',1,60]].map(([key,label,min,max])=>`<div class="field"><label for="nuclei-${key}">${label}</label><input id="nuclei-${key}" name="${key}" type="number" min="${min}" max="${max}" value="${Number(n[key])}" required></div>`).join('')}</div><div class="field-row">${[['retries','Request retries',0,2],['max_host_errors','Max host errors before skip',1,50],['max_minutes','Task deadline (minutes)',1,1440]].map(([key,label,min,max])=>`<div class="field"><label for="nuclei-${key}">${label}</label><input id="nuclei-${key}" name="${key}" type="number" min="${min}" max="${max}" value="${Number(n[key])}" required></div>`).join('')}</div><details><summary>Advanced Nuclei options</summary><div class="field"><label for="nuclei-minimum_severity">${tr('Minimum template severity')}</label><select id="nuclei-minimum_severity" name="minimum_severity">${['info','low','medium','high','critical'].map(s=>`<option value="${s}" ${(n.minimum_severity||'info')===s?'selected':''}>${tr(s)}</option>`).join('')}</select><small>${tr('Templates below this severity are not executed. Default info keeps the full set.')}</small></div>${checkbox('headless','Headless browser templates')}${checkbox('fuzzing','DAST / fuzzing templates')}${checkbox('oast','External Interactsh (OAST) callbacks')}<div class="field"><label for="nuclei-interactsh_server">${tr('Interactsh server URL')}</label><input id="nuclei-interactsh_server" name="interactsh_server" maxlength="512" placeholder="https://oast.example" value="${attr(n.interactsh_server||'')}"><small>${tr('Required when OAST is enabled. Public Interactsh is not used; pin your own server.')}</small></div>${checkbox('allow_unsigned','Allow unsigned local and community templates')}<p>Headless requires a browser. OAST requires a pinned Interactsh server. Unsigned templates are trusted local input. Code, JavaScript, file, network, DoS and brute-force templates are excluded from this web assessment.</p></details><p class="error-inline" id="nuclei-settings-error" role="alert"></p><button class="button primary" type="submit">Save Nuclei settings</button><p class="muted space-top">Save settings before updating templates. Stop queued and active scans before changing Nuclei settings or updating its templates.</p></div></form><div id="nuclei-update-live">${nucleiStatusContents()}</div></section>`;}

function scanRatePreset(){return state.settings.scan_rate_preset||'normal';}
function openWorkspaceCreateDialog(){
  showDialog(dialogHeader(tr('New workspace'),tr('Create a separate local space for scans and evidence.'))+`<form id="workspace-create-form" class="workspace-dialog"><div class="dialog-body"><div class="notice">${icon('layers')}<span>${tr('Each workspace keeps its own scans, findings and settings. NVD and Nuclei templates are shared. Up to eight scans can run at once in one workspace; other workspaces can scan in parallel too.')}</span></div><div class="field space-top"><label for="workspace-name">${tr('Workspace name')}</label><input id="workspace-name" name="name" required maxlength="80" autocomplete="off" autofocus placeholder="${attr(tr('e.g. Lab network'))}"><small>${tr('Name the new workspace')}</small></div><p class="error-inline" id="workspace-create-error" role="alert"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">${tr('Cancel')}</button><button class="button primary" type="submit">${icon('plus')}${tr('Create workspace')}</button></div></form>`);
  queueMicrotask(()=>document.getElementById('workspace-name')?.focus({preventScroll:true}));
}
function openWorkspaceDeleteDialog(id,name){
  showDialog(dialogHeader(tr('Delete workspace'),esc(name))+`<div class="dialog-body"><div class="notice">${icon('trash')}<span>${tr('This removes its scans and evidence. Other workspaces are not changed.')}</span></div><p class="muted space-top">${tr('Delete workspace "{…}"? Scans and evidence in it are removed.').replace('{…}',esc(name))}</p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">${tr('Cancel')}</button><button class="button primary" type="button" data-action="workspace-delete-confirm" data-id="${attr(id)}">${icon('trash')}${tr('Delete workspace')}</button></div>`);
}
function openTaskAppendDialog(id){
  const task=state.tasks.find(t=>t.id===id);if(!task)return;
  showDialog(dialogHeader(tr('Append scan'),esc(task.name))+`<div class="dialog-body"><div class="notice">${icon('plus')}<span>${tr('Append scan keeps previous assets and findings, then upserts the same host:port observations. Continue?')}</span></div></div><div class="dialog-footer"><button class="button" type="button" data-action="close">${tr('Cancel')}</button><button class="button primary" type="button" data-action="task-append-confirm" data-id="${attr(id)}">${icon('plus')}${tr('Append scan')}</button></div>`);
}

let networkInterfacesLoading=false;
async function refreshNetworkInterfaces(){
  if(networkInterfacesLoading)return;
  networkInterfacesLoading=true;
  try{
    const result=await api('/api/network-interfaces',undefined,10000);
    state.network_interfaces=result.interfaces||[];
  }catch{
    state.network_interfaces=state.network_interfaces||[];
  }finally{networkInterfacesLoading=false;}
}
function settingsView(){if(!state.network_interfaces){refreshNetworkInterfaces().then(()=>{if(page==='settings')render();});}const mode=state.settings.scan_mode||'pcap';const preset=scanRatePreset();const workspaces=state.workspaces||[];return heading('Workspace settings','Make discovery work for your network and your preferences.')+`<div class="split settings-layout"><section class="panel"><div class="panel-header"><h2>Scan settings</h2></div><form id="settings-form"><div class="panel-body"><div class="field"><label for="scan-mode">Scan mode</label><select id="scan-mode" name="scan_mode">${[['pcap','Pcap'],['socket','Socket']].map(([value,label])=>`<option value="${value}" ${mode===value?'selected':''}>${label}</option>`).join('')}</select><small>Pcap is the default. It sends SYN probes at the selected speed and needs permission to open a raw TCP socket. Socket uses concurrent TCP connections.</small></div><div class="field" id="scan-rate-preset-field" ${mode==='pcap'?'':'hidden'}><span class="field-label">${tr('Pcap scanning speed')}</span><div class="preset-radios" role="radiogroup" aria-label="${attr(tr('Pcap scanning speed'))}">${[['low','Low'],['normal','Normal'],['high','High'],['very_high','Very high']].map(([value,label])=>`<label class="radio-label"><input type="radio" name="scan_rate_preset" value="${value}" ${preset===value?'checked':''}> ${tr(label)} <small class="mono">${SCAN_RATE_PRESETS[value]} pps</small></label>`).join('')}</div><small>${tr('Only one speed applies. Normal is the default.')}</small></div><div class="field" id="socket-concurrency-field" ${mode==='socket'?'':'hidden'}><label for="socket-concurrency">Socket concurrency</label><input id="socket-concurrency" name="socket_concurrency" type="number" min="16" max="1024" step="16" ${mode==='socket'?'required':''} value="${state.settings.socket_concurrency||256}"><small>In-flight TCP connections for Socket mode, and the fallback when Pcap cannot open a raw socket.</small></div><details class="settings-group" data-view-key="settings-performance"><summary>${tr('Advanced discovery')}</summary><div class="settings-group-body"><div class="field"><label for="random-scan-ip"><input id="random-scan-ip" type="checkbox" ${state.settings.random_scan_ip!==false?'checked':''}> Random scan IP</label><small>On by default. Scans targets in a random order. Turn this off to scan them in sorted order.</small></div><div class="notice">${icon('shield')}<span>Service identification always runs. Vulnerability analysis is selected per scan.</span></div><div class="field"><label for="timeout">Connection timeout (milliseconds)</label><input id="timeout" name="timeout_ms" type="number" min="100" max="5000" step="100" required value="${state.settings.timeout_ms}"><small>Applies to new scans and to the Pcap response wait. Banner reads have a separate 250 ms timeout.</small></div><div class="field"><label for="workers">Analysis workers</label><input id="workers" name="workers" type="number" min="1" max="32" required value="${state.settings.workers}"><small>Bounded pool for banner, fingerprint, exposure and credential work after open ports are found. Up to eight scans can run at once in this workspace; other workspaces can scan in parallel too.</small></div></div></details><fieldset class="settings-group"><legend>${tr('Interface preferences')}</legend><div class="settings-group-body"><div class="field"><label for="desktop-notifications"><input id="desktop-notifications" type="checkbox" ${desktopNotificationsEnabled()?"checked":""}> Desktop notifications</label><small>Optional, stored only in this browser. Permission is requested only when you enable it.</small></div><div class="field"><label for="theme">Appearance</label><select id="theme" name="theme">${['light','dark','system'].map(t=>`<option value="${t}" ${state.settings.theme===t?'selected':''}>${tr(t.charAt(0).toUpperCase()+t.slice(1))}</option>`).join('')}</select></div><div class="field"><label for="language">Language</label><select id="language" name="language">${[['en','English'],['tr','Turkish']].map(([value,label])=>`<option value="${value}" ${(state.settings.language||'en')===value?'selected':''}>${tr(label)}</option>`).join('')}</select><small>Choose English or Turkish for the interface.</small></div>
</div></fieldset><details class="settings-group" data-view-key="settings-network"><summary>${tr('Network routing')}</summary><div class="settings-group-body">
<div class="field"><label for="network-interface">${tr('Network interface')}</label><select id="network-interface" name="network_interface"><option value="">${tr('Default route')}</option>${(state.network_interfaces||[]).map(iface=>`<option value="${attr(iface.name)}" ${(state.settings.network_interface||'')===iface.name?'selected':''}>${esc(iface.name)}${iface.addresses?.length?` · ${esc(iface.addresses.slice(0,2).join(', '))}`:''}${iface.is_up?'':' · down'}</option>`).join('')}</select><small>${tr('Linux only. Binds outbound socket discovery and service probes with SO_BINDTODEVICE when permitted. Pcap SYN may still use the default route. Leave empty for normal routing.')}</small></div>
<div class="field"><label for="http-proxy">${tr('HTTP(S) proxy')}</label><input id="http-proxy" name="http_proxy" maxlength="512" placeholder="http://127.0.0.1:8080" value="${attr(state.settings.http_proxy||'')}"><small>${tr('Applies to curl web probes and Nuclei. Screenshots and credential form posts stay direct. SOCKS is not supported. Credentials in the URL are never logged.')}</small></div>
<label class="checkbox-label"><input type="checkbox" name="exclude_printers" id="settings-exclude-printers" ${state.settings.exclude_printers?'checked':''}>${tr('Exclude printers by default')}</label>
</div></details><details class="settings-group" data-view-key="settings-reports"><summary>${tr('Report branding')}</summary><div class="settings-group-body"><div class="field"><label for="report-org-name">${tr('Report organization')}</label><input id="report-org-name" name="report_org_name" maxlength="120" value="${attr(state.settings.report_org_name||'')}"></div>
<div class="field"><label for="report-cover-title">${tr('Report cover title')}</label><input id="report-cover-title" name="report_cover_title" maxlength="160" value="${attr(state.settings.report_cover_title||'')}" placeholder="${attr(tr('Network assessment report'))}"></div>
<div class="field"><label for="report-cover-blurb">${tr('Report cover blurb')}</label><textarea id="report-cover-blurb" name="report_cover_blurb" maxlength="800" rows="3">${esc(state.settings.report_cover_blurb||'')}</textarea></div>
<div class="field"><label for="report-logo">${tr('Report logo (PNG)')}</label><input id="report-logo" type="file" accept="image/png"><input type="hidden" name="report_logo_png_base64" id="report-logo-b64" value="${attr(state.settings.report_logo_png_base64||'')}"><small>${tr('Optional PNG up to ~90 KiB. Cleared when you save with no new file and an empty hidden value remains only if previously set — use Clear logo to remove.')}</small> <button type="button" class="button small" data-action="report-logo-clear">${tr('Clear logo')}</button></div>
</div></details><p class="error-inline" id="settings-error" role="alert"></p><button class="button primary" type="submit">${icon('check')}Save settings</button></div></form></section><section class="panel"><div class="panel-header"><h2>${tr('Workspaces')}</h2><span class="badge outline">${workspaces.length}</span></div><div class="panel-body"><p class="muted">${tr('Each workspace keeps its own scans, findings and settings. NVD and Nuclei templates are shared. Up to eight scans can run at once in one workspace; other workspaces can scan in parallel too.')}</p><div class="workspace-manage-list">${workspaces.map(ws=>`<div class="workspace-manage-row ${ws.id===state.workspace?.id?'active':''}"><div><strong>${esc(ws.name)}</strong><small class="mono">${ws.running||0} ${tr('running')} · ${ws.queued||0} ${tr('queued')}</small></div><div class="actions">${ws.id===state.workspace?.id?`<span class="badge completed">${tr('Active')}</span>`:button('workspace-select','Switch','arrow',false,`data-id="${attr(ws.id)}"`)}${workspaces.length>1?button('workspace-delete','Delete','trash',false,`data-id="${attr(ws.id)}" data-name="${attr(ws.name)}"`):''}</div></div>`).join('')}</div><div class="actions space-top">${button('workspace-create','New workspace','plus',true)}</div></div></section><section class="panel"><div class="panel-header"><h2>About this workspace</h2><span class="badge outline">v0.1.0</span></div><div class="panel-body"><div class="insight-row">${icon('shield')}<div><strong>Local by design</strong><small>Bound to 127.0.0.1. No cloud account required.</small></div></div><div class="insight-row">${icon('assets')}<div><strong>Independent Rust backend</strong><small>TCP discovery, evidence and atomic JSON storage.</small></div></div><div class="insight-row">${icon('clock')}<div><strong>Scheduled tasks</strong><small>The application must stay running until the start time.</small></div></div><div class="insight-row">${icon('layers')}<div><strong>Independent implementation</strong><small>Independent checks run locally. Original rule definitions are retained as inert reference data.</small></div></div><div class="space-top">${button('go-nvd','NVD catalog & updates','download')}${button('go-capabilities','View feature coverage','arrow')}</div></div></section></div>`+nucleiSettingsPanel();}

function aboutView(){return heading('About Cumo','Cumo · Attack Surface Mapping')+`<div class="split"><section class="panel"><div class="panel-header"><h2>Developer</h2><span class="badge outline">Cumo 0.1.0</span></div><div class="panel-body"><h2>Cuma KURT</h2><p class="muted">Developer and maintainer of Cumo.</p><div class="insight-row">${icon('globe')}<a href="mailto:cumakurt@gmail.com">cumakurt@gmail.com</a></div><div class="insight-row">${icon('layers')}<a href="https://github.com/cumakurt/cumo" target="_blank" rel="noopener noreferrer">GitHub · cumakurt/cumo ↗</a></div><div class="insight-row">${icon('globe')}<a href="https://www.linkedin.com/in/cuma-kurt-34414917/" target="_blank" rel="noopener noreferrer">LinkedIn · Cuma KURT ↗</a></div></div></section><section class="panel"><div class="panel-header"><h2>License</h2></div><div class="panel-body"><span class="badge completed">AGPL-3.0-only</span><p class="space-top">Copyright © 2026 Cuma KURT. Cumo is licensed under the GNU Affero General Public License, version 3 only.</p><div class="actions"><a class="button" href="/license" target="_blank" rel="noopener">${icon('reports')}Read license</a></div></div></section></div>`;}

function capabilitiesView(){const features=[
 ['Native TCP discovery','available','IPv4/IPv6, domains, CIDR and dotted netmasks, wildcard/octet ranges, exclusions (up to 65,536 targets after exclusions), custom TCP ports and focused TCP profiles including all 65,535 TCP ports. Host liveness races correlated ICMP and completed TCP handshakes before the full port scan by default. Pcap mode sends rate-limited SYN probes; socket mode uses a high in-flight connection pool. Without raw-socket permission, Pcap continues in socket mode. Service analysis stays on a bounded worker pool.'],
 ['Task lifecycle','available','Queue, one-time scheduling, live progress, pause, resume, stop, rerun, delete, task import/export and restart recovery. Multiple local workspaces keep separate tasks and evidence; NVD and Nuclei templates are shared. Up to eight discovery scans can run at once per workspace, and workspaces can scan in parallel; Nuclei template execution remains one-at-a-time process-wide.'],
 ['Assets & evidence','available','Interactive port workspace, HTTP/HTTPS discovery on every open selected port, screenshots taken as soon as a web application is detected, SSH/banner evidence, re-analysis, tags, notes and search.'],
 ['Vulnerability & credential analysis','available','The default-on scan option runs all 62 supported built-in evidence checks and validated workspace rules, including bounded unauthenticated management and repository-metadata probes. Optional credential auditing uses bundled protocol dictionaries when custom lists are absent, stays within the configured attempt and delay limits, and reports accepted accounts separately. Supported adapters include HTTP(S) Basic and HTTP(S) form login (no CSRF/SPA). Passwords are cleared after the task and omitted from reports. Built-in exposure checks are separate from the optional Nuclei template engine.'],
 ['Nuclei web assessment','available','Default-on web assessments using applicable HTTP/TLS templates, optional headless, DAST and OAST, custom executable/template paths, live progress and managed official/community template updates. Matches require review; partial coverage is reported.'],
 ['Reports & portability','available','Paged PDF and self-contained HTML assessments with technical, executive and remediation templates, CSV inventory and versioned Cumo JSON task export/import.'],
 ['Advanced discovery','available','IPv6 socket discovery and explicit HTTP(S) URL scope; opt-in UDP/ICMP and directed mDNS/UPnP. Evidence-based OS banner hints, per-endpoint Cumo FID v1 grouping and CDN/WAF header signatures. Silence remains unknown; no multicast scope expansion or verified OS/CVE claim.'],
 ['Advanced PoC & exploit ecosystem','partial','Safe Rust PoC tooling is available: per-phase preflight, typed support/dependency details, offline response evaluation and bounded execution against an explicit loopback HTTP fixture (32 steps, 15 seconds). Unsupported source constructs are reported with reasons. Recovered Rust PoCs never run automatically during scans. Proprietary runtime behavior, reverse shells, native callbacks and extension execution are not available.'],
 ['Connected Cumo services','partial','FOFA search and domain-based subdomain enrichment are available as an optional user-initiated integration. Credentials are never persisted, results are previewed before use, and no scan starts automatically. Remote Cumo servers, licensing/accounts, marketplace and AI provider/task-center APIs require their service contracts and credentials and are not connected.'],
 ['Operations center & assurance','available','Recurring scan monitors with change alerts, a persistent finding work queue with targeted verification, stable asset profiles, explained priorities, TLS certificate inventory, authenticated encrypted backup/restore, opt-in HTTPS event delivery, central scan policy, coverage freshness, investigations, remediation SLAs, expected-state drift and CSV inventory reconciliation. Schedules and subscriptions are opt-in; the process must remain running for monitors and one-time starts.'],
 ['Legacy workflows & formats','available','Network interface selection (Linux bind), printer exclusion, HTTP(S) proxy for web probes and Nuclei, tolerant Cumo JSON import, and branded HTML/PDF covers (organization, title, blurb, optional PNG logo). Proprietary third-party task binaries and DOCX Word templates remain unsupported. Append scan merge is available from task details.'],
 ['Original visual customization','partial','Responsive light/dark/system themes remain available, and the interface now offers selectable English and Turkish. Other interface languages and original theme packages are not included.'],
];return heading('Feature coverage','A transparent view of what this independent edition can do.')+`<div class="notice warning">${icon('info')}<span>This is a working independent replacement for core discovery and review flows. It does not provide complete feature parity with Cumo 2.9.32.</span></div><div class="feature-grid">${features.filter(f=>matches(...f)).map(([title,status,description])=>`<section class="panel feature-card"><span class="badge ${status==='available'?'completed':status==='partial'?'paused':'outline'}">${status==='available'?'Available':status==='partial'?'Partial':'Not implemented'}</span><h3>${title}</h3><p>${description}</p>${title==='Advanced PoC & exploit ecosystem'?button('go-rules','Open Rust PoC workbench','rules'):''}</section>`).join('')}</div>`;}

Object.assign(trText,{'Network & reports':'Ağ ve raporlar','Network interface':'Ağ arayüzü','Default route':'Varsayılan rota','Linux only. Binds outbound socket discovery and service probes with SO_BINDTODEVICE when permitted. Pcap SYN may still use the default route. Leave empty for normal routing.':'Yalnızca Linux. İzin varsa socket keşif ve servis sondalarını SO_BINDTODEVICE ile bağlar. Pcap SYN varsayılan rotayı kullanabilir. Boş bırakın.','HTTP(S) proxy':'HTTP(S) vekil sunucu','Applies to curl web probes and Nuclei. Screenshots and credential form posts stay direct. SOCKS is not supported. Credentials in the URL are never logged.':'curl web sondaları ve Nuclei için geçerlidir. Ekran görüntüleri ve kimlik formları doğrudan kalır. SOCKS desteklenmez. URL içindeki kimlik bilgileri günlüğe yazılmaz.','Exclude printers by default':'Yazıcıları varsayılan olarak hariç tut','Exclude common printer ports and printer-class deep assessment':'Yaygın yazıcı portlarını ve yazıcı sınıfı derin değerlendirmeyi hariç tut','Report organization':'Rapor organizasyonu','Report cover title':'Rapor kapak başlığı','Report cover blurb':'Rapor kapak metni','Report logo (PNG)':'Rapor logosu (PNG)','Optional PNG up to ~90 KiB. Cleared when you save with no new file and an empty hidden value remains only if previously set — use Clear logo to remove.':'İsteğe bağlı PNG, en fazla ~90 KiB. Logoyu kaldırmak için Logoyu temizle kullanın.','Clear logo':'Logoyu temizle','Report logo cleared':'Rapor logosu temizlendi','Report logo ready to save':'Rapor logosu kayda hazır','Report logo exceeds 90 KiB':'Rapor logosu 90 KiB sınırını aşıyor','Network assessment report':'Ağ değerlendirme raporu','Executive report pack':'Yönetici rapor paketi','Developer report pack':'Geliştirici rapor paketi','Compliance mapping pack':'Uyumluluk eşleme paketi','Risk summary by severity and task with verified versus unconfirmed counts, coverage limitations and an optional baseline trend. No per-finding payloads.':'Şiddet ve göreve göre risk özeti; doğrulanmış ve doğrulanmamış sayıları, kapsam sınırlamaları ve isteğe bağlı temel eğilim. Bulgu başına yük yok.','Per-finding technical detail: location, evidence hashes, verification state, remediation, CWE references and recheck history. Bodies and secrets are omitted.':'Bulgu başına teknik ayrıntı: konum, kanıt özetleri, doğrulama durumu, düzeltme, CWE referansları ve yeniden denetim geçmişi. Gövdeler ve sırlar çıkarılır.','OWASP Top 10 and WSTG family mapping derived from existing CWE references. Mapping aid only — not a certification or audit result. PCI/ISO controls are listed as unmapped.':'Mevcut CWE referanslarından türetilen OWASP Top 10 ve WSTG aile eşlemesi. Yalnızca eşleme yardımıdır; sertifikasyon veya denetim sonucu değildir. PCI/ISO kontrolleri eşlenmemiş olarak listelenir.','Download executive pack':'Yönetici paketini indir','Download developer pack':'Geliştirici paketini indir','Download compliance pack':'Uyumluluk paketini indir','Report pack downloaded':'Rapor paketi indirildi','Maximum SQL differential insertion points':'Azami SQL diferansiyel giriş noktası','Maximum SQL timing insertion points':'Azami SQL zamanlama giriş noktası','Verify repeatable boolean SQL differentials (never data extraction)':'Tekrarlanabilir boolean SQL diferansiyellerini doğrula (asla veri çıkarma)','Verify repeatable SQL timing differentials (opt-in, never proof alone)':'Tekrarlanabilir SQL zamanlama diferansiyellerini doğrula (opt-in, tek başına kanıt değil)','Verify repeatable boolean SQL differentials (data extraction not attempted)':'Tekrarlanabilir boolean SQL diferansiyellerini doğrula (veri çıkarma denenmedi)','Verify repeatable SQL timing differentials (opt-in)':'Tekrarlanabilir SQL zamanlama diferansiyellerini doğrula (opt-in)','SQL differential verification requires a fresh scan.':'SQL diferansiyel doğrulaması yeni bir tarama gerektirir.','SQL differential verification requires anonymous native discovery. Clear the sessions first.':'SQL diferansiyel doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.','SQL timing verification requires a fresh scan.':'SQL zamanlama doğrulaması yeni bir tarama gerektirir.','SQL timing verification requires anonymous native discovery. Clear the sessions first.':'SQL zamanlama doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.','SQL differential insertion points':'SQL diferansiyel giriş noktaları','SQL timing insertion points':'SQL zamanlama giriş noktaları','SQL differential ledger':'SQL diferansiyel defteri','confirmed SQL differentials':'doğrulanmış SQL diferansiyeli','Boolean differential':'Boolean diferansiyel','Timing differential':'Zamanlama diferansiyeli','Partial differential':'Kısmi diferansiyel','Echo without separation':'Ayrışmasız yankı','Round':'Tur','True A':'Doğru A','False A':'Yanlış A','True B':'Doğru B','False B':'Yanlış B','Maximum BFLA endpoint expectations':'Azami BFLA uç nokta beklentisi','Verify declared BFLA endpoint/method expectations over GET (never access proof)':'Bildirilen BFLA uç nokta/yöntem beklentilerini GET üzerinden doğrula (asla erişim kanıtı değil)','BFLA verification requires a fresh scan.':'BFLA doğrulaması yeni bir tarama gerektirir.','BFLA verification requires at least two session references.':'BFLA doğrulaması en az iki oturum referansı gerektirir.','BFLA endpoint expectations':'BFLA uç nokta beklentileri','BFLA endpoint expectations (JSON array)':'BFLA uç nokta beklentileri (JSON dizisi)','BFLA expectation ledger':'BFLA beklenti defteri','Allowed-role proof':'İzinli rol kanıtı','A confirmed row means the same true/false class separation (or delay/no-delay separation) reproduced on two independent rounds while controls did not. It is an injection-behavior indicator; data extraction was not attempted and no payload or response body is retained.':'Doğrulanmış satır, aynı doğru/yanlış sınıf ayrışmasının (veya gecikme/gecikmesiz ayrışmasının) iki bağımsız turda tekrarlandığını, kontrollerde ise oluşmadığını gösterir. Bu bir enjeksiyon davranışı göstergesidir; veri çıkarma denenmedi ve yük veya yanıt gövdesi saklanmaz.'});
function dialogHeader(title,description){return `<div class="dialog-header"><div><h2 id="dialog-title">${title}</h2><p>${description}</p></div><button class="icon-button" data-action="close" aria-label="Close dialog">${icon('close')}</button></div>`;}
function showDialog(html,variant=''){if(!openingInspection){inspectionContext=null;inspectionHistory=[];inspectionDrafts.clear();}dialog.classList.remove('asset-dialog','inspection-dialog','comparison-dialog','capture-dialog','task-dialog','scan-dialog');if(variant)dialog.classList.add(variant);document.getElementById('dialog-content').innerHTML=html;localizeDom(document.getElementById('dialog-content'));enhanceWorkspace(document.getElementById('dialog-content'));if(!dialog.open)dialog.showModal();}
let auditPasswords=[];
Object.assign(trText,{
 'CoAP resource path':'CoAP kaynak yolu','GET on selected CoAP UDP ports with extended checks; returned links are not followed.':'Genişletilmiş denetimlerde seçilen CoAP UDP portlarına GET sorgusu; dönen bağlantılar izlenmez.',
 'Resolve on-link IPv4 / IPv6 neighbors':'Yerel bağlantıdaki IPv4 / IPv6 komşularını çözümle','Trace the observed network path':'Gözlemlenen ağ yolunu izle','Native service identification':'Yerel servis tanıma','connection attempts':'bağlantı denemesi','Extended native protocol checks':'Genişletilmiş yerel protokol denetimleri','Path probe UDP port':'Yol sorgusu UDP portu','Maximum path hops':'En fazla yol atlaması','Scan readiness':'Tarama hazırlığı','Check permissions and the effective scan method before starting.':'Başlatmadan önce izinleri ve kullanılacak tarama yöntemini kontrol edin.','Preview scan capabilities':'Tarama yeteneklerini önizle','Effective method':'Kullanılacak yöntem','Retry limit':'Tekrar deneme sınırı','Local neighbor evidence':'Yerel komşu kanıtı','Interface index':'Arayüz indeksi','Observed network path':'Gözlemlenen ağ yolu','No reply':'Yanıt yok','Native protocol checks':'Yerel protokol denetimleri','points':'puan','Settings changed. Refresh the readiness preview.':'Ayarlar değişti. Hazırlık önizlemesini yenileyin.','Intermediate addresses are observations; no physical links or host ownership are inferred.':'Ara adresler gözlemdir; fiziksel bağlantı veya cihaz sahipliği çıkarımı yapılmaz.','Path probing is limited to 256 targets and observes routers without scanning them. Neighbor discovery probes explicit on-link targets only. Extended service identification requires deep analysis; protocol assessments also require vulnerability scanning.':'Yol sorgusu en fazla 256 hedefi kapsar; ara yönlendiricileri taramadan gözlemler. Komşu keşfi yalnızca açıkça seçilen yerel hedefleri sorgular. Genişletilmiş servis tanıma için derin analiz; protokol denetimleri için ayrıca zafiyet taraması gerekir.'
});
Object.assign(trText,{"TLS certificate inventory": "TLS sertifika envanteri", "Complete bounded public certificate metadata": "Sınırları belirlenmiş tam açık sertifika bilgileri", "Legacy or incomplete certificate metadata": "Eski veya eksik sertifika bilgileri", "Public certificate extensions": "Açık sertifika uzantıları", "Encoded public extension": "Kodlanmış açık uzantı", "No decoded display value": "Çözümlenmiş gösterim değeri yok", "Serial number": "Seri numarası", "Signature algorithm": "İmza algoritması", "Public key algorithm": "Açık anahtar algoritması", "Public key bits": "Açık anahtar bit sayısı", "Not before": "Geçerlilik başlangıcı", "Not after": "Geçerlilik sonu", "Critical": "Kritik", "IPv6 network prefixes (up to 8)": "IPv6 ağ önekleri (en fazla 8)", "XML host state": "XML cihaz durumu", "Address family": "Adres ailesi", "IPv4 and IPv6": "IPv4 ve IPv6", "Suffix hextet count": "Sonek 16 bitlik grup sayısı", "Any": "Tümü", "Read input file": "Girdi dosyasını oku", "Use saved path observations": "Kayıtlı yol gözlemlerini kullan", "Leave suffix input empty to preview the built-in 16-word list.": "Yerleşik 16 sözcüklük listeyi önizlemek için sonek alanını boş bırakın.", "NRPE monitoring check names": "NRPE izleme denetimi adları", "Allowed FTP passive data ports": "İzin verilen FTP pasif veri portları", "CICS read-only CEMT inventory (requires extended checks; optional single supplied sign-on)": "CICS salt okunur CEMT envanteri (genişletilmiş denetim; isteğe bağlı tek giriş bilgisi)", "NetBus read-only inventory (requires extended checks and one supplied audit password)": "NetBus salt okunur envanteri (genişletilmiş denetim ve verilen tek denetim parolası)", "With TCP and extended checks, run up to 16 explicitly selected read-only monitoring checks. Names only; no arguments or shell syntax.": "TCP ve genişletilmiş denetimlerde seçtiğiniz en fazla 16 salt okunur izleme denetimini çalıştırır. Yalnızca ad; argüman veya kabuk sözdizimi kabul edilmez.", "With TCP and extended checks, allow anonymous directory listing only on these explicit same-peer passive ports (up to 64). No file transfers or writes.": "TCP ve genişletilmiş denetimlerde anonim dizin listelemesi yalnızca aynı uçtaki verilen pasif portlarda yapılır (en fazla 64). Dosya aktarımı veya yazma yapılmaz."});
Object.assign(trText,{
  'NetBus empty/single-space access diagnostic (requires TCP and extended checks)':'NetBus boş/tek boşluk parola erişim denetimi (TCP ve genişletilmiş denetimler gerekir)',
  'TeamSpeak2 guest version session (requires UDP and extended checks)':'TeamSpeak2 misafir sürüm oturumu (UDP ve genişletilmiş denetimler gerekir)'
});
Object.assign(trText,{
 'Known TLS fingerprints':'Bilinen TLS parmak izleri',
 'Certificate SHA-1 (legacy)':'Sertifika SHA-1 (eski biçim)',
 'Public key SHA-256 (SPKI)':'Açık anahtar SHA-256 (SPKI)',
 'Explicit DNS hostname candidates':'Açık DNS ana makine adayları',
 'IPv6 reverse DNS scope':'IPv6 ters DNS kapsamı',
 'Explicit IRC channel names':'Açık IRC kanal adları',
 'Explicit TFTP filenames':'Açık TFTP dosya adları',
 'Allowed TFTP transfer ports':'İzinli TFTP transfer portları',
 'SMB directory share':'SMB dizin paylaşımı',
 'SMB relative directory':'SMB göreli dizini',
 'IRC guest channel inventory (requires TCP, extended checks and explicit channel names)':'IRC misafir kanal envanteri (TCP, genişletilmiş denetimler ve açık kanal adları gerekir)',
 'SMB signed share/directory inventory (requires TCP, extended checks and one supplied audit credential pair)':'SMB imzalı paylaşım/dizin envanteri (TCP, genişletilmiş denetimler ve tek denetim kimliği gerekir)'
});
// A selected dependent locks its prerequisites; unavailable children keep their values.
const SCAN_TCP_INVENTORIES=['afp_guest_inventory','mms_identify','cics_inventory','netbus_inventory','netbus_anonymous_check','irc_guest_inventory','smb_inventory','smb_server_inventory','smb_account_inventory','smb_service_inventory','smb_registry_inventory','http_readonly_vulnerability_checks','http_put_probe','http_mutation_checks','secret_extraction','execution_checks','disruption_checks','exploit_checks','brute_force','omp_target_inventory','metasploit_info_inventory'];
const SCAN_UDP_INVENTORIES=['teamspeak2_guest_inventory','profinet_cm_lookup','ntp_monitor_inventory'];
function scanSelectionRules(form){
  const rules=new Map(),add=(name,needs)=>rules.set(name,needs);
  for(const name of SCAN_TCP_INVENTORIES)add('advanced_'+name,['advanced_tcp','advanced_extended_checks']);
  for(const name of SCAN_UDP_INVENTORIES)add('advanced_'+name,['advanced_udp','advanced_extended_checks']);
  for(const name of ['intrusive_mutation','fuzz_checks','local_broadcast_discovery','external_service_queries'])add('advanced_'+name,['advanced_extended_checks']);
  for(const name of ['discovery_profile','sap_control','dns_zone','dns_candidates','dns_ipv6_scope','ldap_search_base','http_metadata_paths','http_virtual_hosts','socks_echo_target','pjl_ready_message','ssh_userauth_username','ssh_userauth_public_key','ssh_userauth_hostkey','nrpe_checks','ftp_data_ports','kerberos_realm','kerberos_user_candidates','oracle_sid','oracle_user_candidates','domino_user_candidates','informix_instance','informix_database','informix_query'])add('advanced_'+name,['advanced_tcp','advanced_extended_checks']);
  add('advanced_dns_zone',['advanced_extended_checks']);
  for(const name of ['smb_inventory','smb_server_inventory','smb_account_inventory','smb_service_inventory','smb_registry_inventory','netbus_inventory','execution_checks','brute_force','omp_target_inventory','metasploit_info_inventory'])add('advanced_'+name,[...rules.get('advanced_'+name),'audit_enabled']);
  add('advanced_dns_record_types',['advanced_extended_checks','advanced_dns_zone']);
  add('advanced_sip_user_candidates',['advanced_udp','advanced_extended_checks']);
  add('advanced_tftp_filenames',['advanced_udp','advanced_extended_checks']);
  add('advanced_tftp_transfer_ports',['advanced_udp','advanced_extended_checks','advanced_tftp_filenames']);
  add('advanced_irc_channels',['advanced_irc_guest_inventory']);
  add('advanced_smb_share',['advanced_smb_inventory']);add('advanced_smb_directory',['advanced_smb_inventory']);
  add('advanced_http_put_path',['advanced_http_put_probe']);add('advanced_execution_command',['advanced_execution_checks']);
  add('advanced_external_service_endpoint',['advanced_external_service_queries']);add('advanced_external_service_api_key',['advanced_external_service_queries']);add('advanced_external_service_aux',['advanced_external_service_queries']);
  add('advanced_wake_on_lan_mac',['advanced_local_broadcast_discovery']);add('advanced_wake_on_lan_broadcast',['advanced_local_broadcast_discovery']);
  add('advanced_coap_resource',['advanced_extended_checks']);
  add('advanced_trace_port',['advanced_trace_route']);add('advanced_trace_hops',['advanced_trace_route']);
  add('advanced_udp_ports',['advanced_udp']);
  add('native_web_enabled',['advanced_tcp','assessments']);
  add('native_web_browser_enabled',['native_web_enabled']);
  add('native_web_sessions',['native_web_enabled']);
  add('native_web_reflection_checks',['native_web_enabled']);
  add('native_web_reflection_limit',['native_web_reflection_checks']);
  add('native_web_markup_checks',['native_web_enabled']);
  add('native_web_markup_limit',['native_web_markup_checks']);
  add('native_web_sql_checks',['native_web_enabled']);
  add('native_web_sql_limit',['native_web_sql_checks']);
  add('native_web_sql_diff_checks',['native_web_enabled']);
  add('native_web_sql_diff_limit',['native_web_sql_diff_checks']);
  add('native_web_sql_timing_checks',['native_web_enabled']);
  add('native_web_sql_timing_limit',['native_web_sql_timing_checks']);
  add('native_web_traversal_checks',['native_web_enabled']);
  add('native_web_traversal_limit',['native_web_traversal_checks']);
  add('native_web_template_checks',['native_web_enabled']);
  add('native_web_template_limit',['native_web_template_checks']);
  add('native_web_nosql_checks',['native_web_enabled']);
  add('native_web_nosql_limit',['native_web_nosql_checks']);
  add('native_web_ssrf_checks',['native_web_enabled']);
  add('native_web_ssrf_limit',['native_web_ssrf_checks']);
  add('native_web_xss_execution_checks',['native_web_enabled']);
  add('native_web_xss_execution_limit',['native_web_xss_execution_checks']);
  add('native_web_authorization_checks',['native_web_enabled']);
  add('native_web_authorization_limit',['native_web_authorization_checks']);
  add('native_web_authorization_expectations',['native_web_authorization_checks']);
  add('native_web_bfla_checks',['native_web_enabled']);
  add('native_web_bfla_limit',['native_web_bfla_checks']);
  add('native_web_bfla_expectations',['native_web_bfla_checks']);
  for(const family of ['stored_xss','command','ldap','xpath','xxe','crlf','redirect']){
    add('native_web_'+family+'_checks',['native_web_enabled']);
    add('native_web_'+family+'_limit',['native_web_'+family+'_checks']);
  }
  for(const name of ['profile','states','interactions','events','settle','resource_kib','memory_mib','cpu_seconds'])add('native_web_browser_'+name,['native_web_browser_enabled']);
  for(const name of ['pages','requests','depth','kib','seconds','queries','templates','retries','robots','sitemap','soft404','sensitive_checks','redact_identifiers','allow_paths','deny_paths','redact_path_keys','api_get_discovery','api_get_paths','api_operations'])add('native_web_'+name,['native_web_enabled']);
  add('ad_discovery',['advanced_tcp']);
  if(form.elements.advanced_discovery_profile?.value==='sapcontrol')add('advanced_discovery_profile',['advanced_tcp','advanced_extended_checks','advanced_sap_control']);
  return rules;
}
function scanSelectionStatus(form){
  const field=name=>form.elements.namedItem(name);
  const selected=name=>{const input=field(name);if(name==='native_web_sessions'){try{return !!nativeSessionReferences(input?.value).length;}catch{return true;}}return !!input&&(input.type==='checkbox'?input.checked:!!input.value.trim());};
  const rules=scanSelectionRules(form),status=new Map();
  const disable=(name,reason)=>{if(!status.has(name))status.set(name,reason);};
  for(const [name,needs] of rules){
    const input=field(name);if(!input)continue;
    if(!selected(name)){
      const missing=needs.filter(needed=>!selected(needed));
      if(missing.length)disable(name,tr('Enable the required parent options first.'));
    }else{
      // Default-valued input fields do not opt in to their parent feature.
      const configured=!['advanced_udp_ports','advanced_coap_resource','advanced_trace_port','advanced_trace_hops','native_web_pages','native_web_requests','native_web_depth','native_web_kib','native_web_seconds','native_web_queries','native_web_templates','native_web_retries','native_web_redact_identifiers','native_web_api_operations','native_web_reflection_limit','native_web_xss_execution_limit','native_web_stored_xss_limit','native_web_command_limit','native_web_ldap_limit','native_web_xpath_limit','native_web_xxe_limit','native_web_crlf_limit','native_web_redirect_limit',...['profile','states','interactions','events','settle','resource_kib','memory_mib','cpu_seconds'].map(key=>'native_web_browser_'+key)].includes(name);
      if(configured)for(const needed of needs)if(selected(needed))disable(needed,tr('Required by a selected option. Clear that option first.'));
      const missing=needs.filter(needed=>!selected(needed));
      if(missing.length)disable(name,tr('Enable the required parent options first.'));
    }
  }
  if(selected('native_web_sessions'))disable('advanced_udp',tr('Selected sessions require TCP discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_browser_enabled',tr('Browser discovery requires a fresh scan.'));
  if(field('native_web_resume')?.value)disable('native_web_reflection_checks',tr('Query verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_reflection_checks',tr('Query verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_markup_checks',tr('Reflected-markup verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_markup_checks',tr('Reflected-markup verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_sql_checks',tr('SQL error-signature verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_sql_checks',tr('SQL error-signature verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_sql_diff_checks',tr('SQL differential verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_sql_diff_checks',tr('SQL differential verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_sql_timing_checks',tr('SQL timing verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_sql_timing_checks',tr('SQL timing verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_traversal_checks',tr('Traversal verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_traversal_checks',tr('Traversal verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_template_checks',tr('Template verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_template_checks',tr('Template verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_nosql_checks',tr('NoSQL/XML verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_nosql_checks',tr('NoSQL/XML verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_ssrf_checks',tr('SSRF verification requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_ssrf_checks',tr('SSRF verification requires anonymous native discovery. Clear the sessions first.'));
  if(field('native_web_resume')?.value)disable('native_web_xss_execution_checks',tr('XSS execution requires a fresh scan.'));
  if(selected('native_web_sessions'))disable('native_web_xss_execution_checks',tr('XSS execution requires anonymous native discovery. Clear the sessions first.'));
  for(const [family,label] of [['stored_xss','Stored-XSS verification'],['command','Command-signature verification'],['ldap','LDAP verification'],['xpath','XPath verification'],['xxe','XML entity verification'],['crlf','CRLF verification'],['redirect','Open-redirect verification']]){
    if(field('native_web_resume')?.value)disable('native_web_'+family+'_checks',tr(label+' requires a fresh scan.'));
    if(selected('native_web_sessions'))disable('native_web_'+family+'_checks',tr(label+' requires anonymous native discovery. Clear the sessions first.'));
  }
  if(field('native_web_resume')?.value)disable('native_web_authorization_checks',tr('Authorization-expectation verification requires a fresh scan.'));
  if(!selected('native_web_sessions'))disable('native_web_authorization_checks',tr('Authorization-expectation verification requires at least two session references.'));
  if(field('native_web_resume')?.value)disable('native_web_bfla_checks',tr('BFLA verification requires a fresh scan.'));
  if(!selected('native_web_sessions'))disable('native_web_bfla_checks',tr('BFLA verification requires at least two session references.'));
  if(selected('native_web_browser_enabled')&&field('native_web_browser_profile')?.value==='workflow')disable('native_web_browser_enabled',tr('Select Bounded before disabling browser discovery.'));
  if(selected('native_web_browser_enabled')&&Number(field('native_web_kib')?.value)>1024)disable('native_web_browser_enabled',tr('Reduce the body budget to 1024 KiB before disabling browser discovery.'));
  const customPair=['advanced_smb_service_inventory','advanced_smb_registry_inventory','advanced_omp_target_inventory','advanced_metasploit_info_inventory'];
  if(selected('audit_factory_defaults'))for(const name of customPair)disable(name,tr('Turn off factory-default credentials before selecting supplied-account inventory.'));
  if(customPair.some(selected))disable('audit_factory_defaults',tr('Selected inventory requires supplied credentials.'));
  if(selected('advanced_host_liveness'))disable('ad_discovery',tr('Turn off host-liveness filtering before selecting Active Directory assessment.'));
  if(selected('ad_discovery'))disable('advanced_host_liveness',tr('Active Directory assessment requires every scoped IP.'));
  const discovery=['advanced_tcp','advanced_udp','advanced_icmp_ping','advanced_mdns','advanced_upnp','advanced_netbios','advanced_llmnr','advanced_trace_route','advanced_local_neighbor','advanced_arp_discovery','advanced_local_broadcast_discovery'];
  const selectedDiscovery=discovery.filter(selected);
  if(selectedDiscovery.length===1)disable(selectedDiscovery[0],tr('Select another discovery method before disabling the last active method.'));
  if(form.dataset.portProfile==='Default')disable('advanced_tcp',tr('Required by Default. Edit the ports or choose another profile to customize TCP discovery.'));
  for(const name of ['advanced_tcp','advanced_udp']){
    if(!selected(name))continue;
    const other=name==='advanced_tcp'?'advanced_udp':'advanced_tcp';
    if(!selected(other)&&['advanced_intrusive_mutation','advanced_fuzz_checks'].some(selected))disable(name,tr('Required by a selected option. Clear that option first.'));
  }
  return status;
}
function updateScanSelection(form){
  updateNativeBrowserProfile(form);
  if(form.elements.native_web_kib)form.elements.native_web_kib.max=form.elements.native_web_browser_enabled?.checked?'8192':'1024';
  const status=scanSelectionStatus(form);
  for(const input of form.querySelectorAll('[name^="advanced_"],[name="ad_discovery"],[name="audit_enabled"],[name="audit_factory_defaults"],[name^="native_web_"],[name="assessments"]')){
    const reason=status.get(input.name)||'';
    input.disabled=!!reason;input.dataset.scanLock=reason?'true':'';
    input.title=reason;input.setAttribute('aria-disabled',String(!!reason));
    const label=input.closest('label')||form.querySelector('label[for="'+input.id+'"]');
    if(label){
      label.title=reason;label.classList.toggle('scan-option-disabled',!!reason);
      let explanation=label.querySelector('.scan-option-reason');
      if(!explanation){explanation=document.createElement('small');explanation.className='scan-option-reason';label.append(explanation);}
      const show=!!reason&&(input.checked||['ad_discovery','audit_factory_defaults'].includes(input.name));
      explanation.hidden=!show;explanation.textContent=show?reason:'';
    }
  }
  const defaultButton=form.querySelector('[data-preset="Default"]');
  if(defaultButton){defaultButton.disabled=false;defaultButton.title='';}
  const notice=form.querySelector('.scan-selection-status');
  if(notice)notice.textContent=status.size?tr('Unavailable options show their requirements in the label or tooltip. Selected dependencies remain active.'):'';
  updateNativeSessionControls(form);
}
function scanFormData(form){
  const fields=new FormData(form);
  // Native FormData omits disabled inputs, including checked prerequisites.
  const rules=scanSelectionRules(form);
  for(const input of form.querySelectorAll('[data-scan-lock="true"]')){
    const prerequisites=rules.get(input.name)||[];
    const ready=prerequisites.every(name=>{const parent=form.elements.namedItem(name);return parent&&(parent.type==='checkbox'?parent.checked:!!parent.value.trim());});
    if(input.disabled&&ready&&(input.type==='checkbox'?input.checked:!!input.value.trim()))fields.set(input.name,input.value||'on');
  }
  return fields;
}
function initializeScanSelection(form){
  const section=form.querySelector('.advanced-options');if(!section)return;
  const required=document.createElement('section');required.className='mandatory-service-detection notice';
  required.innerHTML=`<div><strong>${tr('Mandatory service detection')}</strong><p>${tr('HTTP, HTTPS, RDP and VNC identification always runs on selected, reachable TCP endpoints, including nonstandard ports. It cannot be disabled. Scope, exclusions and network policy still apply.')}</p><div class="advanced-checks">${['HTTP','HTTPS','RDP','VNC'].map(protocol=>`<label class="check" title="${tr('Always enabled')}"><input type="checkbox" checked disabled data-mandatory-detection="${protocol}" aria-label="${protocol}">${protocol} · ${tr('Always enabled')}</label>`).join('')}</div></div>`;
  section.before(required);
  const notice=document.createElement('p');notice.className='scan-selection-status muted';notice.setAttribute('role','status');section.prepend(notice);
  form.addEventListener('input',event=>{
    if(['ports','advanced_udp_ports'].includes(event.target.name)){delete form.dataset.portProfile;updateScanProfileDescription(form);}
    updateScanSelection(form);
  });
  form.addEventListener('change',event=>{
    if(event.target.name==='advanced_discovery_profile'&&event.target.value==='sapcontrol')form.elements.advanced_sap_control.checked=true;
    updateScanSelection(form);
  });
  const active=form.querySelector('.preset.active')?.dataset.preset;
  if(active)applyScanPortProfile(active);else updateScanSelection(form);
}
function nativeWebScanOptions(fields){
  const enabled=fields.has('native_web_enabled'),lines=name=>String(fields.get('native_web_'+name)||'').split(/\r?\n/).map(value=>value.trim()).filter(Boolean);
  const sessions=nativeSessionReferences(fields.get('native_web_sessions'));
  const resume=enabled&&fields.get('native_web_resume')?JSON.parse(fields.get('native_web_resume')):null;
  const reflection_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_reflection_checks');
  const markup_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_markup_checks');
  const sql_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_sql_checks');
  const sql_diff_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_sql_diff_checks');
  const sql_timing_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_sql_timing_checks');
  const traversal_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_traversal_checks');
  const template_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_template_checks');
  const nosql_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_nosql_checks');
  const ssrf_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_ssrf_checks');
  const xss_execution_checks=enabled&&!sessions.length&&!resume&&fields.has('native_web_xss_execution_checks');
  const anonymous=enabled&&!sessions.length&&!resume;
  const stored_xss_checks=anonymous&&fields.has('native_web_stored_xss_checks');
  const command_checks=anonymous&&fields.has('native_web_command_checks');
  const ldap_checks=anonymous&&fields.has('native_web_ldap_checks');
  const xpath_checks=anonymous&&fields.has('native_web_xpath_checks');
  const xxe_checks=anonymous&&fields.has('native_web_xxe_checks');
  const crlf_checks=anonymous&&fields.has('native_web_crlf_checks');
  const redirect_checks=anonymous&&fields.has('native_web_redirect_checks');
  const jsonList=name=>{try{const value=JSON.parse(fields.get('native_web_'+name)||'[]');return Array.isArray(value)?value:[];}catch{return [];}};
  const authorization_checks=enabled&&sessions.length>=2&&!resume&&fields.has('native_web_authorization_checks');
  const bfla_checks=enabled&&sessions.length>=2&&!resume&&fields.has('native_web_bfla_checks');
  let bfla_expectations=[];try{bfla_expectations=JSON.parse(fields.get('native_web_bfla_expectations')||'[]');}catch{bfla_expectations=[];}
  let authorization_expectations=[];try{authorization_expectations=JSON.parse(fields.get('native_web_authorization_expectations')||'[]');}catch{authorization_expectations=[];}
  const result={enabled,full_site:enabled&&!resume,max_pages:Number(fields.get('native_web_pages')||8),max_requests:Number(fields.get('native_web_requests')||12),max_depth:Number(fields.get('native_web_depth')||2),max_bytes:Number(fields.get('native_web_kib')||256)*1024,max_seconds:Number(fields.get('native_web_seconds')||10),discover_robots:fields.has('native_web_robots'),discover_sitemap:fields.has('native_web_sitemap'),soft404_checks:fields.has('native_web_soft404'),sensitive_checks:enabled&&fields.has('native_web_sensitive_checks'),allow_paths:lines('allow_paths'),deny_paths:lines('deny_paths'),redact_path_keys:lines('redact_path_keys'),redact_identifiers:!enabled||fields.has('native_web_redact_identifiers'),max_query_variants:Number(fields.get('native_web_queries')||0),max_template_variants:Number(fields.get('native_web_templates')||4),max_retries:Number(fields.get('native_web_retries')||0),resume,api_catalogs:JSON.parse(fields.get('native_web_api_catalogs')||'[]'),api_get_discovery:fields.has('native_web_api_get_discovery'),api_get_paths:lines('api_get_paths'),max_api_operations:Number(fields.get('native_web_api_operations')||64),reflection_checks,max_reflection_checks:Number(fields.get('native_web_reflection_limit')||2),markup_checks,max_markup_checks:Number(fields.get('native_web_markup_limit')||2),sql_checks,max_sql_checks:Number(fields.get('native_web_sql_limit')||2),sql_diff_checks,max_sql_diff_checks:Number(fields.get('native_web_sql_diff_limit')||2),sql_timing_checks,max_sql_timing_checks:Number(fields.get('native_web_sql_timing_limit')||2),traversal_checks,max_traversal_checks:Number(fields.get('native_web_traversal_limit')||2),template_checks,max_template_checks:Number(fields.get('native_web_template_limit')||2),nosql_checks,max_nosql_checks:Number(fields.get('native_web_nosql_limit')||2),ssrf_checks,max_ssrf_checks:Number(fields.get('native_web_ssrf_limit')||2),xss_execution_checks,max_xss_execution_checks:Number(fields.get('native_web_xss_execution_limit')||2),authorization_checks,max_authorization_checks:Number(fields.get('native_web_authorization_limit')||2),authorization_expectations,bfla_checks,max_bfla_checks:Number(fields.get('native_web_bfla_limit')||2),bfla_expectations,stored_xss_checks,max_stored_xss_checks:Number(fields.get('native_web_stored_xss_limit')||1),stored_xss_fixtures:jsonList('stored_xss_fixtures'),command_checks,max_command_checks:Number(fields.get('native_web_command_limit')||2),ldap_checks,max_ldap_checks:Number(fields.get('native_web_ldap_limit')||2),xpath_checks,max_xpath_checks:Number(fields.get('native_web_xpath_limit')||2),xxe_checks,max_xxe_checks:Number(fields.get('native_web_xxe_limit')||1),xxe_fixtures:jsonList('xxe_fixtures'),crlf_checks,max_crlf_checks:Number(fields.get('native_web_crlf_limit')||2),redirect_checks,max_redirect_checks:Number(fields.get('native_web_redirect_limit')||2),browser:nativeBrowserOptions(fields)};
  if(enabled && lines('reviewed_build_sha256').length)result.reviewed_build_sha256=lines('reviewed_build_sha256');
  if(enabled && fields.get('native_web_field_policies')?.trim())result.field_policies=JSON.parse(fields.get('native_web_field_policies'));
  if(sessions.length){if(String(fields.get('native_session_workspace')||'')!==currentWorkspaceId())throw new Error(tr('The workspace changed. Reopen this scan form.'));result.sessions=sessions;}
  return result;
}
function initializeNativeWebScanner(form){
  const assessments=form.querySelector('[name=assessments]');if(!assessments)return;
  const panel=document.createElement('section');panel.className='native-web-options notice';
  panel.innerHTML=`<div><label class="checkbox-label"><input type="checkbox" name="native_web_enabled"><span><strong>${tr('Cumo native web scanner')}</strong><small>${tr('Independent of Nuclei. Bounded same-origin discovery and passive checks, with optional isolated browser execution. Explicit live sessions support scoped GET discovery; discovered forms and injection verification are not executed.')}</small></span></label><div class="field-row">${[['pages','Maximum pages',8,1,32],['requests','Maximum requests',12,1,64],['depth','Maximum depth',2,0,4],['kib','Body budget (KiB)',256,32,1024],['seconds','Time budget (seconds)',10,1,30],['queries','Query variants per parameter set',0,0,8],['templates','Paths per endpoint template',4,1,16],['retries','Retries for transient HTTP status',0,0,2],['reflection_limit','Maximum query verification insertion points',2,1,8],['markup_limit','Maximum reflected-markup insertion points',2,1,4],['sql_limit','Maximum SQL error-signature insertion points',2,1,4],['sql_diff_limit','Maximum SQL differential insertion points',2,1,4],['sql_timing_limit','Maximum SQL timing insertion points',2,1,4],['traversal_limit','Maximum traversal insertion points',2,1,4],['template_limit','Maximum template-evaluation insertion points',2,1,4],['nosql_limit','Maximum NoSQL/XML insertion points',2,1,4],['ssrf_limit','Maximum SSRF insertion points',2,1,4],['xss_execution_limit','Maximum XSS execution insertion points',2,1,4],['authorization_limit','Maximum authorization-expectation checks',2,1,8],['bfla_limit','Maximum BFLA endpoint expectations',2,1,8],['stored_xss_limit','Maximum stored-XSS fixtures',1,1,4],['command_limit','Maximum command-signature insertion points',2,1,4],['ldap_limit','Maximum LDAP insertion points',2,1,4],['xpath_limit','Maximum XPath insertion points',2,1,4],['xxe_limit','Maximum XML entity fixtures',1,1,4],['crlf_limit','Maximum CRLF insertion points',2,1,4]].map(([key,label,value,min,max])=>`<div class="field"><label>${tr(label)}<input type="number" name="native_web_${key}" min="${min}" max="${max}" value="${value}"></label></div>`).join('')}</div><details><summary>${tr('Discovery and path policy')}</summary>${[['robots','Read origin-root robots.txt and respect its rules',false],['sitemap','Read origin-root sitemap.xml and same-origin indexes',false],['soft404','Compare two missing-path controls for catch-all responses',false],['sensitive_checks','Probe bounded backup, configuration, database, log, VCS and directory candidates (GET only; path redirects are not followed; evidence is redacted)',false],['redact_identifiers','Mask path identifiers in stored evidence',true],['reflection_checks','Compare benign baseline/control/test query markers (unconfirmed only)',false],['markup_checks','Verify reflected HTML element markup only (never script execution)',false],['sql_checks','Verify stable SQL error-signature reflection (never injection proof)',false],['sql_diff_checks','Verify repeatable boolean SQL differentials (never data extraction)',false],['sql_timing_checks','Verify repeatable SQL timing differentials (opt-in, never proof alone)',false],['traversal_checks','Verify stable sensitive-file signature after traversal-shaped values (never file-access proof)',false],['template_checks','Verify evaluated template expression reflection (never injection proof)',false],['nosql_checks','Verify stable NoSQL/XML error-signature reflection (never injection proof)',false],['ssrf_checks','Verify stable metadata-endpoint fingerprint after host-shaped values (never SSRF proof; no external request)',false],['xss_execution_checks','Verify script execution in an isolated browser with inert markers (never data extraction)',false],['authorization_checks','Verify declared role/object authorization expectations (never data-access proof)',false],['bfla_checks','Verify declared BFLA endpoint/method expectations over GET (never access proof)',false],['stored_xss_checks','Verify stored script execution behind an operator-declared write/read fixture (never data extraction)',false],['command_checks','Verify stable command-engine output signature (never injection proof)',false],['ldap_checks','Verify stable LDAP directory-filter signature (never injection proof)',false],['xpath_checks','Verify stable XPath signature (never injection proof)',false],['xxe_checks','Verify local XML entity expansion behind an explicit fixture (no external entity or network)',false],['crlf_checks','Verify CRLF-injected response headers (never exploitation proof)',false]].map(([key,label,checked])=>`<label class="checkbox-label"><input type="checkbox" name="native_web_${key}" ${checked?'checked':''}><span>${tr(label)}</span></label>`).join('')}<p class="muted">${tr('Metadata options explicitly permit origin-root metadata requests. Application links still obey the selected URL subtree and path rules. Query values are never stored; query discovery is off at zero. Forms and action-like URLs are not submitted.')}</p>${[['allow_paths','Allowed path prefixes (one per line; empty allows all)'],['deny_paths','Excluded path prefixes (one per line; exclusions win)'],['redact_path_keys','Additional sensitive path keys (one per line)']].map(([key,label])=>`<div class="field"><label>${tr(label)}<textarea name="native_web_${key}" rows="2" maxlength="4096" spellcheck="false"></textarea></label></div>`).join('')}<div class="field"><label>${tr('Authorization expectations (JSON array)')}<textarea name="native_web_authorization_expectations" rows="3" maxlength="16384" spellcheck="false" placeholder='[{"path":"/app/object","denied_roles":["user"],"contains":"object-id"},{"path":"/app/invoice/42","denied_roles":["user"],"objects":[{"object_id":"invoice-42","owner_role":"admin","markers":{"admin":"invoice-42-owner","user":"invoice-42-user"}}]}]'></textarea></label></div><p class="muted">${tr('Each expectation names one retained GET path, either allowed_roles or denied_roles (exactly one list), and an optional contains success marker. Optional objects declare a stable operator object_id label, the owner_role and one unique marker per probed role (at most 8). The owner request must prove the object first and a non-owner body must carry its own marker and differ from the anonymous and login/error baselines; response similarity is never evidence. Nothing is inferred and no object id is guessed. No POST or mutation is sent. A confirmed expectation violation does not prove data access, privilege escalation or BOLA/IDOR.')}</p><div class="field"><label>${tr('BFLA endpoint expectations (JSON array)')}<textarea name="native_web_bfla_expectations" rows="3" maxlength="8192" spellcheck="false" placeholder='[{"path":"/app/admin","allowed_roles":["admin"],"denied_role":"user","method":{"method":"get"},"markers":{"admin":"admin-only-marker","user":"user-marker"}}]'></textarea></label></div><p class="muted">${tr('Each BFLA expectation names one retained GET path, one or two allowed roles, one denied role and one unique marker per role. A violation is confirmed only when an allowed role proved the endpoint with its own marker and the denied role received a complete 200 carrying its own marker with a body different from the anonymous and login/error baselines. POST expectations are rejected in this increment because a mutation-capable scanner transport is not wired. Response similarity is never evidence; a confirmed violation does not prove data access or privilege escalation.')}</p><div class="field"><label>${tr('Stored-XSS write/read fixtures (JSON array)')}<textarea name="native_web_stored_xss_fixtures" rows="3" maxlength="16384" spellcheck="false" placeholder='[{"read_path":"/comments","permit":{"path":"/comments","encoding":"form","fields":{"body":null}},"payload_field":"body","disposable":false,"restoration":[{"method":"post","path":"/comments","body":{"encoding":"form","fields":{"body":"restored"}}}]}]'></textarea></label></div><div class="field"><label>${tr('XML endpoint fixtures (JSON array)')}<textarea name="native_web_xxe_fixtures" rows="2" maxlength="8192" spellcheck="false" placeholder='[{"path":"/import","part":"xml","filename":"cumo.xml"}]'></textarea></label></div><p class="muted">${tr('Stored-XSS and XML entity checks are disabled by default and require an operator-declared fixture. Stored checks write one inert marker payload through an approved one-use permit, read it back, execute it only in the isolated browser and require a successful restoration or a disposable declaration. XML checks send one local-entity document as a single multipart text/xml part; no external entity, network request or file path is sent. Neither family proves data access or exploitation.')}</p></details><input type="hidden" name="native_web_resume" value=""><p class="muted native-web-resume-notice"></p></div>`;
  panel.insertAdjacentHTML('beforeend', `<div class="field"><label>${tr('Personal JSON field policies')}<textarea name="native_web_field_policies" rows="2" maxlength="8192" spellcheck="false" placeholder='[{"path":"/api/account","pointer":"/taxId","digits":10,"allowed_roles":["finance"]}]'></textarea></label><small>${tr('For authenticated GET responses, declare the exact path, digits (length) or uuid (true), and roles allowed to receive the full value.')}</small></div>`);
  panel.insertAdjacentHTML('beforeend', `<div class="field"><label>${tr('Reviewed build digests')}<textarea name="native_web_reviewed_build_sha256" rows="2" spellcheck="false"></textarea></label><small>${tr('One SHA-256 per line from cumo --review-build-artifact FILE.')}</small></div>`);
  assessments.closest('.field').after(panel);
  initializeNativeApiContracts(form,panel);
  initializeNativeBrowser(form,panel);
  initializeNativeSessions(form,panel);
}
function nativeBrowserOptions(fields){const value=(key,fallback)=>Number(fields.get('native_web_browser_'+key)||fallback);return {...(fields.get('native_web_browser_profile')==='workflow'?{profile:'workflow'}:{}),enabled:fields.has('native_web_browser_enabled'),max_states:value('states',4),max_interactions:value('interactions',4),max_events:value('events',128),settle_ms:value('settle',300),max_resource_bytes:value('resource_kib',256)*1024,max_memory_mib:value('memory_mib',1536),max_cpu_seconds:value('cpu_seconds',10)};}
function initializeNativeBrowser(form,panel){
 const options=document.createElement('details');options.className='native-browser-options';
 options.innerHTML=`<summary>${tr('Isolated browser discovery')}</summary><label class="checkbox-label"><input type="checkbox" name="native_web_browser_enabled"><span>${tr('Execute application JavaScript in an isolated browser')}</span></label><p class="muted">${tr('Explores bounded client states and link/button interactions through scoped GET requests. Select live sessions for authenticated contexts. Browser-added credentials and non-GET requests are blocked. Chromium and supported Linux isolation are required.')}</p><label class="field"><span>${tr('Browser execution profile')}</span><select name="native_web_browser_profile"><option value="bounded">${tr('Bounded')}</option><option value="workflow">${tr('Workflow')}</option></select></label><p class="muted native-browser-profile-note"></p><div class="field-row">${[['states','Maximum browser states',4,1,8],['interactions','Maximum browser interactions',4,0,16],['events','Maximum browser events',128,16,256],['settle','Browser quiet interval (ms)',300,100,1500],['resource_kib','Maximum browser resource (KiB)',256,32,2048],['memory_mib','Browser memory threshold (MiB)',1536,256,2048],['cpu_seconds','Browser CPU budget (seconds)',10,1,20]].map(([key,label,value,min,max])=>`<div class="field"><label>${tr(label)}<input type="number" name="native_web_browser_${key}" value="${value}" min="${min}" max="${max}"></label></div>`).join('')}</div><p class="muted">${tr('Browser responses share the page/request/time limits and total body budget. Browser mode allows up to 8192 KiB total. Increase body and per-resource budgets for large application bundles. DOM, cookie and form values are not retained. Fresh scans are required; browser states cannot use static continuation checkpoints.')}</p>`;
 panel.append(options);
}
function updateNativeBrowserProfile(form){
 const select=form.elements.native_web_browser_profile;if(!select)return;
 const workflow=select.value==='workflow';
 for(const [name,max] of [['native_web_browser_states',workflow?32:8],['native_web_browser_interactions',workflow?32:16],['native_web_requests',workflow&&form.elements.native_web_browser_enabled.checked?256:64]])if(form.elements[name])form.elements[name].max=String(max);
 const incompatible=Number(form.elements.native_web_browser_states.value)>8||Number(form.elements.native_web_browser_interactions.value)>16||Number(form.elements.native_web_requests.value)>64;
 const bounded=select.querySelector('[value="bounded"]');bounded.disabled=incompatible;bounded.title=incompatible?tr('Reduce states, interactions and requests to the Bounded limits first.'):'';
 const note=form.querySelector('.native-browser-profile-note');if(note)note.textContent=tr(workflow?'Workflow permits 32 states, 32 interactions and 256 requests. Enter budgets explicitly; time, CPU, body and page limits remain shared.':'Bounded permits 8 states, 16 interactions and 64 requests. Profile selection preserves entered budgets.');
}
function nativeBrowserReview(config){return `<p>${tr('Isolated browser discovery')}: ${tr(config.enabled?'enabled':'disabled')}${config.enabled?' · '+tr(config.profile==='workflow'?'Workflow':'Bounded')+' · '+config.max_states+' '+tr('Maximum browser states')+' · '+config.max_interactions+' '+tr('Maximum browser interactions')+' · '+config.max_resource_bytes/1024+' KiB · '+config.max_memory_mib+' MiB · '+config.max_cpu_seconds+' CPU s':''}</p>`;}
function nativeBrowserJourney(journey){
 if(!journey)return '';
 const outcomes={complete:'Complete',failed:'Failed',unassessed:'Not assessed',refreshed:'Session refreshed',matched:'Checkpoint matched',not_assessed:'Not assessed'};
 const reasons={condition_matched:'URL and DOM condition matched',condition_mismatch:'Expected URL or DOM condition did not match',action_rejected:'Action target was missing, ambiguous, hidden or unsupported',state_unavailable:'A complete live DOM state was unavailable',policy_excluded:'Excluded by discovery policy',budget:'Shared allowance prevented this step',interrupted:'Execution ended before checkpoint verification',session_changed:'Session refreshed; previous context stopped'};
 return `<details class="native-browser-journey"><summary>${tr('Explicit browser journey')} · ${Number(journey.steps)} ${tr('Browser journey steps')}</summary><p class="muted">${tr('Checkpoints match URL and visible DOM conditions; they do not confirm a vulnerability or server-side workflow state.')}</p>${(journey.runs||[]).map(run=>`<section class="native-browser-journey-run"><h4>${tr('Session generation')} ${Number(run.generation)} · ${esc(tr(outcomes[run.outcome]||run.outcome))}</h4><ol>${(run.checkpoints||[]).map(point=>`<li>${Number(point.step)===0?tr('Initial checkpoint'):tr('Step')+' '+Number(point.step)} · ${esc(tr(outcomes[point.outcome]||point.outcome))}${point.state?' · '+tr('Browser state')+' '+Number(point.state):''}<p class="muted">${esc(tr(reasons[point.reason]||point.reason))}</p></li>`).join('')}</ol></section>`).join('')}</details>`;
}
function nativeBrowserContexts(report){
 if(!report.contexts?.length)return '';
 return `<details class="native-browser-contexts"><summary>${tr('Browser session contexts')} · ${report.contexts.length}</summary><p class="muted">${tr('Each refreshed session uses a fresh browser context. Earlier states keep their generation; counters share the same run allowance.')}</p>${report.contexts.map(context=>`<section class="native-browser-context"><h4>${tr('Session generation')} ${Number(context.generation)} · ${esc(tr({observed:'Observed',refreshed:'Session refreshed',limited:'Limited',cancelled:'Cancelled',unassessed:'Not assessed'}[context.outcome]||context.outcome))}</h4><p>${tr('Browser states')}: ${context.state_count?Number(context.first_state)+'–'+(Number(context.first_state)+Number(context.state_count)-1):tr('No state collected')} · ${tr('Browser interactions')}: ${Number(context.interactions)} · CPU ${Number(context.cpu_ms)} ms · ${tr('Peak aggregate browser RSS')}: ${Number(context.peak_memory_mib)} MiB</p></section>`).join('')}</details>`;
}
function nativeBrowserPanel(report){
 if(!report)return '';
 const counter=value=>value!=null&&Number.isFinite(Number(value))?Number(value):'—';
 return `${report.event_preview_total?`<p class="notice">${tr('Browser event preview')}: ${report.events.length} / ${report.event_preview_total}. ${tr('Download the evidence export for the full ledger.')}</p>`:''}<details class="native-browser-report"><summary>${tr('Browser state and network coverage')} · ${esc(tr(report.status))}</summary><p>${tr(report.profile==='workflow'?'Workflow':'Bounded')} · ${counter(report.requests)} ${tr('requests')} · ${counter(report.bytes)} bytes · ${counter(report.interactions)} ${tr('Browser interactions')} · ${tr('Peak aggregate browser RSS')}: ${counter(report.peak_memory_mib)} MiB · CPU ${counter(report.cpu_ms)} ms · ${tr('Omitted browser events')}: ${counter(report.omitted_events)}</p>${(report.limitations||[]).map(reason=>`<p class="muted">${esc(reason)}</p>`).join('')}<p class="muted">${tr('Browser states and advertisements do not prove vulnerability or complete coverage. GET caches belong to one discovery context and generation. Authenticated reuse requires live identity checks. Raw DOM, session and input values are omitted.')}</p>${nativeBrowserContexts(report)}${nativeBrowserJourney(report.journey)}${(report.states||[]).map(state=>`<details class="native-browser-state"><summary>${Number(state.sequence)} · <span class="mono">${esc(state.path||tr('Not assessed'))}${state.client_route?' #'+esc(state.client_route):''}</span> · ${esc(nativeBrowserSource(state.source))} · ${esc(nativeBrowserOutcome(state.outcome))}</summary>${state.session_generation?`<p>${tr('Session generation')}: ${Number(state.session_generation)}</p>`:''}<p>${tr('URL parameter names')}: ${esc((state.query_names||[]).join(', ')||tr('None'))}</p><p>${tr('Client route parameter names')}: ${esc((state.client_query_names||[]).join(', ')||tr('None'))}</p><p>${tr('DOM state hash')}: <span class="mono">${esc(state.dom_hash||tr('Not assessed'))}</span></p>${(report.events||[]).filter(event=>event.state===state.sequence).map(event=>`<details class="native-browser-event"><summary>${esc(nativeBrowserSource(event.source))} · ${esc(event.method)} <span class="mono">${esc(event.path||tr('Outside or unsupported scope'))}</span>${event.status_code?' · HTTP '+Number(event.status_code):''} · ${esc(nativeBrowserOutcome(event.outcome))}</summary>${event.session_generation?`<p>${tr('Session generation')}: ${Number(event.session_generation)}</p>`:''}<p>${esc(nativeBrowserReason(event.reason))}</p><p>${tr('Browser resource type')}: ${esc(event.resource_type)}</p><p>${tr('URL parameter names')}: ${esc((event.query_names||[]).join(', ')||tr('None'))} · ${tr('Network request sent')}: ${tr(event.requested?'enabled':'disabled')}</p></details>`).join('')}</details>`).join('')}</details>`;
}
const NATIVE_BROWSER_SOURCES={navigation:'Navigation',interaction:'Interaction',document:'Document',script:'Script',stylesheet:'Stylesheet',fetch:'Fetch',fetch_xhr:'Fetch / XHR',xhr:'XHR',frame:'Frame',worker:'Worker',history:'History route',websocket:'WebSocket attempt',websocket_advertised:'WebSocket advertisement',service_worker:'Service worker registration',dom_link:'DOM link',shadow_link:'Shadow DOM link',form:'Form',shadow_form:'Shadow DOM form',resource:'Resource'};
function nativeBrowserSource(source){return tr(NATIVE_BROWSER_SOURCES[source]||source);}
function nativeBrowserOutcome(outcome){return tr({response_observed:'Response observed',cache_replay:'Cached response',blocked:'Blocked',not_assessed:'Not assessed',advertised:'Advertised',observed:'Observed',partial:'Partial',duplicate:'Duplicate'}[outcome]||outcome);}
Object.assign(trText,{'Navigation':'Gezinme','Interaction':'Etkileşim','Document':'Belge','Script':'Betik','Stylesheet':'Stil dosyası','Frame':'Çerçeve','Worker':'Worker','History route':'History rotası','WebSocket attempt':'WebSocket girişimi','WebSocket advertisement':'WebSocket bildirimi','Service worker registration':'Service worker kaydı','DOM link':'DOM bağlantısı','Shadow DOM link':'Shadow DOM bağlantısı','Form':'Form','Shadow DOM form':'Shadow DOM formu','Resource':'Kaynak','Cached response':'Önbellekteki yanıt','Blocked':'Engellendi','Advertised':'Bildirildi','Observed':'Gözlemlendi','Partial':'Kısmi','Duplicate':'Yinelenen'});
const NATIVE_BROWSER_REASONS={response_only:'HTTP response observed; application behavior remains unverified',cache_replay:'Response replayed in its discovery context',session_unavailable:'Live session identity or scope unavailable',session_generation_changed:'Session refreshed; previous context stopped',scope_excluded:'Excluded by origin or path scope',policy_excluded:'Excluded by discovery policy',robots_excluded:'Excluded by robots policy',method_excluded:'Non-GET method blocked',resource_excluded:'Resource type not selected for discovery',request_budget:'Request, response or body budget reached',event_budget:'Browser event budget reached',transport_failed:'HTTP framing, connectivity or resource limit failed',encoded_body:'Encoded body was not decoded or executed',ambiguous_headers:'Ambiguous response headers prevented browser execution',retry_scheduled:'Transient HTTP response retained before a bounded retry',throttled:'Origin throttled; further requests deferred',advertisement_only:'Advertisement only; protocol behavior not assessed',unsupported_url:'Unsupported URL',depth_limit:'Navigation depth limit reached',duplicate:'Duplicate candidate'};
function nativeBrowserReason(reason){return tr(NATIVE_BROWSER_REASONS[reason]||reason);}
Object.assign(trText,{
 'Independent of Nuclei. Bounded same-origin discovery and passive checks, with optional isolated browser execution. Forms and injection verification are not executed. Explicit live sessions can be used for static GET discovery.':'Nuclei’den bağımsız, aynı kaynakta sınırlı keşif ve pasif denetimler; isteğe bağlı izole tarayıcı desteği. Formlar gönderilmez; enjeksiyon doğrulaması çalıştırılmaz. Statik GET keşfinde açıkça seçilen canlı oturumlar kullanılabilir.',
 'Isolated browser discovery':'İzole tarayıcı keşfi','Execute application JavaScript in an isolated browser':'Uygulama JavaScript kodunu izole tarayıcıda çalıştır','Explores limited client states and link/button interactions. Only scoped anonymous GET requests are collected; session headers and non-GET requests are blocked. Chromium and supported Linux isolation are required. Unavailable isolation remains unassessed.':'Sınırlı istemci durumlarını ve bağlantı/düğme etkileşimlerini keşfeder. Yalnızca kapsam içindeki anonim GET istekleri toplanır; oturum başlıkları ve GET dışı istekler engellenir. Chromium ve desteklenen Linux izolasyonu gerekir. İzolasyon yoksa değerlendirme yapılmaz.',
 'Maximum browser states':'Azami tarayıcı durumu','Maximum browser interactions':'Azami tarayıcı etkileşimi','Maximum browser events':'Azami tarayıcı olayı','Browser quiet interval (ms)':'Tarayıcı sakinleşme aralığı (ms)','Maximum browser resource (KiB)':'Azami tarayıcı kaynağı (KiB)','Browser memory threshold (MiB)':'Tarayıcı bellek eşiği (MiB)','Browser CPU budget (seconds)':'Tarayıcı CPU bütçesi (saniye)',
 'Browser responses share the page/request/time limits and total body budget. Browser mode allows up to 8192 KiB total. Increase body and per-resource budgets for large application bundles. DOM, cookie and form values are not retained. Fresh scans are required; browser states cannot use static continuation checkpoints.':'Tarayıcı yanıtları sayfa/istek/süre sınırlarını ve toplam veri bütçesini paylaşır. Tarayıcı modunda toplam üst sınır 8192 KiB’dir. Büyük uygulama paketleri için toplam ve kaynak bütçelerini artırın. DOM, çerez ve form değerleri saklanmaz. Yeni tarama gerekir; tarayıcı durumları statik devam kayıtlarını kullanamaz.',
 'Browser discovery requires a fresh scan.':'Tarayıcı keşfi için yeni tarama gerekir.','Reduce the body budget to 1024 KiB before disabling browser discovery.':'Tarayıcı keşfini kapatmadan önce veri bütçesini 1024 KiB veya altına indirin.',
 'Browser state and network coverage':'Tarayıcı durum ve ağ kapsamı','Browser interactions':'Tarayıcı etkileşimi','Peak aggregate browser RSS':'En yüksek toplam tarayıcı RSS','Omitted browser events':'Kaydedilmeyen tarayıcı olayları','Browser states and advertisements do not prove vulnerability or complete application coverage. Replayed GETs use only this run’s anonymous response cache. Raw DOM, session and input values are omitted.':'Tarayıcı durumları ve bildirimler zafiyeti veya tam uygulama kapsamını kanıtlamaz. GET tekrarları yalnızca bu taramanın anonim yanıt önbelleğini kullanır. Ham DOM, oturum ve girdi değerleri saklanmaz.','Browser resource type':'Tarayıcı kaynak türü','URL parameter names':'URL parametre adları','Client route parameter names':'İstemci rotası parametre adları','DOM state hash':'DOM durum özeti','Outside or unsupported scope':'Kapsam dışı veya desteklenmiyor','Network request sent':'Ağ isteği gönderildi',
 'HTTP response observed; application behavior remains unverified':'HTTP yanıtı gözlemlendi; uygulama davranışı doğrulanmadı','Anonymous response replayed within this run':'Anonim yanıt bu taramada tekrar kullanıldı','Excluded by origin or path scope':'Kaynak veya yol kapsamı engelledi','Excluded by discovery policy':'Keşif politikası engelledi','Non-GET method blocked':'GET dışındaki yöntem engellendi','Resource type not selected for discovery':'Kaynak türü keşif için seçilmedi','Request, response or body budget reached':'İstek, yanıt veya veri bütçesine ulaşıldı','Browser event budget reached':'Tarayıcı olay bütçesine ulaşıldı','HTTP framing, connectivity or resource limit failed':'HTTP çerçevesi, bağlantı veya kaynak sınırı hatası','Encoded body was not decoded or executed':'Kodlanmış gövde çözülmedi veya çalıştırılmadı','Ambiguous response headers prevented browser execution':'Belirsiz yanıt başlıkları tarayıcıda çalıştırmayı engelledi','Transient HTTP response retained before a bounded retry':'Sınırlı tekrardan önce geçici HTTP yanıtı kaydedildi','Origin throttled; further requests deferred':'Kaynak istekleri sınırladı; sonraki istekler ertelendi','Advertisement only; protocol behavior not assessed':'Yalnızca bildirim; protokol davranışı değerlendirilmedi','Unsupported URL':'Desteklenmeyen URL','Navigation depth limit reached':'Gezinme derinliği sınırına ulaşıldı'
});
function nativeApiSettingsReview(config){return `<p>${tr('API operation inventory')}: ${config.api_catalogs.length} ${tr('Applied contracts')} · ${config.max_api_operations} ${tr('Maximum API operations')} · ${tr('Discover eligible OpenAPI GET operations')}: ${tr(config.api_get_discovery?'enabled':'disabled')}</p>${config.api_get_paths.length?`<p>${tr('Concrete GET paths for templates')}</p><pre>${esc(config.api_get_paths.join('\n'))}</pre>`:''}`;}
function nativeApiCatalogInventory(catalog){return {documents:[{path:catalog.source_path,dialect:catalog.dialect,operations:catalog.operations.length,blocked_refs:catalog.blocked_refs,omitted:catalog.omitted,notes:catalog.notes}],operations:catalog.operations.map(declaration=>({declaration,sources:[catalog.source_path],state:'not_assessed',reason:'inventory_only'})),omitted:0};}
function nativeApiCatalogPanel(catalog){return nativeApiInventoryPanel(nativeApiCatalogInventory(catalog));}
function nativeApiRoleInventory(report){
  if(!report.api_catalog)return '';
  const inventory=nativeApiCatalogInventory(report.api_catalog);
  for(const row of inventory.operations){
    if(row.declaration.method!=='GET'||row.declaration.server_kind!=='relative')continue;
    const observed=(report.checks||[]).find(check=>check.path===row.declaration.path&&Number.isInteger(check.status_code));
    if(observed){row.state='response_observed';row.reason='response_only';row.status_code=observed.status_code;}
  }
  return nativeApiInventoryPanel(inventory);
}
function nativeApiInventoryPanel(inventory){
  if(!inventory?.documents?.length&&!inventory?.operations?.length)return '';
  return `<details class="native-api-inventory"><summary>${tr('API operation inventory')} · ${inventory.operations?.length||0}</summary><p class="muted">${tr('Declarations and HTTP responses do not verify authorization or vulnerabilities. Only explicitly enabled, scoped eligible GET discovery can add requests. Other protocol operations are not executed.')}</p>${(inventory.documents||[]).map(document=>`<details><summary>${esc(document.dialect)} · <span class="mono">${esc(document.path)}</span></summary><p>${Number(document.operations)} ${tr('Declared operations')} · ${Number(document.blocked_refs)} ${tr('Unresolved references')} · ${Number(document.omitted)} ${tr('Omitted declarations')}</p>${(document.notes||[]).map(note=>`<p class="muted">${esc(note)}</p>`).join('')}</details>`).join('')}${Number(inventory.omitted||0)?`<p>${tr('Omitted declarations')}: ${Number(inventory.omitted)}</p>`:''}${(inventory.operations||[]).map(row=>{const operation=row.declaration;return `<details class="native-api-operation"><summary><span class="mono">${esc(operation.protocol)} · ${esc(operation.method)} ${esc(operation.path)} ${esc(operation.name)}</span> · ${esc(tr({not_assessed:'Not assessed',response_observed:'Response observed',queued:'Queued'}[row.state]||row.state))}${row.status_code?' · HTTP '+Number(row.status_code):''}</summary><p>${tr('Assessment reason')}: ${esc(nativeApiReason(row.reason))}</p><p>${tr('Declared security')}: ${esc(operation.security)} · ${tr('Complete definition')}: ${tr(operation.complete?'enabled':'disabled')}</p><p>${tr('Contract sources')}: ${esc((row.sources||[]).join(', '))}</p>${(row.bindings||[]).map(binding=>`<p class="mono">GET ${esc(binding.path)} · ${esc(nativeApiReason(binding.reason))}${binding.status_code?' · HTTP '+Number(binding.status_code):''}</p>`).join('')}${(operation.inputs||[]).map(input=>`<p><strong>${esc(input.location)} ${esc(input.name)}</strong> · ${esc(input.schema.kind)} ${esc(input.schema.format)} · ${tr(input.required?'Required input':'Optional input')}<br><span class="mono" data-no-translate>${esc(JSON.stringify(input.schema))}</span></p>`).join('')}</details>`;}).join('')}</details>`;
}
function initializeNativeApiContracts(form,panel){
  const widget=document.createElement('details');widget.className='native-api-options';
  widget.innerHTML=`<summary>${tr('API contracts and discovery')}</summary><p class="muted">${tr('Preview a local contract without network access. Apply its sanitized inventory explicitly. Example values, remote references and server URLs never grant permission to contact new targets.')}</p><div class="field"><label>${tr('Contract format')}<select class="native-api-format"><option value="openapi">OpenAPI / Swagger JSON</option><option value="graphql_introspection">GraphQL introspection JSON</option><option value="graphql_sdl">GraphQL SDL subset</option><option value="wsdl">WSDL XML</option><option value="openrpc">OpenRPC JSON</option></select></label></div><div class="field"><label>${tr('Contract source path')}<input class="native-api-path" value="/openapi.json" maxlength="1024" spellcheck="false"></label></div><div class="field"><label>${tr('Local contract file (32 KiB maximum)')}<input class="native-api-file" type="file" accept=".json,.xml,.wsdl,.graphql,.gql,.txt"></label></div><div class="actions"><button type="button" class="button" data-native-api="preview">${tr('Preview API inventory')}</button><button type="button" class="button" data-native-api="apply" disabled>${tr('Apply contract inventory')}</button><button type="button" class="button" data-native-api="clear">${tr('Clear applied contracts')}</button></div><p class="native-api-message" role="status"></p><div class="native-api-preview"></div><div class="native-api-applied"></div><input type="hidden" name="native_web_api_catalogs" value="[]"><label class="checkbox-label"><input type="checkbox" name="native_web_api_get_discovery"><span>${tr('Discover eligible OpenAPI GET operations')}</span></label><div class="field"><label>${tr('Maximum API operations')}<input name="native_web_api_operations" type="number" value="64" min="1" max="128"></label></div><div class="field"><label>${tr('Concrete GET paths for templates')}<textarea name="native_web_api_get_paths" rows="2" maxlength="16384" spellcheck="false"></textarea></label></div><p class="muted">${tr('Complete GET declarations without required unbound inputs are eligible. Protected GETs require an explicitly selected live session; anonymous discovery uses public declarations only. Template values must be supplied here. Scope, path, robots and shared budgets still apply. POST, GraphQL, SOAP and RPC remain inventory only.')}</p>`;
  panel.append(widget);let preview=null,busy=false;
  const message=widget.querySelector('.native-api-message'),apply=widget.querySelector('[data-native-api="apply"]');
  const invalidate=()=>{preview=null;apply.disabled=true;widget.querySelector('.native-api-preview').innerHTML='';message.textContent='';};
  for(const control of widget.querySelectorAll('.native-api-file,.native-api-path,.native-api-format')){control.addEventListener('input',invalidate);control.addEventListener('change',invalidate);}
  widget.addEventListener('click',async event=>{
    const button=event.target.closest('[data-native-api]');if(!button||button.disabled||busy)return;event.preventDefault();
    try{
      const stored=form.elements.native_web_api_catalogs;
      if(button.dataset.nativeApi==='clear'){stored.value='[]';widget.querySelector('.native-api-applied').innerHTML='';message.textContent=tr('Applied contracts cleared');updateScanSelection(form);return;}
      if(button.dataset.nativeApi==='apply'){
        if(!preview)throw new Error(tr('Preview a contract first'));
        const catalogs=JSON.parse(stored.value||'[]');if(catalogs.length>=4||catalogs.reduce((sum,catalog)=>sum+catalog.operations.length,0)+preview.operations.length>128)throw new Error(tr('API import limit: four contracts and 128 operations'));
        catalogs.push(preview);stored.value=JSON.stringify(catalogs);widget.querySelector('.native-api-applied').innerHTML=catalogs.map(nativeApiCatalogPanel).join('');invalidate();message.textContent=tr('Contract inventory applied; no task was created');updateScanSelection(form);return;
      }
      const file=widget.querySelector('.native-api-file').files?.[0];if(!file||file.size>32768)throw new Error(tr('Select a contract of at most 32 KiB'));
      busy=true;button.disabled=true;apply.disabled=true;
      const format=widget.querySelector('.native-api-format').value,path=widget.querySelector('.native-api-path').value.trim();
      const result=await api('/api/native/web-api/preview',{format,path,document:await file.text()});
      if(!widget.isConnected)return;
      // Ignore a late preview if its source controls changed while parsing.
      if(widget.querySelector('.native-api-file').files?.[0]!==file||widget.querySelector('.native-api-format').value!==format||widget.querySelector('.native-api-path').value.trim()!==path)return;
      preview=result.catalog;widget.querySelector('.native-api-preview').innerHTML=nativeApiCatalogPanel(preview);apply.disabled=false;message.textContent=tr('Offline preview complete; review before applying');
    }catch(error){preview=null;apply.disabled=true;message.textContent=error.message;}finally{busy=false;button.disabled=button.dataset.nativeApi==='apply'&&!preview;}
  });
}
Object.assign(trText,{
 'API contracts and discovery':'API sözleşmeleri ve keşif','API operation inventory':'API operasyon envanteri','Preview a local contract without network access. Apply its sanitized inventory explicitly. Example values, remote references and server URLs never grant permission to contact new targets.':'Yerel sözleşmeyi ağa erişmeden önizleyin ve ayıklanmış envanteri ayrıca uygulayın. Örnek değerler, uzak referanslar ve sunucu adresleri yeni hedeflere erişim izni vermez.',
 'Contract format':'Sözleşme biçimi','Contract source path':'Sözleşme kaynak yolu','Local contract file (32 KiB maximum)':'Yerel sözleşme dosyası (en fazla 32 KiB)','Preview API inventory':'API envanterini önizle','Apply contract inventory':'Sözleşme envanterini uygula','Clear applied contracts':'Uygulanan sözleşmeleri temizle','Discover eligible OpenAPI GET operations':'Uygun OpenAPI GET operasyonlarını keşfet','Maximum API operations':'Azami API operasyonu','Concrete GET paths for templates':'Şablonlar için somut GET yolları',
 'Complete GET declarations without required unbound inputs are eligible. Protected GETs require an explicitly selected live session; anonymous discovery uses public declarations only. Template values must be supplied here. Scope, path, robots and shared budgets still apply. POST, GraphQL, SOAP and RPC remain inventory only.':'Zorunlu girdileri karşılanan ve tanımı tam GET bildirimleri uygundur. Korumalı GET istekleri açıkça seçilen canlı bir oturum gerektirir; anonim keşif yalnızca herkese açık bildirimleri kullanır. Şablon değerleri burada sağlanmalıdır. Kapsam, yol, robots ve ortak bütçeler geçerlidir. POST, GraphQL, SOAP ve RPC yalnızca envantere alınır.',
 'Declarations and HTTP responses do not verify authorization or vulnerabilities. Only explicitly enabled, scoped eligible GET discovery can add requests. Other protocol operations are not executed.':'Bildirimler ve HTTP yanıtları yetkilendirmeyi veya zafiyeti doğrulamaz. Yalnızca açıkça etkinleştirilen, kapsam içindeki uygun GET keşfi ek istek oluşturabilir. Diğer protokol operasyonları çalıştırılmaz.',
 'Declared operations':'Bildirilen operasyonlar','Unresolved references':'Çözümlenmeyen referanslar','Omitted declarations':'Kaydedilmeyen bildirimler','Assessment reason':'Değerlendirme gerekçesi','Declared security':'Bildirilen güvenlik','Complete definition':'Eksiksiz tanım','Contract sources':'Sözleşme kaynakları','Required input':'Zorunlu girdi','Optional input':'İsteğe bağlı girdi','Applied contracts':'Uygulanan sözleşmeler','Applied contracts cleared':'Uygulanan sözleşmeler temizlendi','Preview a contract first':'Önce bir sözleşme önizleyin','API import limit: four contracts and 128 operations':'API içe aktarma sınırı: dört sözleşme ve 128 operasyon','Contract inventory applied; no task was created':'Sözleşme envanteri uygulandı; görev oluşturulmadı','Select a contract of at most 32 KiB':'En fazla 32 KiB büyüklüğünde bir sözleşme seçin','Offline preview complete; review before applying':'Çevrimdışı önizleme tamamlandı; uygulamadan önce inceleyin','not_assessed':'değerlendirilmedi','response_observed':'yanıt gözlemlendi','Deferred API candidates':'Ertelenen API adayları',
 'api_reason_inventory_only':'Yalnızca sözleşme envanteri','api_reason_unsupported_execution':'Protokol çalıştırma desteği henüz yok','api_reason_method_not_get':'GET dışındaki yöntemler çalıştırılmaz','api_reason_incomplete_definition':'Eksik veya desteklenmeyen tanım','api_reason_protected_or_unknown_security':'Korumalı veya bilinmeyen güvenlik tanımı','api_reason_server_unresolved':'Sunucu bağlamı çözümlenemedi','api_reason_server_out_of_scope':'Bildirilen sunucu seçilen kaynakla eşleşmiyor','api_reason_concrete_path_required':'Somut şablon yolu gerekli','api_reason_required_input_unbound':'Zorunlu girdi sağlanmadı veya gövde gerekli','api_reason_scope_or_path_policy':'Kapsam veya yol politikası engelledi','api_reason_discovery_disabled':'Ek API GET keşfi kapalı','api_reason_eligible_get':'Uygun GET adayı kuyruğa alındı','api_reason_frontier_or_budget':'Keşif veya istek bütçesi nedeniyle çalıştırılmadı','Response observed':'Yanıt gözlemlendi','api_reason_partial_response':'Bazı somut yolların yanıtları gözlemlendi; diğerleri değerlendirilmedi','api_reason_response_only':'Yalnızca HTTP yanıtı gözlemlendi; erişim veya zafiyet kanıtı değil','api_reason_conflicting_declarations':'Çelişen bildirimler elle incelenmeli','api_reason_robots_excluded':'Robots politikası engelledi','api_reason_transport_failed':'Bağlantı veya yanıt parser hatası'
});
const NATIVE_API_REASON_LABELS={inventory_only:'Contract inventory only',unsupported_execution:'Protocol execution is not implemented',method_not_get:'Non-GET methods are not executed',incomplete_definition:'Incomplete or unsupported definition',protected_or_unknown_security:'Protected or unknown security declaration',server_unresolved:'Unresolved server context',server_out_of_scope:'Declared server differs from selected origin',concrete_path_required:'Concrete template path required',required_input_unbound:'Required input unbound or request body needed',scope_or_path_policy:'Excluded by scope or path policy',discovery_disabled:'Additional API GET discovery is disabled',eligible_get:'Eligible GET queued',frontier_or_budget:'Not requested due to frontier or run budgets',response_only:'HTTP response only; no access or vulnerability proof',partial_response:'Some concrete paths returned responses; other paths remain unassessed',conflicting_declarations:'Conflicting declarations require review',robots_excluded:'Excluded by robots policy',transport_failed:'Transport or response parser failed'};
for(const [key,label] of Object.entries(NATIVE_API_REASON_LABELS))trText[label]=trText['api_reason_'+key];
function nativeApiReason(reason){return tr(NATIVE_API_REASON_LABELS[reason]||reason);}
function nativeAuthorizationObjectReview(expectations){
  const objects=(expectations||[]).flatMap(expectation=>Array.isArray(expectation?.objects)?expectation.objects:[]);
  if(!objects.length)return '';
  return `<p>${tr('Object fixtures')}: ${objects.map(object=>`<span class="mono">${esc(object?.object_id||tr('Not assessed'))}</span> (${esc(object?.owner_role||'')})`).join(', ')}</p>`;
}
function nativeWebReview(form){
  const config=nativeWebScanOptions(scanFormData(form));if(!config.enabled)return '';
  const choices=[['Read origin-root robots.txt and respect its rules',config.discover_robots],['Read origin-root sitemap.xml and same-origin indexes',config.discover_sitemap],['Compare two missing-path controls for catch-all responses',config.soft404_checks],['Probe bounded sensitive backup/config/directory candidates (redacted evidence)',config.sensitive_checks],['Mask path identifiers in stored evidence',config.redact_identifiers],['Compare benign query baseline/control/test markers',config.reflection_checks],['Verify reflected HTML element markup (script execution not verified)',config.markup_checks],['Verify stable SQL error-signature reflection (injection unverified)',config.sql_checks],['Verify stable sensitive-file signature (file access unverified)',config.traversal_checks],['Verify evaluated template expression reflection (injection unverified)',config.template_checks],['Verify stable NoSQL/XML error-signature reflection (injection unverified)',config.nosql_checks],['Verify stable metadata-endpoint fingerprint (SSRF unverified; no external request)',config.ssrf_checks],['Verify script execution in an isolated browser with inert markers (no data extraction)',config.xss_execution_checks],['Verify declared role/object authorization expectations (never data-access proof)',config.authorization_checks],['Verify declared BFLA endpoint/method expectations over GET (never access proof)',config.bfla_checks],['Verify stored script execution behind an operator-declared fixture (never data-extraction proof)',config.stored_xss_checks],['Verify stable command-engine output signature (injection unverified)',config.command_checks],['Verify stable LDAP directory-filter signature (injection unverified)',config.ldap_checks],['Verify stable XPath signature (injection unverified)',config.xpath_checks],['Verify local XML entity expansion (no external entity or network)',config.xxe_checks],['Verify CRLF-injected response headers (exploitation unverified)',config.crlf_checks]];
  return `<details class="native-web-review"><summary>${tr('Discovery and path policy')}</summary><p>${tr('Body budget (KiB)')}: ${config.max_bytes/1024} · ${tr('Time budget (seconds)')}: ${config.max_seconds} · ${tr('Query variants per parameter set')}: ${config.max_query_variants} · ${tr('Paths per endpoint template')}: ${config.max_template_variants} · ${tr('Retries for transient HTTP status')}: ${config.max_retries}${config.reflection_checks?` · ${tr('Query verification insertion points')}: ${config.max_reflection_checks}`:''}${config.markup_checks?` · ${tr('Reflected-markup insertion points')}: ${config.max_markup_checks}`:''}${config.sql_checks?` · ${tr('SQL error-signature insertion points')}: ${config.max_sql_checks||2}`:''}${config.sql_diff_checks?` · ${tr('SQL differential insertion points')}: ${config.max_sql_diff_checks||2}`:''}${config.sql_timing_checks?` · ${tr('SQL timing insertion points')}: ${config.max_sql_timing_checks||2}`:''}${config.traversal_checks?` · ${tr('Traversal insertion points')}: ${config.max_traversal_checks||2}`:''}${config.template_checks?` · ${tr('Template-evaluation insertion points')}: ${config.max_template_checks||2}`:''}${config.nosql_checks?` · ${tr('NoSQL/XML insertion points')}: ${config.max_nosql_checks||2}`:''}${config.ssrf_checks?` · ${tr('SSRF insertion points')}: ${config.max_ssrf_checks||2}`:''}${config.xss_execution_checks?` · ${tr('XSS execution insertion points')}: ${config.max_xss_execution_checks||2}`:''}${config.authorization_checks?` · ${tr('Authorization-expectation checks')}: ${config.max_authorization_checks||2}`:''}${config.bfla_checks?` · ${tr('BFLA endpoint expectations')}: ${config.max_bfla_checks||2}`:''}${config.stored_xss_checks?` · ${tr('Stored-XSS fixtures')}: ${config.max_stored_xss_checks||1}`:''}${config.command_checks?` · ${tr('Command-signature insertion points')}: ${config.max_command_checks||2}`:''}${config.ldap_checks?` · ${tr('LDAP insertion points')}: ${config.max_ldap_checks||2}`:''}${config.xpath_checks?` · ${tr('XPath insertion points')}: ${config.max_xpath_checks||2}`:''}${config.xxe_checks?` · ${tr('XML entity fixtures')}: ${config.max_xxe_checks||1}`:''}${config.crlf_checks?` · ${tr('CRLF insertion points')}: ${config.max_crlf_checks||2}`:''}</p><ul>${choices.map(([label,enabled])=>`<li>${esc(tr(label))}: ${tr(enabled?'enabled':'disabled')}</li>`).join('')}</ul>${config.authorization_expectations?.length?`<p>${tr('Authorization expectations')}</p><pre>${esc(JSON.stringify(config.authorization_expectations,null,2))}</pre>${nativeAuthorizationObjectReview(config.authorization_expectations)}`:''}${[['allow_paths','Allowed path prefixes (one per line; empty allows all)'],['deny_paths','Excluded path prefixes (one per line; exclusions win)'],['redact_path_keys','Additional sensitive path keys (one per line)']].map(([key,label])=>`<p>${esc(tr(label))}</p><pre>${esc(config[key].join('\n')||tr('None'))}</pre>`).join('')}${nativeApiSettingsReview(config)}${nativeBrowserReview(config.browser)}${nativeSessionReview(config)}${config.resume?`<p>${tr('Prepare continuation')}: ${config.resume.pending.length} ${tr('Pending candidates')}</p>`:''}</details>`;
}
function nativeWebCoverage(report){
  const labels={maintenance_requests:'Session maintenance requests',maintenance_bytes:'Session maintenance bytes',candidates:'Candidate evaluations',duplicates:'Duplicates',rejected_scope:'Excluded by scope',rejected_policy:'Excluded by path policy',rejected_robots:'Excluded by robots',query_suppressed:'Queries not followed',query_limited:'Query limit',depth_limited:'Depth limit',frontier_limited:'Frontier limit',template_limited:'Template limit',retries:'Retry requests',failures:'Failed requests',soft404_candidates:'Catch-all candidates',pending:'Pending candidates',checkpoint_omitted:'Not resumable',inherited_omissions:'Earlier coverage gaps',api_deferred:'Deferred API candidates'};
  return report.version>=2&&report.coverage?`<details class="native-web-coverage"><summary>${tr('Discovery coverage')}</summary><dl class="fingerprint-facts">${Object.entries(labels).map(([key,label])=>`<div><dt>${esc(tr(label))}</dt><dd>${Number(report.coverage[key]||0)}</dd></div>`).join('')}</dl><p class="muted">${tr(report.status==='unassessed'&&report.pages?.length?'Pages and counters are retained from the earlier assessment shown above. This attempt did not establish current coverage.':'Counters describe this run. Template admission counts include earlier continuation runs. Catch-all matches are candidates, not vulnerability or route-existence proof.')}</p></details>`:'';
}
const NATIVE_VERIFICATION_OUTCOMES={reflected:'Reflected (unconfirmed)',not_reflected:'Not reflected',inconclusive:'Inconclusive',unstable:'Unstable baseline/control',unassessed:'Unassessed'};
const NATIVE_VERIFICATION_CONFIDENCE={confirmed:'Confirmed',unconfirmed:'Unconfirmed',inconclusive:'Inconclusive',unassessed:'Unassessed'};
function nativeVerificationPanel(verification){
  if(!verification)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}`:tr('Not assessed');
  return `<details class="native-verification"><summary>${tr('Query verification ledger')} · ${Number(verification.candidates)} ${tr('candidate insertion points')} · ${Number(verification.evaluated)} ${tr('evaluated')} · ${Number(verification.omitted)} ${tr('omitted')}</summary>${(verification.rows||[]).map(row=>`<details class="native-verification-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(NATIVE_VERIFICATION_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_VERIFICATION_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p><p>${tr('Test')}: ${observation(row.test)}</p><p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr('Reflection and response differences are unconfirmed observations. Confirmed verification is not available in this increment, and these rows never establish XSS, SQL injection or any vulnerability.')}</p></details>`;
}
const TRAVERSAL_NOTE="A confirmed row means two independent traversal-shaped probes produced one stable known sensitive-file signature on a query input while controls did not. It is a file-exposure indicator, not proof of file access, traversal exploitation or data disclosure. No payload or response body is retained.";
const TEMPLATE_NOTE="A confirmed row means two independent expression probes both reflected the evaluated result while controls contained neither the raw probe nor the evaluated token. It is a template-evaluation indicator, not proof of injection, code execution or data access. No payload or response body is retained.";
const NOSQL_NOTE="A confirmed row means two independent probes produced the same stable NoSQL/XML error-class signature on a query input while controls did not. It is an error-disclosure indicator, not proof of injection or data access. No payload or response body is retained.";
const SSRF_NOTE="A confirmed row means two independent host-shaped probes produced the same stable metadata-endpoint fingerprint on a query input while controls did not. No external request is ever sent. It is an indicator, not proof of SSRF, metadata access or credential exposure. No payload or response body is retained.";
const NATIVE_TRAVERSAL_OUTCOMES={sensitive_file_signature:'Sensitive-file signature',file_signature:'File signature (partial)',no_file_signature:'No file signature',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_TRAVERSAL_CONFIDENCE={confirmed:'Confirmed',unconfirmed:'Unconfirmed',inconclusive:'Inconclusive',unassessed:'Unassessed'};
const NATIVE_FILE_SIGNATURES={win_ini:'INI file signature',passwd:'Account-file signature'};
const NATIVE_TEMPLATE_OUTCOMES={evaluated_expression:'Evaluated expression',expression_observed:'Expression observed (partial)',not_evaluated:'Not evaluated',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_TEMPLATE_CONFIDENCE=NATIVE_TRAVERSAL_CONFIDENCE;
const NATIVE_NOSQL_OUTCOMES={database_error_signature:'Database error signature',error_signature:'Error signature (partial)',no_error_signature:'No error signature',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_NOSQL_CONFIDENCE=NATIVE_TRAVERSAL_CONFIDENCE;
const NATIVE_NOSQL_CLASSES={mongo:'MongoDB error',nosql:'Document-database error',xml:'XML parser error',driver:'Driver exception'};
const NATIVE_SSRF_OUTCOMES={metadata_fingerprint:'Metadata fingerprint',fingerprint_observed:'Fingerprint observed (partial)',no_fingerprint:'No fingerprint',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_SSRF_CONFIDENCE=NATIVE_TRAVERSAL_CONFIDENCE;
const NATIVE_SSRF_FINGERPRINTS={aws_metadata:'AWS metadata document',instance_metadata:'Instance-metadata document',iam_credentials:'IAM credential document'};
const NATIVE_SQLDIFF_FAMILIES={boolean:'Boolean differential',timing:'Timing differential'};
const NATIVE_SQLDIFF_OUTCOMES={boolean_differential:'Boolean differential',timing_differential:'Timing differential',partial_differential:'Partial differential',echo_without_separation:'Echo without separation',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_SQL_OUTCOME_CONFIDENCE={confirmed:'Confirmed',unconfirmed:'Unconfirmed',inconclusive:'Inconclusive',unassessed:'Unassessed'};
const NATIVE_SQL_ERROR_CLASSES={sql_syntax:'SQL syntax error',unclosed_quotation:'Unclosed quotation',sqlite:'SQLite error',oracle:'Oracle error',postgres:'PostgreSQL error',mysql:'MySQL error',odbc:'ODBC error',sql_client:'SQL client exception'};
const NATIVE_SQL_OUTCOMES={sql_error_signature:'SQL error signature',error_signature:'Error signature (partial)',no_error_signature:'No error signature',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_SQL_CONFIDENCE={confirmed:'Confirmed',unconfirmed:'Unconfirmed',inconclusive:'Inconclusive',unassessed:'Unassessed'};
const NATIVE_MARKUP_OUTCOMES={reflected_markup:'Reflected markup (confirmed)',reflected:'Reflected (unconfirmed)',not_reflected:'Not reflected',inconclusive:'Inconclusive',unstable:'Unstable baseline/control',unassessed:'Unassessed'};
const NATIVE_MARKUP_CONFIDENCE={confirmed:'Confirmed (markup only)',unconfirmed:'Unconfirmed',inconclusive:'Inconclusive',unassessed:'Unassessed'};
const NATIVE_MARKUP_CONTEXTS={element_markup:'Element markup',attribute:'Attribute context',raw_text:'Raw-text context',comment:'Comment context',cdata:'CDATA context',other:'Other context'};
function nativeMarkupPanel(markup){
  if(!markup)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Payload observed'))}${value.context?` (${esc(tr(NATIVE_MARKUP_CONTEXTS[value.context]||value.context))})`:''}`:''}`:tr('Not assessed');
  return `<details class="native-markup"><summary>${tr('Reflected markup ledger')} · ${Number(markup.candidates)} ${tr('candidate insertion points')} · ${Number(markup.evaluated)} ${tr('evaluated')} · ${Number(markup.confirmed)} ${tr('confirmed markup reflections')} · ${Number(markup.omitted)} ${tr('omitted')}</summary>${(markup.rows||[]).map(row=>`<details class="native-markup-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(NATIVE_MARKUP_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_MARKUP_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p>${(row.tests||[]).map((test,index)=>`<p>${tr('Test')} ${Number(index)+1}: ${observation(test)}</p>`).join('')}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr('A confirmed row means two independent benign probes were reflected verbatim as HTML element markup. Script execution, XSS, SQL injection and every other vulnerability remain unverified. No payload or response body is retained.')}</p></details>`;
}
function nativeSqlPanel(sql){
  if(!sql)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Payload observed'))}`:''}${value.error_class?` · ${esc(tr(NATIVE_SQL_ERROR_CLASSES[value.error_class]||value.error_class))}`:''}`:tr('Not assessed');
  return `<details class="native-sql"><summary>${tr('SQL error-signature ledger')} · ${Number(sql.candidates)} ${tr('candidate insertion points')} · ${Number(sql.evaluated)} ${tr('evaluated')} · ${Number(sql.confirmed)} ${tr('confirmed SQL error signatures')} · ${Number(sql.omitted)} ${tr('omitted')}</summary>${(sql.rows||[]).map(row=>`<details class="native-sql-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(NATIVE_SQL_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p>${(row.tests||[]).map((test,index)=>`<p>${tr('Test')} ${Number(index)+1}: ${observation(test)}</p>`).join('')}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr('A confirmed row means two independent benign probes produced the same stable SQL error-signature reflection on a query input while controls did not. It is an error-disclosure indicator, not proof of injection, exploitation or data access. No payload or response body is retained.')}</p></details>`;
}
const NATIVE_AUTHZ_OUTCOMES={denied_observed:'Denied observed',allowed_observed:'Allowed observed',unexpectedly_allowed:'Unexpectedly allowed',unexpectedly_denied:'Unexpectedly denied',inconclusive:'Inconclusive',unassessed:'Unassessed'};
function nativeAuthorizationPanel(authorization){
  if(!authorization)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.login_form?` · ${tr('Login form')}`:''}${value.success_marker_present?` · ${tr('Success marker observed')}`:''}`:tr('Not assessed');
  return `<details class="native-authorization"><summary>${tr('Authorization-expectation ledger')} · ${Number(authorization.candidates)} ${tr('candidates')} · ${Number(authorization.evaluated)} ${tr('evaluated')} · ${Number(authorization.violations)} ${tr('violations')} · ${Number(authorization.omitted)} ${tr('omitted')}</summary>${(authorization.rows||[]).map(row=>`<details class="native-authorization-row"><summary><span class="mono">${esc(row.path)}</span>${row.object_id?` · ${tr('Object')} <span class="mono">${esc(row.object_id)}</span>`:''} · ${esc(tr('Role'))} ${esc(row.role)} · ${esc(tr('Declaration'))} ${esc(tr(row.declaration==='allowed'?'allowed':'denied'))} · ${esc(tr(NATIVE_AUTHZ_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Observation')}: ${observation(row.observation)}</p>${row.object_id?`<p>${tr('Object marker observed')}: ${tr(row.observation.success_marker_present?'yes':'no')} · ${tr('Owner proof')}: ${tr(row.owner_proven?'yes':'no')}</p>`:''}${row.baseline_hash?`<p>${tr('Baseline hash')}: <span class="mono">${esc(row.baseline_hash)}</span></p>`:''}${row.login_baseline_hash?`<p>${tr('Login/error baseline hash')}: <span class="mono">${esc(row.login_baseline_hash)}</span></p>`:''}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Success marker declared')}: ${tr(row.marker_declared?'yes':'no')}</p></details>`).join('')}<p class="muted">${tr('A confirmed row means a declared role/object expectation was not met. For object rows a violation also required owner proof and the role-specific object marker with a body different from the anonymous and login/error baselines; an identical login/error page is never evidence. It does not establish data access, privilege escalation, BOLA/IDOR or any other vulnerability. No object marker, body, secret, cookie or session id is retained.')}</p></details>`;
}
function nativeDetectorPanel(section,title,confirmedLabel,note,outcomes,confidences,extra){
  if(!section)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Payload observed'))}`:''}${extra?extra(value):''}`:tr('Not assessed');
  return `<details class="native-probe"><summary>${tr(title)} · ${Number(section.candidates)} ${tr('candidate insertion points')} · ${Number(section.evaluated)} ${tr('evaluated')} · ${Number(section.confirmed)} ${tr(confirmedLabel)} · ${Number(section.omitted)} ${tr('omitted')}</summary>${(section.rows||[]).map(row=>`<details class="native-probe-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(outcomes[row.outcome]||row.outcome))} · ${esc(tr(confidences[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p>${(row.tests||[]).map((test,index)=>`<p>${tr('Test')} ${Number(index)+1}: ${observation(test)}</p>`).join('')}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr(note)}</p></details>`;
}
function nativeTraversalPanel(section){
  return nativeDetectorPanel(section,'Traversal ledger','confirmed file signatures',TRAVERSAL_NOTE,NATIVE_TRAVERSAL_OUTCOMES,NATIVE_TRAVERSAL_CONFIDENCE,value=>value.signature?` · ${esc(tr(NATIVE_FILE_SIGNATURES[value.signature]||value.signature))}`:'');
}
function nativeTemplatePanel(section){
  return nativeDetectorPanel(section,'Template-evaluation ledger','confirmed evaluations',TEMPLATE_NOTE,NATIVE_TEMPLATE_OUTCOMES,NATIVE_TEMPLATE_CONFIDENCE,value=>value.evaluated_present?` · ${esc(tr('Evaluated result observed'))}`:'');
}
function nativeNoSqlPanel(section){
  return nativeDetectorPanel(section,'NoSQL/XML error ledger','confirmed error signatures',NOSQL_NOTE,NATIVE_NOSQL_OUTCOMES,NATIVE_NOSQL_CONFIDENCE,value=>value.error_class?` · ${esc(tr(NATIVE_NOSQL_CLASSES[value.error_class]||value.error_class))}`:'');
}
function nativeSsrfPanel(section){
  return nativeDetectorPanel(section,'SSRF metadata ledger','confirmed metadata fingerprints',SSRF_NOTE,NATIVE_SSRF_OUTCOMES,NATIVE_SSRF_CONFIDENCE,value=>value.fingerprint?` · ${esc(tr(NATIVE_SSRF_FINGERPRINTS[value.fingerprint]||value.fingerprint))}`:'');
}
const NATIVE_XSS_OUTCOMES={executed:'Executed in isolated browser',dom_executed:'DOM execution observed',blocked_csp:'Blocked by CSP',partial_execution:'Partial execution',reflected_unexecuted:'Reflected, not executed',reflected:'Reflected (unconfirmed)',not_reflected:'Not reflected',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
function nativeXssPanel(xss){
  if(!xss)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Payload observed'))}${value.context?` (${esc(tr(NATIVE_MARKUP_CONTEXTS[value.context]||value.context))})`:''}`:''}${value.oracle_fired?` · ${tr('Oracle fired')}`:''}${value.csp_violation?` · ${tr('CSP violation')}`:''}`:tr('Not assessed');
  return `<details class="native-xss"><summary>${tr('XSS execution ledger')} · ${Number(xss.candidates)} ${tr('candidate insertion points')} · ${Number(xss.evaluated)} ${tr('evaluated')} · ${Number(xss.confirmed)} ${tr('confirmed executions')} · ${Number(xss.omitted)} ${tr('omitted')}</summary>${(xss.rows||[]).map(row=>`<details class="native-xss-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(NATIVE_XSS_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p>${(row.tests||[]).map((test,index)=>`<p>${tr('Test')} ${Number(index)+1}: ${observation(test)}</p>`).join('')}<p>${tr('Context')}: ${row.context?esc(tr(NATIVE_MARKUP_CONTEXTS[row.context]||row.context)):tr('Not assessed')} · ${tr('Oracle observations')}: ${Number(row.oracle_observations)} · ${tr('CSP violations')}: ${Number(row.csp_observations)}</p><p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr('A confirmed row means both independent inert markers executed in the isolated browser with stable marker-free controls. Execution proof uses an inert marker only: no cookie, storage value, DOM text or page data is read and no data extraction or exploitation payload is used. No payload or response body is retained.')}</p></details>`;
}
function nativeSqlDiffPanel(diff){
  if(!diff)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Payload observed'))}`:''}${value.elapsed_ms!=null?` · ${Number(value.elapsed_ms)} ms`:''}`:tr('Not assessed');
  return `<details class="native-sqldiff"><summary>${tr('SQL differential ledger')} · ${Number(diff.candidates)} ${tr('candidate insertion points')} · ${Number(diff.evaluated)} ${tr('evaluated')} · ${Number(diff.confirmed)} ${tr('confirmed SQL differentials')} · ${Number(diff.omitted)} ${tr('omitted')}</summary>${(diff.rows||[]).map(row=>`<details class="native-sqldiff-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(NATIVE_SQLDIFF_FAMILIES[row.family]||row.family))} · ${esc(tr(NATIVE_SQLDIFF_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_OUTCOME_CONFIDENCE[row.confidence]||row.confidence))}</summary>${(row.rounds||[]).map((round,index)=>`<p><strong>${tr('Round')} ${Number(index)+1}</strong></p><p>${tr('True A')}: ${observation(round.positive_a)} · ${tr('False A')}: ${observation(round.negative_a)}</p><p>${tr('Baseline')}: ${observation(round.baseline)} · ${tr('Control')}: ${observation(round.control)}</p><p>${tr('True B')}: ${observation(round.positive_b)} · ${tr('False B')}: ${observation(round.negative_b)}</p>`).join('')}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr('A confirmed row means the same true/false class separation (or delay/no-delay separation) reproduced on two independent rounds while controls did not. It is an injection-behavior indicator; data extraction was not attempted and no payload or response body is retained.')}</p></details>`;
}

const STORED_XSS_NOTE="A confirmed row means two approved writes completed exactly once, both read-back pages carried their own unique markers verbatim, both inert markers executed in the isolated browser, and the declared restoration succeeded (or the fixture is disposable). It is an indicator for this scoped fixture, not proof of data access or exploitation. No payload, marker or body is retained.";
const COMMAND_NOTE="A confirmed row means two independent inert probes produced the same stable command-engine output signature with one shared body hash while controls did not. It is an output indicator, not proof of command injection, execution or data access. No payload or response body is retained.";
const LDAP_NOTE="A confirmed row means the same stable directory-error or result-differential signature reproduced on two independent rounds while controls did not. It is a directory-filter indicator, not proof of LDAP injection, bypass, enumeration or data access. No payload or response body is retained.";
const XPATH_NOTE="A confirmed row means the same stable parser/evaluation signature or result differential reproduced on two independent rounds while controls did not. It is an XPath indicator, not proof of injection, disclosure or data access. No payload or response body is retained.";
const XXE_NOTE="A confirmed row means both approved XML documents expanded their own local, non-network entity while plain-XML controls did not. No external entity, network request or file path is sent, and this is not proof of file disclosure, SSRF or data access. No payload or response body is retained.";
const CRLF_NOTE="A confirmed row means both independent percent-encoded CRLF probes injected the same bounded response header while controls did not. It is a header-injection indicator, not proof of response splitting, cache poisoning or exploitation. No payload, header value or response body is retained.";
const NATIVE_COMMAND_OUTCOMES={command_signature:'Command-engine signature',signature:'Signature (partial)',no_signature:'No signature',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_COMMAND_CLASSES={shell_syntax:'Shell syntax error',shell_not_found:'Command not found',windows_shell:'Windows shell error',powershell:'PowerShell error'};
const NATIVE_LDAP_OUTCOMES={directory_signature:'Directory signature',partial_signature:'Signature (partial)',no_signature:'No signature',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_LDAP_CLASSES={java_ldap:'Java LDAP error',open_ldap:'OpenLDAP error',dotnet_directory:'.NET directory error',python_ldap:'Python LDAP error',protocol_error:'LDAP protocol error',invalid_syntax:'Invalid filter or DN',result_differential:'Result differential'};
const NATIVE_XPATH_OUTCOMES={xpath_signature:'XPath signature',partial_signature:'Signature (partial)',no_signature:'No signature',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_XPATH_CLASSES={java_xpath:'Java XPath error',dotnet_xpath:'.NET XPath error',libxml_xpath:'libxml2 XPath error',syntax:'XPath syntax error',evaluation:'XPath evaluation error',result_differential:'Result differential'};
const NATIVE_XXE_OUTCOMES={entity_expansion:'Entity expansion',expansion_observed:'Expansion observed (partial)',no_expansion:'No expansion',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_CRLF_OUTCOMES={injected_header:'Injected header',header_observed:'Header observed (partial)',no_injected_header:'No injected header',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_STORED_OUTCOMES={stored_executed:'Stored execution observed',partial_execution:'Partial execution',not_stored:'Not stored',restoration_required:'Restoration required',inconclusive:'Inconclusive',unstable:'Unstable controls',unassessed:'Unassessed'};
const NATIVE_RESTORATION={disposable:'Disposable fixture',succeeded:'Restoration succeeded',failed:'Restoration failed',not_run:'Restoration not run'};
function nativeSignatureLabel(signature){if(!signature)return '';if(typeof signature==='string')return signature;const keys=Object.keys(signature);return keys.length?signature[keys[0]]:'';}
function nativeCommandPanel(section){return nativeDetectorPanel(section,'Command-engine ledger','confirmed signatures',COMMAND_NOTE,NATIVE_COMMAND_OUTCOMES,NATIVE_SQL_OUTCOME_CONFIDENCE,value=>value.signature?` · ${esc(tr(NATIVE_COMMAND_CLASSES[value.signature]||value.signature))}`:'');}
function nativeCrlfPanel(section){return nativeDetectorPanel(section,'CRLF header-injection ledger','confirmed injected headers',CRLF_NOTE,NATIVE_CRLF_OUTCOMES,NATIVE_SQL_OUTCOME_CONFIDENCE,value=>value.signature?` · ${esc(tr('Injected header observed'))}`:'');}
function nativeRoundPanel(section,title,confirmedLabel,note,outcomes,classes){
  if(!section)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Payload observed'))}`:''}${value.error_class?` · ${esc(tr(classes[value.error_class]||value.error_class))}`:''}`:tr('Not assessed');
  const label=row=>nativeSignatureLabel(row.signature);
  return `<details class="native-probe"><summary>${tr(title)} · ${Number(section.candidates)} ${tr('candidate insertion points')} · ${Number(section.evaluated)} ${tr('evaluated')} · ${Number(section.confirmed)} ${tr(confirmedLabel)} · ${Number(section.omitted)} ${tr('omitted')}</summary>${(section.rows||[]).map(row=>`<details class="native-probe-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(row.name)} · ${esc(tr(outcomes[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_OUTCOME_CONFIDENCE[row.confidence]||row.confidence))}${label(row)?` · ${esc(tr(classes[label(row)]||label(row)))}`:''}</summary>${(row.rounds||[]).map((round,index)=>`<p><strong>${tr('Round')} ${Number(index)+1}</strong></p><p>${tr('Probe A')}: ${observation(round.probe_a)} · ${tr('Probe B')}: ${observation(round.probe_b)}</p><p>${tr('Baseline')}: ${observation(round.baseline)} · ${tr('Control')}: ${observation(round.control)}</p>`).join('')}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr(note)}</p></details>`;
}
function nativeLdapPanel(section){return nativeRoundPanel(section,'LDAP directory ledger','confirmed directory signatures',LDAP_NOTE,NATIVE_LDAP_OUTCOMES,NATIVE_LDAP_CLASSES);}
function nativeXpathPanel(section){return nativeRoundPanel(section,'XPath ledger','confirmed XPath signatures',XPATH_NOTE,NATIVE_XPATH_OUTCOMES,NATIVE_XPATH_CLASSES);}
function nativeXxePanel(section){
  if(!section)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.payload_present?` · ${esc(tr('Raw entity echoed'))}`:''}${value.signature?` · ${esc(tr('Entity expansion observed'))}`:''}`:tr('Not assessed');
  return `<details class="native-probe"><summary>${tr('XML entity ledger')} · ${Number(section.candidates)} ${tr('declared fixtures')} · ${Number(section.evaluated)} ${tr('evaluated')} · ${Number(section.confirmed)} ${tr('confirmed expansions')} · ${Number(section.omitted)} ${tr('omitted')}</summary>${(section.rows||[]).map(row=>`<details class="native-probe-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(tr('XML part'))} ${esc(row.part)} · ${esc(tr(NATIVE_XXE_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_OUTCOME_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p>${(row.tests||[]).map((test,index)=>`<p>${tr('Document')} ${Number(index)+1}: ${observation(test)}</p>`).join('')}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr(XXE_NOTE)}</p></details>`;
}
function nativeStoredXssPanel(section){
  if(!section)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.marker_present?` · ${esc(tr('Marker read back'))}`:''}${value.oracle_fired?` · ${esc(tr('Oracle fired'))}`:''}`:tr('Not assessed');
  const write=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · ${tr(value.complete?'complete':'incomplete')} · ${Number(value.attempts)} ${tr('attempt')}`:tr('Not assessed');
  return `<details class="native-probe"><summary>${tr('Stored-XSS ledger')} · ${Number(section.candidates)} ${tr('declared fixtures')} · ${Number(section.evaluated)} ${tr('evaluated')} · ${Number(section.confirmed)} ${tr('confirmed stored executions')} · ${Number(section.omitted)} ${tr('omitted')}</summary>${(section.rows||[]).map(row=>`<details class="native-probe-row"><summary><span class="mono">${esc(row.path)}</span> · ${tr('write')} <span class="mono">${esc(row.write_path)}</span> · ${esc(row.field)} · ${esc(tr(NATIVE_STORED_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_OUTCOME_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Baseline')}: ${observation(row.baseline)}</p><p>${tr('Control')}: ${observation(row.control)}</p>${(row.tests||[]).map((test,index)=>`<p>${tr('Payload')} ${Number(index)+1}: ${tr('write')} ${write(test.write)} · ${tr('read-back')} ${observation(test.read)}</p>`).join('')}<p>${tr('Restoration')}: ${esc(tr(NATIVE_RESTORATION[row.restoration]||row.restoration))} · ${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span> · ${tr('Typed inputs')}: ${esc(row.placement)}</p></details>`).join('')}<p class="muted">${tr(STORED_XSS_NOTE)}</p></details>`;
}
function nativeBflaPanel(bfla){
  if(!bfla)return '';
  const observation=value=>value?`HTTP ${Number(value.status)} · ${Number(value.length)} ${tr('bytes')} · <span class="mono">${esc(value.body_hash||tr('Not assessed'))}</span> · ${tr(value.complete?'complete':'incomplete')}${value.login_form?` · ${tr('Login form')}`:''}${value.marker_present?` · ${tr('Success marker observed')}`:''}`:tr('Not assessed');
  return `<details class="native-bfla"><summary>${tr('BFLA expectation ledger')} · ${Number(bfla.candidates)} ${tr('candidates')} · ${Number(bfla.evaluated)} ${tr('evaluated')} · ${Number(bfla.violations)} ${tr('violations')} · ${Number(bfla.omitted)} ${tr('omitted')}</summary>${(bfla.rows||[]).map(row=>`<details class="native-bfla-row"><summary><span class="mono">${esc(row.path)}</span> · ${esc(tr('Role'))} ${esc(row.role)} · ${esc(tr(row.declaration==='allowed'?'allowed':'denied'))} · ${esc(row.method)} · ${esc(tr(NATIVE_AUTHZ_OUTCOMES[row.outcome]||row.outcome))} · ${esc(tr(NATIVE_SQL_CONFIDENCE[row.confidence]||row.confidence))}</summary><p>${tr('Observation')}: ${observation(row.observation)}</p><p>${tr('Allowed-role proof')}: ${tr(row.allowed_proven?'yes':'no')} · ${tr('Success marker declared')}: ${tr(row.marker_declared?'yes':'no')}</p>${row.anonymous_baseline_hash?`<p>${tr('Baseline hash')}: <span class="mono">${esc(row.anonymous_baseline_hash)}</span></p>`:''}${row.login_baseline_hash?`<p>${tr('Login/error baseline hash')}: <span class="mono">${esc(row.login_baseline_hash)}</span></p>`:''}<p>${tr('Evidence hash')}: <span class="mono">${esc(row.evidence_hash)}</span></p></details>`).join('')}<p class="muted">${tr('A confirmed BFLA row means a declared denied role reached the endpoint with its own marker while an allowed role proved it and the body differed from the anonymous and login/error baselines. It is an expectation violation for a declared role/method and does not prove data access, privilege escalation or BFLA. No marker, body, secret, cookie or session id is retained.')}</p></details>`;
}
Object.assign(trText,{
 'Sensitive discovery':'Hassas keşif','Sensitive file and backup discovery':'Hassas dosya ve yedek keşfi',
 'Probe bounded backup, configuration, database, log, VCS and directory candidates (GET only; path redirects are not followed; evidence is redacted)':'Sınırlı yedek, yapılandırma, veritabanı, günlük, VCS ve dizin adaylarını dene (yalnızca GET; yol yönlendirmeleri izlenmez; kanıt gizlenir)',
 'Probe bounded sensitive backup/config/directory candidates (redacted evidence)':'Sınırlı hassas yedek/yapılandırma/dizin adaylarını dene (gizlenmiş kanıt)',
 'Bounded, opt-in discovery of backup, configuration, database, log, VCS and directory candidates. Only GET is sent, redirects are not followed for classification, and only redacted evidence is retained.':'Yedek, yapılandırma, veritabanı, günlük, VCS ve dizin adaylarının sınırlı, isteğe bağlı keşfi. Yalnızca GET gönderilir, sınıflandırma için yönlendirmeler izlenmez ve yalnızca gizlenmiş kanıt saklanır.',
 'Candidates':'Adaylar','Tested':'Denenen','Omitted':'Atlanan','Soft-404 controls':'Soft-404 kontrolleri','Class':'Sınıf',
 'Backup file':'Yedek dosya','Archive':'Arşiv','Configuration file':'Yapılandırma dosyası','Database dump':'Veritabanı dökümü','Log file':'Günlük dosyası','VCS metadata':'VCS üst verisi','Server metadata':'Sunucu üst verisi','Directory':'Dizin',
 'Content signature':'İçerik imzası','Redirect':'Yönlendirme','Access control':'Erişim denetimi','HTML candidate':'HTML adayı',
 'Suppressed':'Bastırıldı','Soft-404 candidate':'Soft-404 adayı','Not matched':'Eşleşmedi',
 'ZIP archive':'ZIP arşivi','SQLite database':'SQLite veritabanı','PEM key or material':'PEM anahtarı veya materyali','SQL dump':'SQL dökümü','Plain text':'Düz metin','Binary':'İkili',
 'Matched a soft-404 control':'Bir soft-404 kontrolüyle eşleşti','Partial soft-404 match':'Kısmi soft-404 eşleşmesi','No stable soft-404 control':'Kararlı soft-404 kontrolü yok',
 'Redacted evidence and headers':'Gizlenmiş kanıt ve başlıklar','Content length':'İçerik uzunluğu','SHA-256 digest':'SHA-256 özeti','Truncated':'Kesildi',
 'Redacted body prefix (first bytes only)':'Gizlenmiş gövde öneki (yalnızca ilk baytlar)','No body prefix is retained for this content type.':'Bu içerik türü için gövde öneki saklanmaz.',
 'Response headers (allow-listed)':'Yanıt başlıkları (izin listesi)','No response headers were retained.':'Yanıt başlığı saklanmadı.',
 'Sensitive discovery is partial. Omitted candidates were not tested and are not clean.':'Hassas keşif kısmi. Atlanan adaylar denenmedi ve temiz sayılmaz.',
 'No sensitive file, backup, configuration, database, log, VCS or directory findings were reported.':'Hassas dosya, yedek, yapılandırma, veritabanı, günlük, VCS veya dizin bulgusu bildirilmedi.',
 'Suppressed candidates (not findings)':'Bastırılan adaylar (bulgu değildir)','Reason':'Neden','Similarity':'Benzerlik',
 'Sensitive discovery is diagnostic. A reported path indicates exposure of that path, not proof of exploitation, content access or data disclosure.':'Hassas keşif tanısaldır. Bildirilen bir yol, o yolun maruz kaldığını gösterir; istismar, içerik erişimi veya veri ifşası kanıtı değildir.'
});
const NATIVE_SENSITIVE_CLASSES={backup:'Backup file',archive:'Archive',config:'Configuration file',database:'Database dump',log:'Log file',vcs:'VCS metadata',server:'Server metadata',directory:'Directory'};
const NATIVE_SENSITIVE_DETECTIONS={content_signature:'Content signature',status:'HTTP status',redirect:'Redirect',access_control:'Access control',html_candidate:'HTML candidate'};
const NATIVE_SENSITIVE_CONFIDENCE={confirmed:'Confirmed',low:'Low',inconclusive:'Inconclusive'};
const NATIVE_SENSITIVE_SOFT404={suppressed:'Suppressed',candidate:'Soft-404 candidate',not_matched:'Not matched',unknown:'Unknown'};
const NATIVE_SENSITIVE_SIGNATURES={zip:'ZIP archive',sqlite:'SQLite database',pem:'PEM key or material',json:'JSON',xml:'XML',sql:'SQL dump',log:'Log file',html:'HTML',plain_text:'Plain text',binary:'Binary',unknown:'Unknown'};
const NATIVE_SENSITIVE_REASONS={soft404:'Matched a soft-404 control',soft404_partial:'Partial soft-404 match',control_unavailable:'No stable soft-404 control'};
function nativeSensitiveEvidence(finding){
  const evidence=finding?.evidence||{};
  const headers=Array.isArray(evidence.response_headers)?evidence.response_headers.map(row=>Array.isArray(row)?row.join(': '):String(row)):[];
  const facts=[['HTTP status',evidence.status==null?tr('Not reported yet'):String(evidence.status)],['Content type',evidence.content_type||tr('Not reported yet')],['Content length',evidence.content_length==null?tr('Not reported yet'):Number(evidence.content_length).toLocaleString()],['Content signature',tr(NATIVE_SENSITIVE_SIGNATURES[evidence.content_signature]||evidence.content_signature||'Unknown')],['Detection',tr(NATIVE_SENSITIVE_DETECTIONS[finding?.detection]||finding?.detection||'Unknown')],['SHA-256 digest',evidence.body_sha256||tr('Not reported yet')],['Truncated',tr(evidence.truncated?'Yes':'No')]];
  return `<details class="native-sensitive-evidence"><summary>${tr('Redacted evidence and headers')}</summary><dl class="native-sensitive-facts">${facts.map(([label,value])=>`<div><dt>${esc(tr(label))}</dt><dd class="mono">${esc(value)}</dd></div>`).join('')}</dl>${evidence.body_prefix!=null?`<p class="muted">${tr('Redacted body prefix (first bytes only)')}</p><pre>${esc(evidence.body_prefix)}</pre>`:`<p class="muted">${tr('No body prefix is retained for this content type.')}</p>`}${headers.length?`<p class="muted">${tr('Response headers (allow-listed)')}</p><pre>${esc(headers.join('\n'))}</pre>`:`<p class="muted">${tr('No response headers were retained.')}</p>`}${httpExchangeDetails(finding.http_exchange)}</details>`;
}
// Sensitive discovery rows are diagnostic exposure evidence: only redacted
// prefixes and allow-listed headers are rendered, never the stored body digest
// target or a full response.
function nativeSensitivePanel(section){
  if(!section)return '';
  const limits=section.limits||{},findings=Array.isArray(section.findings)?section.findings:[],suppressed=Array.isArray(section.suppressed)?section.suppressed:[];
  const status=String(section.status||'');
  const statusLabel=tr({complete:'Complete',partial:'Partial'}[status]||status||'Not reported yet');
  const metrics=[['Candidates',limits.candidates],['Tested',limits.tested],['Omitted',limits.omitted],['Soft-404 controls',limits.soft404_controls]];
  const rows=findings.map(finding=>{
    const evidence=finding.evidence||{};
    return `<tr><td class="mono">${esc(finding.url||tr('Not reported yet'))}</td><td>${esc(tr(NATIVE_SENSITIVE_CLASSES[finding.class]||finding.class||'Unknown'))}</td><td>${badge(finding.risk||'info')}</td><td>${esc(tr(NATIVE_SENSITIVE_CONFIDENCE[finding.confidence]||finding.confidence||'Unknown'))}</td><td>${esc(tr(NATIVE_SENSITIVE_SOFT404[finding.soft404]||finding.soft404||'Unknown'))}</td><td><span class="http-code http-${Math.floor(Number(evidence.status||0)/100)}">${esc(evidence.status==null?tr('Not reported yet'):evidence.status)}</span></td><td>${esc(evidence.content_type||tr('Not reported yet'))}</td><td class="mono">${evidence.content_length==null?tr('Not reported yet'):Number(evidence.content_length).toLocaleString()}</td><td>${esc(tr(NATIVE_SENSITIVE_SIGNATURES[evidence.content_signature]||evidence.content_signature||'Unknown'))}</td><td>${evidence.truncated?`<span class="badge warning">${tr('Truncated')}</span>`:`<span class="muted">${tr('No')}</span>`}</td><td>${nativeSensitiveEvidence(finding)}</td></tr>`;
  });
  const suppressedRows=suppressed.map(row=>`<tr><td class="mono">${esc(row.url||tr('Not reported yet'))}</td><td>${esc(tr(NATIVE_SENSITIVE_REASONS[row.reason]||row.reason||'Unknown'))}</td><td class="mono">${Number.isFinite(Number(row.similarity))?Number(row.similarity).toFixed(3):'—'}</td></tr>`);
  return `<details class="native-probe native-sensitive"><summary>${tr('Sensitive file and backup discovery')} · ${esc(statusLabel)} · ${findings.length} ${tr('findings')}</summary>
    <p class="muted">${tr('Bounded, opt-in discovery of backup, configuration, database, log, VCS and directory candidates. Only GET is sent, redirects are not followed for classification, and only redacted evidence is retained.')}</p>
    <div class="web-scan-summary-metrics">${metrics.map(([label,value])=>`<div><span>${esc(tr(label))}</span><strong class="mono">${Number.isFinite(Number(value))?Number(value).toLocaleString():tr('Not reported yet')}</strong></div>`).join('')}</div>
    ${status==='partial'?`<div class="notice warning">${icon('info')}<span>${tr('Sensitive discovery is partial. Omitted candidates were not tested and are not clean.')}</span></div>`:''}
    ${findings.length?table([tr('URL'),tr('Class'),tr('Risk'),tr('Confidence'),tr('Soft-404'),tr('HTTP status'),tr('Content type'),tr('Content length'),tr('Content signature'),tr('Truncated'),tr('Evidence')],rows,'native-sensitive-table'):`<p class="muted">${tr('No sensitive file, backup, configuration, database, log, VCS or directory findings were reported.')}</p>`}
    ${suppressed.length?`<details class="native-sensitive-suppressed"><summary>${tr('Suppressed candidates (not findings)')} · ${suppressed.length}</summary>${table([tr('URL'),tr('Reason'),tr('Similarity')],suppressedRows,'native-sensitive-suppressed-table')}</details>`:''}
    <p class="muted">${tr('Sensitive discovery is diagnostic. A reported path indicates exposure of that path, not proof of exploitation, content access or data disclosure.')}</p></details>`;
}
function nativeWebScanPanel(reports,context=''){return (reports||[]).map((report,index)=>`<section class="native-web-report"><h3>${tr('Cumo native web scanner')}</h3><p><span class="mono">${esc(report.origin)}</span> · ${date(report.assessed_at)} · ${badge(report.status)} · ${Number(report.requests)} ${tr('requests')} · ${Number(report.bytes)} bytes · ${Number(report.blocked)} ${tr('blocked')}</p>${(report.limitations||[]).map(text=>`<p class="muted" data-no-translate>${esc(text)}</p>`).join('')}${nativeSessionReport(report)}${nativeWebCoverage(report)}${nativeApiInventoryPanel(report.api)}${nativeBrowserPanel(report.browser)}${nativeVerificationPanel(report.verification)}${nativeMarkupPanel(report.markup)}${nativeSqlPanel(report.sql)}${nativeSqlDiffPanel(report.sql_diff)}${nativeTraversalPanel(report.traversal)}${nativeTemplatePanel(report.template)}${nativeNoSqlPanel(report.nosql)}${nativeSsrfPanel(report.ssrf)}${nativeXssPanel(report.xss)}${nativeStoredXssPanel(report.stored_xss)}${nativeCommandPanel(report.command)}${nativeLdapPanel(report.ldap)}${nativeXpathPanel(report.xpath)}${nativeXxePanel(report.xxe)}${nativeCrlfPanel(report.crlf)}${nativeAuthorizationPanel(report.authorization)}${nativeBflaPanel(report.bfla)}${nativeSensitivePanel(report.sensitive)}${report.checkpoint?.pending?.length&&context?button('native-web-resume',tr('Prepare continuation'),'play',false,context+' data-index="'+index+'"'):''}<h4>${tr('Discovered web surfaces')}</h4>${(report.surfaces||[]).map(surface=>`<p><strong>${esc(surface.source)}</strong> <span class="mono">${esc(surface.method)} ${esc(surface.path)}</span>${surface.inputs?.length?' · '+esc(surface.inputs.join(', ')):''}${surface.insertions?.length?' · '+tr('Typed inputs')+': '+esc(surface.insertions.map(item=>item.name+' ('+item.placement+')').join(', ')):''}${surface.password?' · '+tr('Password input observed'):''}</p>`).join('')}${(report.pages||[]).map(page=>`<details class="native-web-page"><summary><span class="mono">GET ${esc(page.path)}</span> · HTTP ${Number(page.status)} · ${esc(page.media_type)}${page.kind&&page.kind!=='page'?' · '+esc(page.kind):''}${page.catch_all?' · '+tr('Catch-all candidate'):''}${page.query_names?.length?' · '+esc(page.query_names.join(', ')):''}</summary>${page.session_generation?`<p>${tr('Session generation')}: ${Number(page.session_generation)}</p>`:''}<p>SHA-256: <span class="mono">${esc(page.body_hash||tr('Not assessed'))}</span></p>${page.template?`<p>${tr('Endpoint template')}: <span class="mono">${esc(page.template)}</span></p>`:''}${nativeChecksPanel(page.checks)}</details>`).join('')}</section>`).join('');}
function prepareNativeWebContinuation(element){
  const task=state.tasks.find(task=>task.id===element.dataset.task),service=task?.assets.find(asset=>asset.host===element.dataset.host)?.services.find(service=>service.port===Number(element.dataset.port)),report=service?.fingerprint?.web_scans?.[Number(element.dataset.index)];
  if(!report?.checkpoint?.pending?.length)throw new Error('No resumable web frontier was recorded');
  const config=task.advanced?.web_scanner||{};newScan('Web');const form=document.getElementById('scan-form');
  form.elements.name.value=('Web continuation · '+report.origin).slice(0,120);form.elements.targets.value=report.origin+(report.checkpoint.root||'/');form.elements.ports.value=String(service.port);form.elements.advanced_host_liveness.checked=false;
  form.elements.native_web_enabled.checked=true;form.elements.nuclei_enabled.checked=false;
  for(const [name,key] of [['pages','max_pages'],['requests','max_requests'],['depth','max_depth'],['seconds','max_seconds'],['queries','max_query_variants'],['templates','max_template_variants'],['retries','max_retries']])if(config[key]!=null)form.elements['native_web_'+name].value=config[key];
  form.elements.native_web_kib.value=Math.ceil((config.max_bytes||262144)/1024);
  for(const [name,key] of [['robots','discover_robots'],['sitemap','discover_sitemap'],['soft404','soft404_checks'],['sensitive_checks','sensitive_checks'],['redact_identifiers','redact_identifiers']])form.elements['native_web_'+name].checked=config[key]??(name==='redact_identifiers');
  form.elements.native_web_reflection_limit.value=config.max_reflection_checks||2;form.elements.native_web_reflection_checks.checked=!!config.reflection_checks&&!config.resume;
  form.elements.native_web_markup_limit.value=config.max_markup_checks||2;form.elements.native_web_markup_checks.checked=!!config.markup_checks&&!config.resume;
  form.elements.native_web_sql_limit.value=config.max_sql_checks||2;form.elements.native_web_sql_checks.checked=!!config.sql_checks&&!config.resume;form.elements.native_web_sql_diff_limit.value=config.max_sql_diff_checks||2;form.elements.native_web_sql_diff_checks.checked=!!config.sql_diff_checks&&!config.resume;form.elements.native_web_sql_timing_limit.value=config.max_sql_timing_checks||2;form.elements.native_web_sql_timing_checks.checked=!!config.sql_timing_checks&&!config.resume;
  for(const family of ['traversal','template','nosql','ssrf']){form.elements['native_web_'+family+'_limit'].value=config['max_'+family+'_checks']||2;form.elements['native_web_'+family+'_checks'].checked=!!config[family+'_checks']&&!config.resume;}
  form.elements.native_web_xss_execution_limit.value=config.max_xss_execution_checks||2;form.elements.native_web_xss_execution_checks.checked=!!config.xss_execution_checks&&!config.resume;
  form.elements.native_web_reviewed_build_sha256.value=(config.reviewed_build_sha256||[]).join('\n');
  form.elements.native_web_field_policies.value=config.field_policies?.length?JSON.stringify(config.field_policies):'';
  form.elements.native_web_authorization_limit.value=config.max_authorization_checks||2;form.elements.native_web_authorization_checks.checked=!!config.authorization_checks&&!config.resume;form.elements.native_web_authorization_expectations.value=JSON.stringify(config.authorization_expectations||[],null,2);form.elements.native_web_bfla_limit.value=config.max_bfla_checks||2;form.elements.native_web_bfla_checks.checked=!!config.bfla_checks&&!config.resume;form.elements.native_web_bfla_expectations.value=JSON.stringify(config.bfla_expectations||[],null,2);
  for(const family of ['stored_xss','command','ldap','xpath','xxe','crlf','redirect']){const limit=form.elements['native_web_'+family+'_limit'];if(limit)limit.value=config['max_'+family+'_checks']||(family==='stored_xss'||family==='xxe'?1:2);const checks=form.elements['native_web_'+family+'_checks'];if(checks)checks.checked=!!config[family+'_checks']&&!config.resume;}
  if(form.elements.native_web_stored_xss_fixtures)form.elements.native_web_stored_xss_fixtures.value=JSON.stringify(config.stored_xss_fixtures||[],null,2);
  if(form.elements.native_web_xxe_fixtures)form.elements.native_web_xxe_fixtures.value=JSON.stringify(config.xxe_fixtures||[],null,2);
  for(const name of ['allow_paths','deny_paths','redact_path_keys'])form.elements['native_web_'+name].value=(config[name]||[]).join('\n');
  form.elements.native_web_api_operations.value=config.max_api_operations||64;form.elements.native_web_api_get_discovery.checked=!!config.api_get_discovery;form.elements.native_web_api_get_paths.value=(config.api_get_paths||[]).join('\n');form.elements.native_web_api_catalogs.value=JSON.stringify(config.api_catalogs||[]);
  form.querySelector('.native-api-applied').innerHTML=(config.api_catalogs||[]).map(nativeApiCatalogPanel).join('');
  form.elements.native_web_resume.value=JSON.stringify(report.checkpoint);
  form.querySelector('.native-web-resume-notice').textContent=tr('Continuation rechecks selected metadata and controls. Review budgets and scope before creating a new task. Query values and masked pending paths cannot be resumed.');
  form.elements.ports.dispatchEvent(new Event('input',{bubbles:true}));updateScanSelection(form);
}
Object.assign(trText,{
 'Maximum stored-XSS fixtures':'Azami stored-XSS fixture sayısı',
 'Maximum command-signature insertion points':'Azami komut-imzası giriş noktası',
 'Maximum LDAP insertion points':'Azami LDAP giriş noktası',
 'Maximum XPath insertion points':'Azami XPath giriş noktası',
 'Maximum XML entity fixtures':'Azami XML varlık fixture sayısı',
 'Maximum CRLF insertion points':'Azami CRLF giriş noktası',
 'Verify stored script execution behind an operator-declared write/read fixture (never data extraction)':'Operatör tanımlı yazma/okuma fixture arkasında kayıtlı betik çalışmasını doğrula (asla veri çıkarma)',
 'Verify stable command-engine output signature (never injection proof)':'Kararlı komut motoru çıktı imzasını doğrula (asla enjeksiyon kanıtı)',
 'Verify stable LDAP directory-filter signature (never injection proof)':'Kararlı LDAP dizin filtresi imzasını doğrula (asla enjeksiyon kanıtı)',
 'Verify stable XPath signature (never injection proof)':'Kararlı XPath imzasını doğrula (asla enjeksiyon kanıtı)',
 'Verify local XML entity expansion behind an explicit fixture (no external entity or network)':'Açık fixture arkasında yerel XML varlık genişlemesini doğrula (harici varlık veya ağ yok)',
 'Verify CRLF-injected response headers (never exploitation proof)':'CRLF ile enjekte edilen yanıt başlıklarını doğrula (asla istismar kanıtı)',
 'Stored-XSS write/read fixtures (JSON array)':'Stored-XSS yazma/okuma fixture’ları (JSON dizisi)',
 'XML endpoint fixtures (JSON array)':'XML uç nokta fixture’ları (JSON dizisi)',
 'Stored-XSS and XML entity checks are disabled by default and require an operator-declared fixture. Stored checks write one inert marker payload through an approved one-use permit, read it back, execute it only in the isolated browser and require a successful restoration or a disposable declaration. XML checks send one local-entity document as a single multipart text/xml part; no external entity, network request or file path is sent. Neither family proves data access or exploitation.':'Stored-XSS ve XML varlık denetimleri varsayılan olarak kapalıdır ve operatör tanımlı fixture gerektirir. Stored denetimi onaylı tek kullanımlık izinle bir inert işaret yükü yazar, geri okur, yalnızca izole tarayıcıda çalıştırır ve başarılı geri yükleme veya disposable bildirimi ister. XML denetimi tek bir yerel varlık belgesini tek multipart text/xml parçası olarak gönderir; harici varlık, ağ isteği veya dosya yolu gönderilmez. Hiçbir aile veri erişimini veya istismarı kanıtlamaz.',
 'Stored-XSS fixtures':'Stored-XSS fixture sayısı',
 'Command-signature insertion points':'Komut-imzası giriş noktası',
 'LDAP insertion points':'LDAP giriş noktası',
 'XPath insertion points':'XPath giriş noktası',
 'XML entity fixtures':'XML varlık fixture sayısı',
 'CRLF insertion points':'CRLF giriş noktası',
 'Stored-XSS verification requires a fresh scan.':'Stored-XSS doğrulaması yeni tarama gerektirir.',
 'Stored-XSS verification requires anonymous native discovery. Clear the sessions first.':'Stored-XSS doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'Command-signature verification requires a fresh scan.':'Komut-imzası doğrulaması yeni tarama gerektirir.',
 'Command-signature verification requires anonymous native discovery. Clear the sessions first.':'Komut-imzası doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'LDAP verification requires a fresh scan.':'LDAP doğrulaması yeni tarama gerektirir.',
 'LDAP verification requires anonymous native discovery. Clear the sessions first.':'LDAP doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'XPath verification requires a fresh scan.':'XPath doğrulaması yeni tarama gerektirir.',
 'XPath verification requires anonymous native discovery. Clear the sessions first.':'XPath doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'XML entity verification requires a fresh scan.':'XML varlık doğrulaması yeni tarama gerektirir.',
 'XML entity verification requires anonymous native discovery. Clear the sessions first.':'XML varlık doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'CRLF verification requires a fresh scan.':'CRLF doğrulaması yeni tarama gerektirir.',
 'CRLF verification requires anonymous native discovery. Clear the sessions first.':'CRLF doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'Stored-XSS ledger':'Stored-XSS defteri','confirmed stored executions':'doğrulanmış kayıtlı çalıştırma','declared fixtures':'bildirilen fixture',
 'Command-engine ledger':'Komut motoru defteri','confirmed signatures':'doğrulanmış imza',
 'CRLF header-injection ledger':'CRLF başlık enjeksiyonu defteri','confirmed injected headers':'doğrulanmış enjekte başlık',
 'LDAP directory ledger':'LDAP dizin defteri','confirmed directory signatures':'doğrulanmış dizin imzası',
 'XPath ledger':'XPath defteri','confirmed XPath signatures':'doğrulanmış XPath imzası',
 'XML entity ledger':'XML varlık defteri','confirmed expansions':'doğrulanmış genişleme',
 'Round':'Tur','Probe A':'Sonda A','Probe B':'Sonda B','Document':'Belge','Payload':'Yük','write':'yazma','read-back':'geri okuma','attempt':'deneme',
 'Restoration':'Geri yükleme','Restoration succeeded':'Geri yükleme başarılı','Restoration failed':'Geri yükleme başarısız','Restoration not run':'Geri yükleme çalıştırılmadı','Disposable fixture':'Disposable fixture',
 'Marker read back':'İşaret geri okundu','Oracle fired':'Oracle tetiklendi','Raw entity echoed':'Ham varlık yansıtıldı','Entity expansion observed':'Varlık genişlemesi gözlendi','Injected header observed':'Enjekte başlık gözlendi',
 'XML part':'XML parçası','Stored execution observed':'Kayıtlı çalıştırma gözlendi','Partial execution':'Kısmi çalıştırma','Not stored':'Kaydedilmedi','Restoration required':'Geri yükleme gerekli',
 'Command-engine signature':'Komut motoru imzası','Signature (partial)':'İmza (kısmi)','No signature':'İmza yok','Directory signature':'Dizin imzası','XPath signature':'XPath imzası','Entity expansion':'Varlık genişlemesi','Expansion observed (partial)':'Genişleme gözlendi (kısmi)','No expansion':'Genişleme yok','Injected header':'Enjekte başlık','Header observed (partial)':'Başlık gözlendi (kısmi)','No injected header':'Enjekte başlık yok',
 'Shell syntax error':'Kabuk sözdizimi hatası','Command not found':'Komut bulunamadı','Windows shell error':'Windows kabuk hatası','PowerShell error':'PowerShell hatası',
 'Java LDAP error':'Java LDAP hatası','OpenLDAP error':'OpenLDAP hatası','.NET directory error':'.NET dizin hatası','Python LDAP error':'Python LDAP hatası','LDAP protocol error':'LDAP protokol hatası','Invalid filter or DN':'Geçersiz filtre veya DN',
 'Java XPath error':'Java XPath hatası','.NET XPath error':'.NET XPath hatası','libxml2 XPath error':'libxml2 XPath hatası','XPath syntax error':'XPath sözdizimi hatası','XPath evaluation error':'XPath değerlendirme hatası','Result differential':'Sonuç farkı'
});
Object.assign(trText,{
 "Body budget (KiB)":"Gövde bütçesi (KiB)",
 "Time budget (seconds)":"Süre bütçesi (saniye)",
 "Query variants per parameter set":"Parametre grubu başına query çeşidi",
 "Paths per endpoint template":"Uç nokta şablonu başına yol",
 "Retries for transient HTTP status":"Geçici HTTP durumu için tekrar",
 "Discovery and path policy":"Keşif ve yol politikası",
 "Read origin-root robots.txt and respect its rules":"Origin kökündeki robots.txt dosyasını oku ve kurallarına uy",
 "Read origin-root sitemap.xml and same-origin indexes":"Origin kökündeki sitemap.xml ve aynı origin indekslerini oku",
 "Compare two missing-path controls for catch-all responses":"Genel yanıtlar için iki eksik yol kontrolünü karşılaştır",
 "Mask path identifiers in stored evidence":"Kayıtlı kanıtta yol tanımlayıcılarını maskele",
 "Metadata options explicitly permit origin-root metadata requests. Application links still obey the selected URL subtree and path rules. Query values are never stored; query discovery is off at zero. Forms and action-like URLs are not submitted.":"Metadata seçenekleri origin köküne metadata isteğine açıkça izin verir. Uygulama bağlantıları seçili URL alt ağacına ve yol kurallarına uyar. Query değerleri saklanmaz; sıfırda query keşfi kapalıdır. Formlar ve işlem niteliğindeki URL’ler gönderilmez.",
 "Allowed path prefixes (one per line; empty allows all)":"İzin verilen yol önekleri (satır başına bir; boşsa tümü)",
 "Excluded path prefixes (one per line; exclusions win)":"Dışlanan yol önekleri (satır başına bir; dışlamalar öncelikli)",
 "Additional sensitive path keys (one per line)":"Ek hassas yol anahtarları (satır başına bir)",
 "Earlier coverage gaps":"Önceki kapsam eksikleri",
 "Discovery coverage":"Keşif kapsamı",
 "Candidate evaluations":"Aday değerlendirmeleri",
 "Duplicates":"Tekrarlar",
 "Excluded by scope":"Kapsam dışında",
 "Excluded by path policy":"Yol politikasının dışında",
 "Excluded by robots":"Robots kuralının dışında",
 "Queries not followed":"İzlenmeyen query adayları",
 "Query limit":"Query sınırı",
 "Depth limit":"Derinlik sınırı",
 "Frontier limit":"Kuyruk sınırı",
 "Template limit":"Şablon sınırı",
 "Retry requests":"Tekrar istekleri",
 "Failed requests":"Başarısız istekler",
 "Catch-all candidates":"Genel yanıt adayları",
 "Pending candidates":"Bekleyen adaylar",
 "Not resumable":"Sürdürülemeyen adaylar",
 "Counters describe this run. Template admission counts include earlier continuation runs. Catch-all matches are candidates, not vulnerability or route-existence proof.":"Sayaçlar bu çalışmayı gösterir. Şablon kabul sayıları önceki devam çalışmalarını da içerir. Genel yanıt eşleşmeleri adaydır; zafiyet veya yol varlığı kanıtı değildir.",
 "Prepare continuation":"Devam taramasını hazırla",
 "Catch-all candidate":"Genel yanıt adayı",
 "Endpoint template":"Uç nokta şablonu",
 "Continuation rechecks selected metadata and controls. Review budgets and scope before creating a new task. Query values and masked pending paths cannot be resumed.":"Devam taraması seçili metadata ve kontrolleri tekrar değerlendirir. Yeni görev oluşturmadan önce bütçeyi ve kapsamı gözden geçirin. Query değerleri ve maskelenen bekleyen yollar sürdürülemez.",
 'Cumo native web scanner':'Cumo yerel web tarayıcısı',
 'Independent of Nuclei. Bounded same-origin discovery and passive checks, with optional isolated browser execution. Forms and injection verification are not executed. Explicit live sessions can be used for static GET discovery.':'Nuclei’den bağımsızdır. Sınırlı, aynı origin üzerinde GET keşfi, form/girdi envanteri ve pasif cookie/başlık kontrolleri yapar. Form gönderimi, JavaScript çalıştırma ve enjeksiyon doğrulaması henüz uygulanmadı.',
 "Maximum pages":"En fazla sayfa","Maximum requests":"En fazla istek","Maximum depth":"En fazla derinlik",
 'Maximum query verification insertion points':'En fazla sorgu doğrulama giriş noktası',
 'Compare benign baseline/control/test query markers (unconfirmed only)':'Zararsız baseline/control/test sorgu işaretlerini karşılaştır (yalnızca doğrulanmamış)',
 'Compare benign query baseline/control/test markers':'Zararsız sorgu baseline/control/test işaretlerini karşılaştır',
 'Query verification insertion points':'Sorgu doğrulama giriş noktaları',
 'Query verification requires a fresh scan.':'Sorgu doğrulaması yeni bir tarama gerektirir.',
 'Query verification requires anonymous native discovery. Clear the sessions first.':'Sorgu doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'Query verification ledger':'Sorgu doğrulama defteri',
 'candidate insertion points':'aday giriş noktası','evaluated':'değerlendirildi','omitted':'atlandı',
 'Baseline':'Başlangıç','Control':'Kontrol','Test':'Test','Evidence hash':'Kanıt özeti',
 'Reflected (unconfirmed)':'Yansıdı (doğrulanmamış)','Not reflected':'Yansımadı','Inconclusive':'Belirsiz',
 'Unstable baseline/control':'Kararsız başlangıç/kontrol','Unassessed':'Değerlendirilmedi','Unconfirmed':'Doğrulanmamış','Confirmed':'Doğrulandı',
 'complete':'tam','incomplete':'eksik',
 'Reflection and response differences are unconfirmed observations. Confirmed verification is not available in this increment, and these rows never establish XSS, SQL injection or any vulnerability.':'Yansıma ve yanıt farkları doğrulanmamış gözlemlerdir. Bu sürümde doğrulanmış sonuç üretilmez; bu satırlar XSS, SQL enjeksiyonu veya herhangi bir zafiyet kanıtı oluşturmaz.',
 'Maximum reflected-markup insertion points':'En fazla yansıtılmış işaretleme giriş noktası',
 'Verify reflected HTML element markup only (never script execution)':'Yalnızca yansıtılmış HTML öğe işaretlemesini doğrula (betik yürütmeyi asla)',
 'Verify reflected HTML element markup (script execution not verified)':'Yansıtılmış HTML öğe işaretlemesini doğrula (betik yürütme doğrulanmadı)',
 'Reflected-markup verification requires a fresh scan.':'Yansıtılmış işaretleme doğrulaması yeni bir tarama gerektirir.',
 'Reflected-markup verification requires anonymous native discovery. Clear the sessions first.':'Yansıtılmış işaretleme doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'Reflected-markup insertion points':'Yansıtılmış işaretleme giriş noktaları',
 'Reflected markup ledger':'Yansıtılmış işaretleme defteri',
 'confirmed markup reflections':'doğrulanmış işaretleme yansıması',
 'Payload observed':'Yük gözlendi',
 'Reflected markup (confirmed)':'Yansıtılmış işaretleme (doğrulandı)','Reflected (unconfirmed)':'Yansıdı (doğrulanmamış)',
 'Confirmed (markup only)':'Doğrulandı (yalnızca işaretleme)',
 'Element markup':'Öğe işaretlemesi','Attribute context':'Öznitelik bağlamı','Raw-text context':'Ham metin bağlamı','Comment context':'Yorum bağlamı','CDATA context':'CDATA bağlamı','Other context':'Diğer bağlam',
 'A confirmed row means two independent benign probes were reflected verbatim as HTML element markup. Script execution, XSS, SQL injection and every other vulnerability remain unverified. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız zararsız denemenin HTML öğe işaretlemesi olarak birebir yansıtıldığı anlamına gelir. Betik yürütme, XSS, SQL enjeksiyonu ve diğer tüm zafiyetler doğrulanmamıştır. Yük veya yanıt gövdesi saklanmaz.',
 'Verify stable SQL error-signature reflection (never injection proof)':'Kararlı SQL hata imzası yansımasını doğrula (asla enjeksiyon kanıtı değil)',
 'Verify stable SQL error-signature reflection (injection unverified)':'Kararlı SQL hata imzası yansımasını doğrula (enjeksiyon doğrulanmadı)',
 'SQL error-signature verification requires a fresh scan.':'SQL hata imzası doğrulaması yeni bir tarama gerektirir.',
 'SQL error-signature verification requires anonymous native discovery. Clear the sessions first.':'SQL hata imzası doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'SQL error-signature insertion points':'SQL hata imzası giriş noktaları',
 'SQL error-signature ledger':'SQL hata imzası defteri',
 'confirmed SQL error signatures':'doğrulanmış SQL hata imzası',
 'SQL error signature':'SQL hata imzası','Error signature (partial)':'Hata imzası (kısmi)','No error signature':'Hata imzası yok',
 'SQL syntax error':'SQL söz dizimi hatası','Unclosed quotation':'Kapatılmamış tırnak','SQLite error':'SQLite hatası','Oracle error':'Oracle hatası','PostgreSQL error':'PostgreSQL hatası','MySQL error':'MySQL hatası','ODBC error':'ODBC hatası','SQL client exception':'SQL istemci istisnası',
 'A confirmed row means two independent benign probes produced the same stable SQL error-signature reflection on a query input while controls did not. It is an error-disclosure indicator, not proof of injection, exploitation or data access. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız zararsız denemenin bir sorgu girdisinde aynı kararlı SQL hata imzası yansımasını ürettiğini, kontrollerin ise üretmediğini gösterir. Bu bir hata ifşası göstergesidir; enjeksiyon, sömürü veya veri erişimi kanıtı değildir. Yük veya yanıt gövdesi saklanmaz.',
 'Verify stable sensitive-file signature after traversal-shaped values (never file-access proof)':'Geçiş şekilli değerlerden sonra kararlı hassas dosya imzasını doğrula (asla dosya erişimi kanıtı değil)',
 'Verify evaluated template expression reflection (never injection proof)':'Değerlendirilmiş şablon ifadesi yansımasını doğrula (asla enjeksiyon kanıtı değil)',
 'Verify stable NoSQL/XML error-signature reflection (never injection proof)':'Kararlı NoSQL/XML hata imzası yansımasını doğrula (asla enjeksiyon kanıtı değil)',
 'Verify stable metadata-endpoint fingerprint after host-shaped values (never SSRF proof; no external request)':'Ana makine şekilli değerlerden sonra kararlı metadata uç noktası parmak izini doğrula (asla SSRF kanıtı değil; dış istek yok)',
 'Traversal verification requires a fresh scan.':'Geçiş doğrulaması yeni bir tarama gerektirir.',
 'Traversal verification requires anonymous native discovery. Clear the sessions first.':'Geçiş doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'Template verification requires a fresh scan.':'Şablon doğrulaması yeni bir tarama gerektirir.',
 'Template verification requires anonymous native discovery. Clear the sessions first.':'Şablon doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'NoSQL/XML verification requires a fresh scan.':'NoSQL/XML doğrulaması yeni bir tarama gerektirir.',
 'NoSQL/XML verification requires anonymous native discovery. Clear the sessions first.':'NoSQL/XML doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'SSRF verification requires a fresh scan.':'SSRF doğrulaması yeni bir tarama gerektirir.',
 'SSRF verification requires anonymous native discovery. Clear the sessions first.':'SSRF doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'Maximum traversal insertion points':'Azami geçiş giriş noktası','Maximum template-evaluation insertion points':'Azami şablon değerlendirme giriş noktası','Maximum NoSQL/XML insertion points':'Azami NoSQL/XML giriş noktası','Maximum SSRF insertion points':'Azami SSRF giriş noktası',
 'Traversal insertion points':'Geçiş giriş noktaları','Template-evaluation insertion points':'Şablon değerlendirme giriş noktaları','NoSQL/XML insertion points':'NoSQL/XML giriş noktaları','SSRF insertion points':'SSRF giriş noktaları',
 'Traversal ledger':'Geçiş defteri','Template-evaluation ledger':'Şablon değerlendirme defteri','NoSQL/XML error ledger':'NoSQL/XML hata defteri','SSRF metadata ledger':'SSRF metadata defteri',
 'confirmed file signatures':'doğrulanmış dosya imzası','confirmed evaluations':'doğrulanmış değerlendirme','confirmed error signatures':'doğrulanmış hata imzası','confirmed metadata fingerprints':'doğrulanmış metadata parmak izi',
 'Sensitive-file signature':'Hassas dosya imzası','File signature (partial)':'Dosya imzası (kısmi)','No file signature':'Dosya imzası yok','INI file signature':'INI dosya imzası','Account-file signature':'Hesap dosyası imzası',
 'Evaluated expression':'Değerlendirilmiş ifade','Expression observed (partial)':'İfade gözlendi (kısmi)','Not evaluated':'Değerlendirilmedi','Evaluated result observed':'Değerlendirilmiş sonuç gözlendi',
 'Database error signature':'Veritabanı hata imzası','No error signature':'Hata imzası yok','MongoDB error':'MongoDB hatası','Document-database error':'Belge veritabanı hatası','XML parser error':'XML ayrıştırıcı hatası','Driver exception':'Sürücü istisnası',
 'Metadata fingerprint':'Metadata parmak izi','Fingerprint observed (partial)':'Parmak izi gözlendi (kısmi)','No fingerprint':'Parmak izi yok','AWS metadata document':'AWS metadata belgesi','Instance-metadata document':'Örnek metadata belgesi','IAM credential document':'IAM kimlik belgesi',
 'A confirmed row means two independent traversal-shaped probes produced one stable known sensitive-file signature on a query input while controls did not. It is a file-exposure indicator, not proof of file access, traversal exploitation or data disclosure. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız geçiş şekilli denemenin bir sorgu girdisinde kontrollerde olmayan tek bir kararlı hassas dosya imzası ürettiğini gösterir. Bu bir dosya ifşası göstergesidir; dosya erişimi, geçiş sömürüsü veya veri ifşası kanıtı değildir. Yük veya yanıt gövdesi saklanmaz.',
 'A confirmed row means two independent expression probes both reflected the evaluated result while controls contained neither the raw probe nor the evaluated token. It is a template-evaluation indicator, not proof of injection, code execution or data access. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız ifade denemesinin de değerlendirilmiş sonucu yansıttığını, kontrollerin ise ne ham denemeyi ne de değerlendirilmiş belirteci içerdiğini gösterir. Bu bir şablon değerlendirme göstergesidir; enjeksiyon, kod yürütme veya veri erişimi kanıtı değildir. Yük veya yanıt gövdesi saklanmaz.',
 'A confirmed row means two independent probes produced the same stable NoSQL/XML error-class signature on a query input while controls did not. It is an error-disclosure indicator, not proof of injection or data access. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız denemenin bir sorgu girdisinde kontrollerde olmayan aynı kararlı NoSQL/XML hata sınıfı imzasını ürettiğini gösterir. Bu bir hata ifşası göstergesidir; enjeksiyon veya veri erişimi kanıtı değildir. Yük veya yanıt gövdesi saklanmaz.',
 'A confirmed row means two independent host-shaped probes produced the same stable metadata-endpoint fingerprint on a query input while controls did not. No external request is ever sent. It is an indicator, not proof of SSRF, metadata access or credential exposure. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız ana makine şekilli denemenin bir sorgu girdisinde kontrollerde olmayan aynı kararlı metadata uç noktası parmak izini ürettiğini gösterir. Hiçbir dış istek gönderilmez. Bu bir göstergedir; SSRF, metadata erişimi veya kimlik bilgisi ifşası kanıtı değildir. Yük veya yanıt gövdesi saklanmaz.',
 'Verify declared role/object authorization expectations (never data-access proof)':'Bildirilen rol/nesne yetkilendirme beklentilerini doğrula (asla veri erişimi kanıtı değil)',
 'Authorization-expectation verification requires a fresh scan.':'Yetkilendirme beklentisi doğrulaması yeni bir tarama gerektirir.',
 'Authorization-expectation verification requires at least two session references.':'Yetkilendirme beklentisi doğrulaması en az iki oturum referansı gerektirir.',
 'Authorization-expectation checks':'Yetkilendirme beklentisi denetimleri',
 'Authorization expectations (JSON array)':'Yetkilendirme beklentileri (JSON dizisi)',
 'Each expectation names one retained GET path, either allowed_roles or denied_roles (exactly one list), and an optional contains success marker. Optional objects declare a stable operator object_id label, the owner_role and one unique marker per probed role (at most 8). The owner request must prove the object first and a non-owner body must carry its own marker and differ from the anonymous and login/error baselines; response similarity is never evidence. Nothing is inferred and no object id is guessed. No POST or mutation is sent. A confirmed expectation violation does not prove data access, privilege escalation or BOLA/IDOR.':'Her beklenti, korunan bir GET yolunu, allowed_roles veya denied_roles listelerinden yalnızca birini ve isteğe bağlı bir contains başarı işaretini adlandırır. İsteğe bağlı objects, kararlı bir operatör object_id etiketi, owner_role ve denetlenen her rol için benzersiz bir işaret (en fazla 8) bildirir. Önce sahip isteği nesnenin varlığını kanıtlamalı; sahip olmayan yanıt kendi işaretini taşımalı ve anonim ile giriş/hata temellerinden farklı olmalıdır; yalnızca yanıt benzerliği kanıt değildir. Hiçbir şey çıkarılmaz ve nesne kimliği tahmin edilmez. POST veya değişiklik gönderilmez. Doğrulanmış bir beklenti ihlali veri erişimi, yetki yükseltme veya BOLA/IDOR kanıtı değildir.',
 'Authorization expectations':'Yetkilendirme beklentileri',
 'Authorization-expectation ledger':'Yetkilendirme beklentisi defteri',
 'denied_observed':'Reddedildi gözlendi','allowed_observed':'İzin verildi gözlendi','unexpectedly_allowed':'Beklenmedik izin','unexpectedly_denied':'Beklenmedik ret','inconclusive':'Sonuçsuz','unassessed':'Değerlendirilmedi',
 'A confirmed row means a declared role/object expectation was not met. For object rows a violation also required owner proof and the role-specific object marker with a body different from the anonymous and login/error baselines; an identical login/error page is never evidence. It does not establish data access, privilege escalation, BOLA/IDOR or any other vulnerability. No object marker, body, secret, cookie or session id is retained.':'Doğrulanmış satır, bildirilen bir rol/nesne beklentisinin karşılanmadığı anlamına gelir. Nesne satırlarında ihlal ayrıca sahip kanıtı, role özgü nesne işareti ve anonim ile giriş/hata temellerinden farklı bir gövde gerektirir; aynı giriş/hata sayfası asla kanıt değildir. Veri erişimi, yetki yükseltme, BOLA/IDOR veya başka bir zafiyet kanıtı değildir. Nesne işareti, gövde, sır, çerez veya oturum kimliği saklanmaz.',
 'Role':'Rol','Declaration':'Bildirim','Outcome':'Sonuç','Object':'Nesne','Object marker observed':'Nesne işareti gözlendi','Owner proof':'Sahip kanıtı','Login/error baseline hash':'Giriş/hata temel özeti','Object fixtures':'Nesne fikstürleri',
 'candidates':'aday','violations':'ihlal','Login form':'Giriş formu','Success marker observed':'Başarı işareti gözlendi','Success marker declared':'Başarı işareti bildirildi','Observation':'Gözlem','Baseline hash':'Temel özet','allowed':'izin verildi','denied':'reddedildi','yes':'evet','no':'hayır',
 'Denied observed':'Reddedildi gözlendi','Allowed observed':'İzin verildi gözlendi','Unexpectedly allowed':'Beklenmedik izin','Unexpectedly denied':'Beklenmedik ret',
 'confirmed':'doğrulanmış','unconfirmed':'doğrulanmamış',
 'Discovered web surfaces':'Keşfedilen web yüzeyleri','Typed inputs':'Tipli girdiler','Password input observed':'Parola girdisi gözlendi',
 'requests':'istek','blocked':'engellendi',
 'Maximum XSS execution insertion points':'Azami XSS yürütme giriş noktası',
 'Verify script execution in an isolated browser with inert markers (never data extraction)':'Yalıtılmış tarayıcıda etkisiz işaretlerle betik yürütmeyi doğrula (asla veri çıkarımı değil)',
 'Verify script execution in an isolated browser with inert markers (no data extraction)':'Yalıtılmış tarayıcıda etkisiz işaretlerle betik yürütmeyi doğrula (veri çıkarımı yok)',
 'XSS execution requires a fresh scan.':'XSS yürütme doğrulaması yeni bir tarama gerektirir.',
 'XSS execution requires anonymous native discovery. Clear the sessions first.':'XSS yürütme doğrulaması anonim yerel keşif gerektirir. Önce oturumları temizleyin.',
 'XSS execution insertion points':'XSS yürütme giriş noktaları',
 'XSS execution ledger':'XSS yürütme defteri',
 'confirmed executions':'doğrulanmış yürütme',
 'Executed in isolated browser':'Yalıtılmış tarayıcıda yürütüldü','DOM execution observed':'DOM yürütmesi gözlendi','Blocked by CSP':'CSP tarafından engellendi','Partial execution':'Kısmi yürütme','Reflected, not executed':'Yansıdı, yürütülmedi',
 'Oracle fired':'Oracle tetiklendi','Oracle observations':'Oracle gözlemleri','CSP violations':'CSP ihlalleri','CSP violation':'CSP ihlali',
 'A confirmed row means both independent inert markers executed in the isolated browser with stable marker-free controls. Execution proof uses an inert marker only: no cookie, storage value, DOM text or page data is read and no data extraction or exploitation payload is used. No payload or response body is retained.':'Doğrulanmış satır, iki bağımsız etkisiz işaretin yalıtılmış tarayıcıda kararlı ve işaretsiz kontrollerle yürütüldüğü anlamına gelir. Yürütme kanıtı yalnızca etkisiz bir işaret kullanır: çerez, depolama değeri, DOM metni veya sayfa verisi okunmaz; veri çıkarımı veya sömürü yükü kullanılmaz. Yük veya yanıt gövdesi saklanmaz.'
});
function nativeScanOptions(fields){return {web_scanner:nativeWebScanOptions(fields),discovery_profile:fields.has('advanced_extended_checks')?String(fields.get('advanced_discovery_profile')||''):'',sap_control:fields.has('advanced_extended_checks')&&fields.has('advanced_sap_control'),arp_discovery:fields.has('advanced_arp_discovery'),dns_record_types:fields.has('advanced_extended_checks')?String(fields.get('advanced_dns_record_types')||'').split(/[,\s]+/).filter(Boolean).map(s=>s.toUpperCase()):[],...Object.fromEntries(['tcp','host_liveness','udp','icmp_ping','mdns','upnp','netbios','llmnr','os_fingerprinting','fid','cdn_waf','exclude_printers','local_neighbor','trace_route','extended_checks','afp_guest_inventory','mms_identify','cics_inventory','netbus_inventory','netbus_anonymous_check','teamspeak2_guest_inventory','irc_guest_inventory','smb_inventory','smb_server_inventory','smb_account_inventory','smb_service_inventory','smb_registry_inventory','profinet_cm_lookup','ntp_monitor_inventory','http_readonly_vulnerability_checks','http_put_probe','http_mutation_checks','secret_extraction','execution_checks','disruption_checks','intrusive_mutation','fuzz_checks','exploit_checks','brute_force','omp_target_inventory','metasploit_info_inventory','local_broadcast_discovery','external_service_queries'].map(key=>[key,fields.has('advanced_'+key)])),udp_ports:fields.get('advanced_udp_ports')||'53,123,161',trace_port:Number(fields.get('advanced_trace_port')||33434),trace_hops:Number(fields.get('advanced_trace_hops')||16),sip_user_candidates:fields.has('advanced_extended_checks')?String(fields.get('advanced_sip_user_candidates')||'').split(/[,\s]+/).filter(Boolean):[],kerberos_realm:fields.has('advanced_extended_checks')?String(fields.get('advanced_kerberos_realm')||'').trim():'',kerberos_user_candidates:fields.has('advanced_extended_checks')?String(fields.get('advanced_kerberos_user_candidates')||'').split(/[,\s]+/).filter(Boolean):[],oracle_sid:fields.has('advanced_extended_checks')?String(fields.get('advanced_oracle_sid')||'').trim():'',oracle_user_candidates:fields.has('advanced_extended_checks')?String(fields.get('advanced_oracle_user_candidates')||'').split(/[,\s]+/).filter(Boolean):[],domino_user_candidates:fields.has('advanced_extended_checks')?String(fields.get('advanced_domino_user_candidates')||'').split(/[,\n]+/).map(s=>s.trim()).filter(Boolean):[],dns_zone:fields.has('advanced_extended_checks')?String(fields.get('advanced_dns_zone')||'').trim():'',ldap_search_base:fields.has('advanced_extended_checks')?String(fields.get('advanced_ldap_search_base')||'').trim():'',http_put_path:fields.has('advanced_http_put_probe')?String(fields.get('advanced_http_put_path')||'').trim():'',http_metadata_paths:fields.has('advanced_extended_checks')?String(fields.get('advanced_http_metadata_paths')||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean):[],http_virtual_hosts:fields.has('advanced_extended_checks')?String(fields.get('advanced_http_virtual_hosts')||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean):[],socks_echo_target:fields.has('advanced_extended_checks')?String(fields.get('advanced_socks_echo_target')||'').trim():'',pjl_ready_message:fields.has('advanced_extended_checks')?String(fields.get('advanced_pjl_ready_message')||'').trim():'',execution_command:fields.has('advanced_execution_checks')?String(fields.get('advanced_execution_command')||'').trim():'',ssh_userauth_username:fields.has('advanced_extended_checks')?String(fields.get('advanced_ssh_userauth_username')||'').trim():'',ssh_userauth_public_key:fields.has('advanced_extended_checks')?String(fields.get('advanced_ssh_userauth_public_key')||'').trim():'',ssh_userauth_hostkey:fields.has('advanced_extended_checks')?String(fields.get('advanced_ssh_userauth_hostkey')||'').trim():'',nrpe_checks:fields.has('advanced_extended_checks')?String(fields.get('advanced_nrpe_checks')||'').split(/[,\s]+/).filter(Boolean):[],ftp_data_ports:fields.has('advanced_extended_checks')?String(fields.get('advanced_ftp_data_ports')||'').split(/[,\s]+/).filter(Boolean).map(Number):[],known_tls_fingerprints:String(fields.get('advanced_known_tls_fingerprints')||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean),dns_candidates:fields.has('advanced_extended_checks')?String(fields.get('advanced_dns_candidates')||'').split(/[,\s]+/).filter(Boolean):[],dns_ipv6_scope:fields.has('advanced_extended_checks')?String(fields.get('advanced_dns_ipv6_scope')||'').trim():'',irc_channels:fields.has('advanced_extended_checks')?String(fields.get('advanced_irc_channels')||'').split(/[,\s]+/).filter(Boolean):[],tftp_filenames:fields.has('advanced_extended_checks')?String(fields.get('advanced_tftp_filenames')||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean):[],tftp_transfer_ports:fields.has('advanced_extended_checks')?String(fields.get('advanced_tftp_transfer_ports')||'').split(/[,\s]+/).filter(Boolean).map(Number):[],smb_share:fields.has('advanced_extended_checks')?String(fields.get('advanced_smb_share')||'').trim():'',smb_directory:fields.has('advanced_extended_checks')?String(fields.get('advanced_smb_directory')||'').trim():'',informix_instance:fields.has('advanced_extended_checks')?String(fields.get('advanced_informix_instance')||'').trim():'',informix_database:fields.has('advanced_extended_checks')?String(fields.get('advanced_informix_database')||'').trim():'',informix_query:fields.has('advanced_extended_checks')?String(fields.get('advanced_informix_query')||'').trim():'',coap_resource:fields.has('advanced_extended_checks')?(fields.get('advanced_coap_resource')||'/.well-known/core'):'/.well-known/core',external_service_endpoint:fields.has('advanced_external_service_queries')?String(fields.get('advanced_external_service_endpoint')||'').trim():'',external_service_api_key:fields.has('advanced_external_service_queries')?String(fields.get('advanced_external_service_api_key')||'').trim():'',external_service_aux:fields.has('advanced_external_service_queries')?String(fields.get('advanced_external_service_aux')||'').trim():'',wake_on_lan_mac:fields.has('advanced_local_broadcast_discovery')?String(fields.get('advanced_wake_on_lan_mac')||'').trim():'',wake_on_lan_broadcast:fields.has('advanced_local_broadcast_discovery')?String(fields.get('advanced_wake_on_lan_broadcast')||'').trim():''};}
function initializeNativeTargetPlanning(form){
  const targets=form.querySelector('[name=targets]');if(!targets)return;
  const panel=document.createElement('details');panel.className='native-target-planner';
  panel.innerHTML=`<summary>Prepare targets from XML, observed paths or IPv6 identifiers</summary><p>Preview up to 128 candidates locally. This creates no scan task and sends no network requests.</p><div class="field"><label>Preparation method<select data-plan="mode"><option value="xml">Import up hosts from XML</option><option value="observed_path">Import observed hops from native path JSON</option><option value="ipv6_eui64">IPv6 modified EUI-64 from MAC addresses</option><option value="ipv4_in_ipv6">Embed IPv4 in an IPv6 network</option><option value="ipv6_suffixes">Combine IPv6 suffixes with a network</option></select></label></div><div class="field"><label>IPv6 network prefixes (up to 8)<input data-plan="prefix" maxlength="640" placeholder="2001:db8:1::/64"></label></div><div class="field"><label>Explicit input values, XML or path JSON<textarea data-plan="values" maxlength="32768" rows="4" spellcheck="false" placeholder="Paste host XML, native network-path JSON, MAC addresses, IPv4 addresses or hexadecimal suffixes"></textarea></label><small>Use one value per line, or paste XML/native path JSON. Separate up to eight prefixes with commas. IPv4 input also accepts /25–/32 networks, within the 128-candidate total. XML filters apply to imported status metadata; path JSON imports observed hops only. Generated IPv6 addresses are candidates; modern hosts may use privacy identifiers.</small></div><div data-plan="xml-options"><div class="field"><label>XML host state<select data-plan="host-state"><option value="up">Up</option><option value="down">Down</option><option value="unknown">Unknown</option></select></label></div><div class="field"><label>Address family<select data-plan="family"><option value="all">IPv4 and IPv6</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select></label></div></div><div class="field" data-plan="segment-options"><label>Suffix hextet count<select data-plan="segments"><option value="">Any</option>${[1,2,3,4,5,6,7].map(n=>`<option value="${n}">${n}</option>`).join('')}</select></label><small>Leave suffix input empty to preview the built-in 16-word list.</small></div><label class="check"><input type="checkbox" data-plan="align">Align suffix hextets at the left of the host portion</label><div class="actions"><button type="button" class="button small" data-plan="load">Read input file</button><button type="button" class="button small" data-plan="saved">Use saved path observations</button><button type="button" class="button small" data-plan="preview">Preview candidates</button><button type="button" class="button small primary" data-plan="apply" disabled>Add preview to targets</button></div><p class="muted" role="status" data-plan="status"></p><div class="field"><textarea data-plan="output" rows="3" readonly aria-label="Prepared target preview" spellcheck="false"></textarea></div>`;
  targets.closest('.field').append(panel);
  const get=key=>panel.querySelector('[data-plan="'+key+'"]');
  const mode=get('mode'),prefix=get('prefix'),values=get('values'),align=get('align'),preview=get('preview'),apply=get('apply'),output=get('output'),status=get('status'),hostState=get('host-state'),family=get('family'),segments=get('segments');
  let revision=0,prepared=null;
  const invalidate=()=>{revision++;prepared=null;apply.disabled=true;output.value='';status.textContent='Preview again after changing the preparation inputs or exclusions.';};
  const exclusions=form.querySelector('[name=exclusions]');if(exclusions)exclusions.addEventListener('input',invalidate);
  const update=()=>{get('xml-options').hidden=mode.value!=='xml';get('segment-options').hidden=mode.value!=='ipv6_suffixes';prefix.disabled=['xml','observed_path'].includes(mode.value);align.disabled=mode.value!=='ipv6_suffixes';if(align.disabled)align.checked=false;invalidate();};
  mode.addEventListener('change',update);prefix.addEventListener('input',invalidate);values.addEventListener('input',invalidate);align.addEventListener('change',invalidate);for(const field of [hostState,family,segments])field.addEventListener('change',invalidate);update();
  get('load').addEventListener('click',()=>{const file=document.createElement('input');file.type='file';file.accept='.xml,.json,.txt,application/xml,text/xml,application/json,text/plain';file.onchange=async()=>{try{const selected=file.files?.[0];if(!selected)return;if(selected.size>32768)throw new Error('Target preparation input exceeds 32 KiB');const text=await selected.text();if(!panel.isConnected)return;if(selected.name.toLowerCase().endsWith('.json'))mode.value='observed_path';else if(selected.name.toLowerCase().endsWith('.xml'))mode.value='xml';update();values.value=text;invalidate();}catch(error){status.textContent=error.message;}};file.click();});
  get('saved').addEventListener('click',()=>{const reports=selectedTasks().flatMap(task=>task.assets.flatMap(asset=>asset.discovery?.network_path&&['complete','partial'].includes(asset.discovery.network_path.status)?[asset.discovery.network_path]:[]));invalidate();if(!reports.length){status.textContent='No saved complete or partial path observations in the selected tasks.';return;}if(reports.length>4){status.textContent='Select a task scope containing at most four saved path reports.';return;}mode.value='observed_path';update();values.value=JSON.stringify(reports);status.textContent='Saved path observations loaded. Preview and explicitly apply the candidates.';});
  preview.addEventListener('click',async()=>{invalidate();const requestedRevision=revision;preview.disabled=true;status.textContent='Preparing target preview…';try{const result=await api('/api/native/prepare-targets',{mode:mode.value,prefix:prefix.disabled?'':prefix.value.trim(),values:values.value,exclusions:exclusions?.value||'',align_left:!align.disabled&&align.checked,...(mode.value==='xml'?{host_state:hostState.value,address_family:family.value}:{}),...(mode.value==='ipv6_suffixes'&&segments.value?{segments:Number(segments.value)}:{})});if(!panel.isConnected||revision!==requestedRevision)return;prepared=result.targets;output.value=prepared.join('\n');apply.disabled=!prepared.length;status.textContent=`${prepared.length} candidates · ${result.excluded} excluded · ${result.duplicates} duplicates. ${result.limitations.join(' ')}`;}catch(error){if(panel.isConnected&&revision===requestedRevision)status.textContent=error.message;}finally{if(preview.isConnected)preview.disabled=false;}});
  apply.addEventListener('click',()=>{if(!prepared?.length)return;const existing=targets.value.trim();targets.value=(existing?existing+'\n':'')+prepared.join('\n');targets.dispatchEvent(new Event('input',{bubbles:true}));status.textContent=`${prepared.length} candidates added. Review the target scope before creating the scan task.`;apply.disabled=true;prepared=null;});
}
function initializeAuxiliaryDiscovery(form){
  const advanced=form.querySelector('.advanced-options');
  if(advanced){
    const options=document.createElement('section');options.className='auxiliary-discovery-options';
    options.innerHTML=`<h3>${tr('Additional discovery profiles')}</h3><div class="field"><label>${tr('Protocol profile')}<select name="advanced_discovery_profile"><option value="">${tr('Automatic by selected port')}</option>${[['etcd','etcd'],['prometheus','Prometheus'],['exporter','Prometheus exporter'],['zookeeper','ZooKeeper'],['opcua','OPC-UA'],['ignition','Ignition'],['rocketmq','RocketMQ'],['sapcontrol','SAPControl']].map(([value,label])=>`<option value="${value}">${label}</option>`).join('')}</select></label><small>${tr('Choose a profile for a nonstandard port. Server advertisements do not verify software identity.')}</small></div><div class="field"><label>${tr('DNS record types')}<input name="advanced_dns_record_types" placeholder="MX,TXT,CNAME" maxlength="32"></label><small>${tr('Requires an explicit DNS zone. Returned names are not scanned.')}</small></div><label class="check"><input type="checkbox" name="advanced_sap_control">${tr('Read SAPControl version, instance and process metadata')}</label><label class="check"><input type="checkbox" name="advanced_arp_discovery">${tr('Directed ARP discovery on the selected interface')}</label><small>${tr('ARP requires an explicit Ethernet interface, an on-link IPv4 target and raw socket permission.')}</small>`;
    advanced.append(options);
  }
  const ports=form.querySelector('[name=ports]');if(!ports)return;
  const panel=document.createElement('details');panel.className='sap-port-planner';
  panel.innerHTML=`<summary>${tr('Prepare SAP instance ports')}</summary><div class="field"><label>${tr('SAP instance numbers')}<input data-sap="instances" value="00-01" maxlength="512" placeholder="00-02,10"></label></div><label class="check"><input type="checkbox" data-sap="static">${tr('Include common static SAP ports')}</label><div class="actions"><button type="button" class="button small" data-sap="preview">${tr('Preview ports')}</button><button type="button" class="button small" data-sap="apply" disabled>${tr('Use these ports')}</button></div><p role="status" data-sap="status"></p><textarea data-sap="output" rows="3" readonly aria-label="SAP port preview"></textarea>`;
  ports.closest('.field').append(panel);
  const get=key=>panel.querySelector('[data-sap="'+key+'"]');let revision=0,prepared=null;
  const invalidate=()=>{revision++;prepared=null;get('apply').disabled=true;get('output').value='';};
  get('instances').addEventListener('input',invalidate);get('static').addEventListener('change',invalidate);
  get('preview').addEventListener('click',async()=>{invalidate();const current=revision;get('preview').disabled=true;try{const result=await api('/api/native/prepare-sap-ports',{instances:get('instances').value.trim(),include_static:get('static').checked});if(!panel.isConnected||current!==revision)return;prepared=result.port_expression;get('output').value=prepared;get('status').textContent=result.ports.length+' '+tr('ports')+'. '+tr('Conventional SAP ports are hints; this preview sends no network requests.');get('apply').disabled=!prepared;}catch(error){if(current===revision)get('status').textContent=error.message;}finally{get('preview').disabled=false;}});
  get('apply').addEventListener('click',()=>{if(!prepared)return;ports.value=prepared;ports.dispatchEvent(new Event('input',{bubbles:true}));get('apply').disabled=true;prepared=null;});
}
function initializeNativePreflight(form){
  initializeNativeTargetPlanning(form);
  initializeAuxiliaryDiscovery(form);
  initializeNativeWebScanner(form);
  initializeScanSelection(form);
  const section=form.querySelector('.scan-flow-step[data-step="1"]');if(!section)return;
  const panel=document.createElement('section');panel.className='native-preflight notice';
  panel.innerHTML=`<div><strong>${tr('Scan readiness')}</strong><p class="native-preflight-result" role="status">${tr('Check permissions and the effective scan method before starting.')}</p><button type="button" class="button small native-preflight-refresh">${tr('Preview scan capabilities')}</button></div>`;section.append(panel);
  const output=panel.querySelector('.native-preflight-result'),button=panel.querySelector('button');let revision=0;form.addEventListener('input',()=>{revision++;output.textContent=tr('Settings changed. Refresh the readiness preview.');});
  button.addEventListener('click',async()=>{button.disabled=true;const requestedRevision=revision;try{const fields=scanFormData(form);const result=await api('/api/scan/preview',{name:'Capability preview',targets:fields.get('targets'),ports:fields.get('ports'),exclusions:fields.get('exclusions')||'',assessments:fields.has('assessments'),nuclei:fields.has('nuclei_enabled'),audit:{enabled:fields.has('audit_enabled')},advanced:nativeScanOptions(fields)});if(!panel.isConnected||requestedRevision!==revision)return;const p=result.preflight;output.textContent=`${result.targets} ${tr('targets')} · ${tr('Effective method')}: ${p.effective_mode.toUpperCase()} · ${tr('Retry limit')}: ${result.retry_limit}. ${p.warnings.join(' ')}`;}catch(error){if(panel.isConnected)output.textContent=error.message;}finally{if(button.isConnected)button.disabled=false;}});
}
function initializeScanFlow(){
  const form=document.getElementById('scan-form'),body=form?.querySelector('.dialog-body');if(!body)return;
  const nodes=Array.from(body.children),markers=nodes.filter(n=>n.matches('.form-section'));
  const ports=nodes.indexOf(markers[1]),checks=nodes.findIndex(n=>n.querySelector('#scan-vulnerability-enabled')),review=nodes.findIndex(n=>n.querySelector('#scan-schedule'));
  if(ports<0||checks<0||review<0)return;
  const labels=['Scope and targets','Ports and discovery','Checks','Review and schedule'],bounds=[0,ports,checks,review],error=document.getElementById('scan-error');
  const nav=document.createElement('nav');nav.className='scan-flow-nav';nav.setAttribute('aria-label',tr('Scan configuration steps'));
  nav.innerHTML=labels.map((label,i)=>`<button type="button" data-action="scan-step" data-step="${i}"><span class="mono">0${i+1}</span>${tr(label)}</button>`).join('');
  body.prepend(nav);
  bounds.forEach((start,i)=>{const section=document.createElement('section');section.className='scan-flow-step';section.dataset.step=i;section.setAttribute('aria-label',tr(labels[i]));for(const node of nodes.slice(start,bounds[i+1]??nodes.length)){if(node!==error)section.append(node);}if(i===3){const summary=document.createElement('div');summary.id='scan-review';section.prepend(summary);}body.insertBefore(section,error);});
  const submit=form.querySelector('[type=submit]');submit.before(Object.assign(document.createElement('span'),{className:'scan-flow-controls'}));form.querySelector('.scan-flow-controls').innerHTML=button('scan-step-back',tr('Previous'),'arrow')+button('scan-step-next',tr('Continue'),'arrow',true);
  setScanStep(0,false);
  initializeNativePreflight(form);
  // Reparenting the autofocus field above removes its initial dialog focus.
  form.querySelector('[autofocus]')?.focus();
}
function setScanStep(next,validate=true){
  const form=document.getElementById('scan-form');if(!form)return;
  const current=Number(form.dataset.step||0),steps=Array.from(form.querySelectorAll('.scan-flow-step'));
  if(!steps.length)return;
  next=Math.max(0,Math.min(steps.length-1,next));
  if(validate&&next>current){for(const step of steps.slice(0,next)){for(const input of step.querySelectorAll('input,textarea,select')){if(!input.checkValidity()){setScanStep(Number(step.dataset.step),false);input.reportValidity();return;}}}}
  form.dataset.step=String(next);steps.forEach((step,i)=>{step.hidden=i!==next;});
  form.querySelectorAll('.scan-flow-nav button').forEach((control,i)=>{if(i===next)control.setAttribute('aria-current','step');else control.removeAttribute('aria-current');});
  form.querySelector('[data-action=scan-step-back]').hidden=next===0;form.querySelector('[data-action=scan-step-next]').hidden=next===steps.length-1;form.querySelector('[type=submit]').hidden=next!==steps.length-1;
  if(next===3)renderScanReview(form);
  const first=steps[next].querySelector('input:not([type=checkbox]),textarea,select');if(validate)first?.focus({preventScroll:true});
}
function renderScanReview(form){
  const value=name=>form.elements.namedItem(name)?.value||'',enabled=name=>form.elements.namedItem(name)?.checked;
  document.getElementById('scan-review').innerHTML=`<h3>${tr('Review scan configuration')}</h3><p>${tr('Cumo native web scanner')}: ${tr(enabled('native_web_enabled')?'enabled':'disabled')} · ${esc(value('native_web_pages'))} ${tr('Maximum pages')} · ${esc(value('native_web_requests'))} ${tr('Maximum requests')}</p>${nativeWebReview(form)}<p>${tr('Mandatory service detection')}: HTTP · HTTPS · RDP · VNC · ${tr('Always enabled')}</p><dl class="scan-review-facts"><div><dt>${tr('Task name')}</dt><dd>${esc(value('name'))}</dd></div><div><dt>${tr('Targets')}</dt><dd><pre>${esc(value('targets'))}</pre></dd></div><div><dt>${tr('Exclusions')}</dt><dd><pre>${esc(value('exclusions')||tr('None'))}</pre></dd></div><div><dt>TCP / UDP</dt><dd class="mono">TCP ${tr(enabled('advanced_tcp')?'enabled':'disabled')}: ${esc(value('ports'))} / UDP ${tr(enabled('advanced_udp')?'enabled':'disabled')}: ${esc(value('advanced_udp_ports'))}</dd></div><div><dt>${tr('Checks')}</dt><dd>${['assessments','nuclei_enabled','audit_enabled','ad_discovery'].map((name,i)=>`${tr(['Vulnerability scan','Nuclei web assessment','Credential audit','Active Directory assessment'][i])}: ${tr(enabled(name)?'enabled':'disabled')}`).join(' · ')}</dd></div><div><dt>${tr('Additional discovery profiles')}</dt><dd>${tr('Protocol profile')}: ${enabled('advanced_extended_checks')?esc(value('advanced_discovery_profile')||tr('Automatic by selected port')):tr('disabled')} · ARP: ${tr(enabled('advanced_arp_discovery')?'enabled':'disabled')} · SAPControl: ${tr(enabled('advanced_extended_checks')&&enabled('advanced_sap_control')?'enabled':'disabled')} · ${tr('DNS record types')}: ${enabled('advanced_extended_checks')?esc(value('advanced_dns_record_types')||tr('None')):tr('disabled')}</dd></div></dl><p class="muted">${['advanced_local_neighbor','advanced_trace_route','advanced_extended_checks'].map((name,index)=>`${tr(['Resolve on-link IPv4 / IPv6 neighbors','Trace the observed network path','Extended native protocol checks'][index])}: ${tr(enabled(name)?'enabled':'disabled')}`).join(' · ')}. ${enabled('advanced_trace_route')?'UDP '+esc(value('advanced_trace_port'))+' · '+esc(value('advanced_trace_hops'))+' hops. ':''}${tr('Review the scope before creating the task. Credentials are never shown in this summary.')}</p>`;
}
document.addEventListener('change',event=>{if(event.target.id!=='scan-ad-enabled'||!event.target.checked)return;const form=event.target.form;form.elements.ports.value=scanPortsWithAd(form.elements.ports.value);form.dispatchEvent(new Event('input',{bubbles:true}));});
document.addEventListener('invalid',event=>{const step=event.target.closest?.('.scan-flow-step');if(step)setScanStep(Number(step.dataset.step),false);},true);

function newScan(preset='Default'){auditPasswords=[];
  showDialog(dialogHeader('Create a scan task','Define your scope. The Rust engine takes care of discovery.')+`<form id="scan-form"><div class="dialog-body"><div class="form-section"><b>01</b> SCOPE & TARGETS</div><div class="field"><label for="scan-name">Task name</label><input id="scan-name" name="name" required maxlength="120" placeholder="e.g. Office network review" autofocus></div><div class="field"><div class="actions"><label for="scan-targets">Targets</label><button class="button small" type="button" data-action="target-file">${icon('upload')}Load text file</button></div><textarea id="scan-targets" name="targets" required placeholder="192.168.1.1\n192.168.1.0/23\ninternal.example.com" spellcheck="false"></textarea><small>IPv4/IPv6, domains, CIDR, dotted IPv4 netmasks, IP ranges, IPv4 wildcards or one HTTP(S) URL per line. URL targets keep their explicit scheme, port and path. Up to 65,536 targets after exclusions. All-port scans can take significantly longer.</small><p class="error-inline target-input-error" id="scan-target-error" role="alert" aria-live="polite"></p></div><div class="field"><label for="scan-exclusions">Excluded targets <span class="muted">(optional)</span></label><input id="scan-exclusions" name="exclusions" placeholder="192.168.1.10, 192.168.1.20" spellcheck="false"><small>Use the same target syntax. Domain exclusions match names, not resolved IPs.</small><p class="error-inline target-input-error" id="scan-exclusion-error" role="alert" aria-live="polite"></p></div><div class="form-section"><b>02</b> DISCOVERY SETTINGS</div><p class="muted">Scan mode <strong>${(state.settings.scan_mode||'pcap')==='socket'?'Socket':'Pcap'}</strong> · ${(state.settings.scan_mode||'pcap')==='socket'?Number(state.settings.socket_concurrency||256).toLocaleString()+' concurrent connections':Number(state.settings.scan_rate||2000).toLocaleString()+' packets/second'}. Change mode, rate and socket concurrency in Settings. Random scan IP is ${state.settings.random_scan_ip!==false?'on':'off'}. Service identification and technology detection always run. Vulnerability scanning is optional and enabled by default. If Pcap cannot open a raw socket, the task continues in Socket mode.</p><div class="field"><label for="scan-ports">TCP ports</label><div class="presets">${Object.keys(presets).map(p=>`<button class="preset ${p===preset?'active':''}" type="button" aria-pressed="${p===preset}" data-action="preset" data-preset="${p}">${p==='All'?tr('All')+' · 1–65535':tr(p)}</button>`).join('')}</div><input id="scan-ports" name="ports" required value="${presets[preset]}" spellcheck="false"><small id="scan-port-profile-description" role="status">${esc(tr(portProfileDescriptions[preset]))} ${tr('Service identity requires a validated protocol response. Existing UDP selections are preserved when changing TCP profiles.')}</small><small>Comma-separated ports or ranges. All covers TCP ports 1–65535. Connections stay bounded by your worker setting.</small></div><details class="space-top advanced-options"><summary>Advanced discovery</summary><p>Network probes stay within the selected targets. UDP discovery is an explicit opt-in and is never enabled by a TCP port profile; UDP silence and opaque replies mean unknown, never an open service. IPv6 uses Socket discovery. When a web application is found, its screenshot is taken before fingerprint and vulnerability work continues.</p><div class="rule-choices">${[['tcp','TCP discovery',true],['host_liveness','Confirm hosts are alive before port scanning',preset!=='Default'],['udp','UDP discovery',false],['icmp_ping','ICMP echo (IPv4 / IPv6)',false],['mdns','Directed mDNS / DNS-SD',false],['upnp','Directed SSDP / UPnP',false],['netbios','Directed NetBIOS name query (UDP/137)',false],['llmnr','Directed LLMNR A query (UDP/5355)',false],['os_fingerprinting','OS and TCP/IP fingerprints (unverified hints)',true],['fid','Cumo web feature ID (FID v1)',true],['cdn_waf','CDN / WAF header identification',true],['local_neighbor','Resolve on-link IPv4 / IPv6 neighbors',false],['trace_route','Trace the observed network path',false],['extended_checks','Extended native protocol checks',true],['afp_guest_inventory','AFP guest volume-name inventory (requires extended checks; opens a guest session)',false],['mms_identify','Read-only MMS Identify for otherwise unclassified TCP102 (requires extended checks; opens an association)',false],['cics_inventory','CICS read-only CEMT inventory (requires extended checks; optional single supplied sign-on)',false],['netbus_inventory','NetBus read-only inventory (requires extended checks and one supplied audit password)',false],['netbus_anonymous_check','NetBus empty/single-space access diagnostic (requires TCP and extended checks)',false],['teamspeak2_guest_inventory','TeamSpeak2 guest version session (requires UDP and extended checks)',false],['irc_guest_inventory','IRC guest channel inventory (requires TCP, extended checks and explicit channel names)',false],['smb_inventory','SMB signed share/directory inventory (requires TCP, extended checks and one supplied audit credential pair)',false],['smb_server_inventory','SMB file-share session inventory (requires TCP, extended checks and one supplied audit pair)',false],['smb_account_inventory','SMB domains, users and groups (requires TCP, extended checks and one supplied audit pair)',false],['smb_service_inventory','SMB service inventory (requires TCP, extended checks and one supplied audit pair; factory defaults off)',false],['smb_registry_inventory','SMB registry inventory (requires TCP, extended checks and one supplied audit pair; factory defaults off)',false],['profinet_cm_lookup','PROFINET CM lookup (requires UDP 34964 and extended checks)',false],['ntp_monitor_inventory','NTP monlist inventory (requires UDP and extended checks)',false],['http_readonly_vulnerability_checks','Read-only legacy web vulnerability checks (requires TCP and extended checks)',false],['http_put_probe','HTTP PUT upload probe (requires TCP, extended checks and one explicit absolute path)',false],['http_mutation_checks','HTTP mutation vulnerability indicators (requires TCP and extended checks)',false],['secret_extraction','Secret extraction (requires TCP and extended checks; secrets stay redacted in export)',false],['execution_checks','Remote execution checks (requires TCP, extended checks, one audit account and one explicit command)',false],['disruption_checks','Disruption diagnostics (requires TCP and extended checks; bounded caps)',false],['intrusive_mutation','Intrusive mutation (requires TCP/UDP and extended checks)',false],['fuzz_checks','Fuzzer diagnostics (requires TCP/UDP and extended checks; hard request caps)',false],['exploit_checks','Exploit-class indicators (requires TCP and extended checks; bounded probes)',false],['brute_force','Brute-force workflows (requires TCP, extended checks and audit credential policy)',false],['omp_target_inventory','Manager target inventory (verified TLS, custom audit pair and factory defaults off)',false],['metasploit_info_inventory','Metasploit RPC version inventory (requires TCP, extended checks and one audit account)',false],['local_broadcast_discovery','Local broadcast/multicast discovery (requires extended checks and selected interface)',false],['exclude_printers','Exclude common printer ports and printer-class deep assessment',!!state.settings.exclude_printers]].map(([key,label,checked])=>`<label class="checkbox-label"><input type="checkbox" name="advanced_${key}" ${checked?'checked':''}><span>${tr(label)}</span></label>`).join('')}</div><p class="muted">${tr('ICMP and selected TCP ports run in parallel. Only a correlated echo or completed TCP handshake confirms the host. Refused connections and ARP hints do not confirm it. Unconfirmed addresses skip the port scan.')}</p><div class="field"><label for="advanced-known-tls-fingerprints">Known TLS fingerprints</label><textarea id="advanced-known-tls-fingerprints" name="advanced_known_tls_fingerprints" maxlength="14000" rows="2" placeholder="cert-sha256:…&#10;spki-sha256:…" spellcheck="false"></textarea><small>Compare already observed certificates against up to 128 supplied digests. One cert-sha256, spki-sha256 or legacy cert-sha1 entry per line. Matches inherit your list semantics; no threat database is downloaded.</small></div><div class="field"><label for="advanced-dns-candidates">Explicit DNS hostname candidates</label><textarea id="advanced-dns-candidates" name="advanced_dns_candidates" maxlength="4096" rows="2" placeholder="www&#10;mail&#10;www.dev" spellcheck="false"></textarea><small>With DNS zone and TCP extended checks, query up to 16 relative names. Parent-specific random wildcard controls qualify results; returned addresses never become targets.</small></div><div class="field"><label for="advanced-dns-ipv6-scope">IPv6 reverse DNS scope</label><input id="advanced-dns-ipv6-scope" name="advanced_dns_ipv6_scope" maxlength="80" placeholder="2001:db8::10/124" spellcheck="false"><small>With TCP extended checks, query PTR for one explicit IPv6 literal or canonical /124–/128 prefix (at most 16 addresses) through selected DNS servers. No recursive network expansion.</small></div><div class="field"><label for="advanced-irc-channels">Explicit IRC channel names</label><textarea id="advanced-irc-channels" name="advanced_irc_channels" maxlength="520" rows="2" placeholder="#operations&#10;#support" spellcheck="false"></textarea><small>With IRC guest inventory enabled, LIST up to 8 literal channel names. No JOIN, messages or credentials; channel names do not establish malicious activity.</small></div><div class="field"><label for="advanced-tftp-filenames">Explicit TFTP filenames</label><textarea id="advanced-tftp-filenames" name="advanced_tftp_filenames" maxlength="1032" rows="2" placeholder="boot.cfg&#10;public/readme.txt" spellcheck="false"></textarea><small>With UDP extended checks, request only the first response for up to 8 selected relative filenames. File contents are discarded; no ACK, completed download or upload.</small></div><div class="field"><label for="advanced-tftp-transfer-ports">Allowed TFTP transfer ports</label><input id="advanced-tftp-transfer-ports" name="advanced_tftp_transfer_ports" maxlength="96" placeholder="50000,50001" spellcheck="false"><small>Optional: up to 16 same-peer transfer ports. Replies on other ports are not followed. These ports remain subject to central scope and printer exclusions.</small></div><div class="field"><label for="advanced-smb-share">SMB directory share</label><input id="advanced-smb-share" name="advanced_smb_share" maxlength="128" placeholder="Public" spellcheck="false"><small>With SMB inventory and exactly one supplied audit username/password pair, enumerate share names. Set this explicit share to also list one directory metadata page; no file contents or recursion.</small></div><div class="field"><label for="advanced-smb-directory">SMB relative directory</label><input id="advanced-smb-directory" name="advanced_smb_directory" maxlength="512" placeholder="reports" spellcheck="false"><small>Optional relative directory inside the selected share; empty means its root. No parent traversal, DFS referrals or returned-host connections.</small></div><div class="field"><label for="advanced-nrpe-checks">NRPE monitoring check names</label><textarea id="advanced-nrpe-checks" name="advanced_nrpe_checks" maxlength="1040" rows="2" placeholder="check_load&#10;check_users" spellcheck="false"></textarea><small>With TCP and extended checks, run up to 16 explicitly selected read-only monitoring checks. Names only; no arguments or shell syntax.</small></div><div class="field"><label for="advanced-ftp-data-ports">Allowed FTP passive data ports</label><input id="advanced-ftp-data-ports" name="advanced_ftp_data_ports" maxlength="384" placeholder="50000,50001"><small>With TCP and extended checks, allow anonymous directory listing only on these explicit same-peer passive ports (up to 64). No file transfers or writes.</small></div><div class="field"><label for="advanced-dns-zone">DNS zone <span class="muted">(optional)</span></label><input id="advanced-dns-zone" name="advanced_dns_zone" maxlength="254" placeholder="internal.example.com" spellcheck="false"><small>With extended checks, query this explicit zone through selected DNS TCP endpoints only. Includes bounded SOA/NS, A/AAAA, four service prefixes, documentation-prefix ECS, peer PTR confirmation, AXFR and bounded NSEC/NSEC3 interval metadata. Returned names never become scan targets.</small></div><div class="field"><label for="advanced-ldap-base">LDAP object DN <span class="muted">(optional)</span></label><input id="advanced-ldap-base" name="advanced_ldap_search_base" maxlength="512" placeholder="DC=internal,DC=example" spellcheck="false"><small>With TCP and extended checks, read selected metadata for this exact directory object anonymously. No subtree, bind, credential reuse or referral follow-up.</small></div><div class="field"><label for="advanced-http-paths">Explicit HTTP metadata paths <span class="muted">(optional · up to 8)</span></label><textarea id="advanced-http-paths" name="advanced_http_metadata_paths" maxlength="2056" rows="3" placeholder="/~reader
/settings.ini.bak
/archive.zip" spellcheck="false"></textarea><small>TCP and extended checks: HEAD on each selected read-only path. Selected config/settings backup, ZIP and passwd paths may receive one bounded GET after HTTP 200. HEAD 401/403 may receive one GET to compare response policy; content is discarded. No path guessing, traversal, queries, login, redirects or extraction.</small></div><div class="field"><label for="advanced-http-vhosts">Explicit virtual hostnames <span class="muted">(optional · up to 8)</span></label><textarea id="advanced-http-vhosts" name="advanced_http_virtual_hosts" maxlength="2032" rows="2" placeholder="app.internal.example&#10;portal.internal.example" spellcheck="false"></textarea><small>TCP and extended checks: compare root responses for these names on each selected web IP and port. HTTPS keeps TLS and uses the supplied name as SNI. Task exclusions apply. No DNS, hostname guessing, redirects or credentials. Response differences require manual verification.</small></div><div class="field"><label for="advanced-socks-echo">Controlled SOCKS echo destination <span class="muted">(optional)</span></label><input id="advanced-socks-echo" name="advanced_socks_echo_target" maxlength="64" placeholder="192.0.2.10:7007" spellcheck="false"><small>Only use an owned TCP echo service. Extended checks may ask an identified SOCKS5 proxy to connect to this explicit IP and port and echo one random line without credentials. Task exclusions apply. Empty disables forwarding checks; no public destination is supplied.</small></div>
<div class="field"><label for="advanced-http-put-path">HTTP PUT probe path <span class="muted">(required when PUT probe is enabled)</span></label><input id="advanced-http-put-path" name="advanced_http_put_path" maxlength="128" placeholder="/cumo_put_probe.txt" spellcheck="false"><small>Absolute path such as /cumo_put_probe.txt. Host files are never uploaded; only the fixed diagnostic body is sent, then DELETE cleanup.</small></div>
<div class="field"><label for="advanced-sip-users">SIP user candidates</label><input id="advanced-sip-users" name="advanced_sip_user_candidates" maxlength="512" placeholder="operator, support" spellcheck="false"></div>
<div class="field"><label for="advanced-kerberos-realm">Kerberos realm</label><input id="advanced-kerberos-realm" name="advanced_kerberos_realm" maxlength="253" placeholder="LAB.EXAMPLE" spellcheck="false"></div>
<div class="field"><label for="advanced-kerberos-users">Kerberos user candidates</label><input id="advanced-kerberos-users" name="advanced_kerberos_user_candidates" maxlength="512" placeholder="operator" spellcheck="false"></div>
<div class="field"><label for="advanced-oracle-sid">Oracle SID/service</label><input id="advanced-oracle-sid" name="advanced_oracle_sid" maxlength="128" placeholder="ORCL" spellcheck="false"></div>
<div class="field"><label for="advanced-oracle-users">Oracle user candidates</label><input id="advanced-oracle-users" name="advanced_oracle_user_candidates" maxlength="512" placeholder="scott" spellcheck="false"></div>
<div class="field"><label for="advanced-domino-users">Domino user candidates</label><input id="advanced-domino-users" name="advanced_domino_user_candidates" maxlength="512" placeholder="Patrik Karlsson" spellcheck="false"></div>
<div class="field"><label for="advanced-pjl-ready-message">PJL ready display message <span class="muted">(optional)</span></label><input id="advanced-pjl-ready-message" name="advanced_pjl_ready_message" maxlength="64" placeholder="probe text" spellcheck="false"><small>TCP and extended checks on JetDirect/PJL peers.</small></div>
<div class="field"><label for="advanced-execution-command">Execution command <span class="muted">(required when execution checks are enabled)</span></label><input id="advanced-execution-command" name="advanced_execution_command" maxlength="128" placeholder="whoami" spellcheck="false"><small>One printable ASCII command for explicit execution workflows.</small></div><div class="field"><label for="advanced-ssh-user">SSH method-check username <span class="muted">(optional · one user)</span></label><input id="advanced-ssh-user" name="advanced_ssh_userauth_username" maxlength="64" spellcheck="false"><small>With TCP and extended checks, query this explicit user context using one none-method request. No password, interactive reply or command channel is sent. Method advertisements do not establish account existence.</small></div><div class="field"><label for="advanced-ssh-public">SSH public key for unsigned precheck <span class="muted">(optional)</span></label><textarea id="advanced-ssh-public" name="advanced_ssh_userauth_public_key" maxlength="1024" rows="2" placeholder="ssh-ed25519 AAAA..." spellcheck="false"></textarea><small>Public Ed25519 key only; never paste a private key. Requires the explicit username. One unsigned precheck may be sent when publickey is advertised; it does not prove signed login access.</small></div><div class="field"><label for="advanced-ssh-pin">SSH host-key fingerprint <span class="muted">(optional)</span></label><input id="advanced-ssh-pin" name="advanced_ssh_userauth_hostkey" maxlength="50" placeholder="SHA256:..." spellcheck="false"><small>If supplied, this pin must match before the username or public key is sent. Without a pin, host-key possession is checked and endpoint identity remains untrusted.</small></div><div class="field"><label for="advanced-udp-ports">UDP ports</label><input id="advanced-udp-ports" name="advanced_udp_ports" value="53,123,161" maxlength="1024"><small>At most 128 including optional 5353/1900. DNS/NTP/mDNS/SSDP, SNMPv3 (161), IKEv2 (500/4500) and QUIC (443) have protocol probes; other ports use a small generic datagram. Only a correlated protocol reply counts as a response; unmatched replies remain visible as unverified observations. Advertised hosts and locations are recorded without being followed.</small></div><div class="field-row"><div class="field"><label for="advanced-trace-port">${tr('Path probe UDP port')}</label><input id="advanced-trace-port" name="advanced_trace_port" type="number" min="1" max="65535" value="33434"></div><div class="field"><label for="advanced-trace-hops">${tr('Maximum path hops')}</label><input id="advanced-trace-hops" name="advanced_trace_hops" type="number" min="1" max="32" value="16"></div></div><div class="field"><label for="advanced-coap-resource">${tr('CoAP resource path')}</label><input id="advanced-coap-resource" name="advanced_coap_resource" value="/.well-known/core" maxlength="512" placeholder="/.well-known/core"><small>${tr('GET on selected CoAP UDP ports with extended checks; returned links are not followed.')}</small></div><small>${tr('Path probing is limited to 256 targets and observes routers without scanning them. Neighbor discovery probes explicit on-link targets only. Extended service identification requires deep analysis; protocol assessments also require vulnerability scanning.')}</small></details><div class="field space-top"><label class="checkbox-label"><input id="scan-vulnerability-enabled" type="checkbox" name="assessments" checked><span><strong>Vulnerability scan</strong><small>When enabled, all supported built-in checks and workspace rules run automatically. Individual rules cannot be selected.</small></span></label></div><div class="field space-top"><label class="checkbox-label"><input id="scan-ad-enabled" type="checkbox" name="ad_discovery"><span><strong>${tr('Active Directory assessment')}</strong><small>${tr('Adds read-only AD follow-up after this scan. IP/CIDR targets only, up to 4096 IPs. LDAP/Kerberos/SMB ports are added to the visible list and host-liveness filtering is disabled. No credentials are copied. Results appear in Analysis → Active Directory.')}</small></span></label></div><div class="field space-top"><label class="checkbox-label"><input id="scan-nuclei-enabled" name="nuclei_enabled" type="checkbox" ${nucleiDefaults().enabled?'checked':''}><span><strong>Nuclei web assessment</strong><small>Assess discovered web endpoints using the saved Nuclei settings.</small></span></label></div><div class="space-top"><label class="checkbox-label"><input id="scan-audit-enabled" type="checkbox" name="audit_enabled"><span><strong>Credential auditing / brute force</strong><small>Check bundled protocol dictionaries or supplied credentials against supported services, independently of vulnerability analysis.</small></span></label></div><div id="audit-settings" class="audit-settings" hidden><div class="field"><label for="audit-safety-profile">Audit safety profile</label><select id="audit-safety-profile" name="audit_safety_profile"><option value="conservative" selected>Conservative · 3 attempts/service, 2 s delay</option><option value="balanced">Balanced · 10 attempts/service, 1 s delay</option><option value="custom">Custom · up to 100 attempts/service</option></select><small>Authentication checks can trigger account lockouts. Use only approved accounts, keep protocol scope narrow, and stop if the service signals lockout or throttling.</small></div><div class="field"><label for="audit-dictionary-source">Credential source</label><select id="audit-dictionary-source" name="audit_dictionary_source"><option value="auto">Default protocol dictionary, or supplied custom lists</option><option value="bundled">Bundled protocol dictionary</option><option value="custom">Custom usernames and passwords</option></select><small>Bundled entries preserve the original username/password pairs and file order. Missing protocol dictionaries are reported explicitly. Attempt limits still apply.</small></div><div class="field"><label class="checkbox-label" for="audit-factory-defaults"><input id="audit-factory-defaults" type="checkbox" name="audit_factory_defaults" checked><span><strong>Documented factory-default profiles</strong><small>Uses curated profiles plus the imported manufacturer catalog when an observed vendor/product identity matches. Turn off when using one supplied account for SCMR, registry, manager or Metasploit inventories.</small></span></label></div><div class="field-row"><div class="field"><label for="audit-users">Usernames · one per line</label><textarea id="audit-users" name="audit_users" spellcheck="false" autocomplete="off" placeholder="Enter your account list"></textarea><button class="button small" type="button" data-action="audit-users-file">Load username list</button></div><div class="field"><label for="audit-password">Password</label><input id="audit-password" name="audit_password" type="password" autocomplete="new-password" placeholder="Enter a password or load a list"><button class="button small" type="button" data-action="audit-passwords-file">Load password list</button><small id="audit-password-count" role="status">No password list loaded. Passwords are not stored in reports.</small><label class="checkbox-label"><input type="checkbox" name="audit_empty_password">Include an empty password</label></div></div><div class="field"><label id="audit-protocols-label">Protocols</label><div id="audit-protocols" class="protocol-picker" role="group" aria-labelledby="audit-protocols-label"><label class="checkbox-label protocol-all"><input id="audit-protocols-all" type="checkbox" checked>All</label><div class="protocol-choices">${[['smtp-starttls','SMTP with STARTTLS'],['smtps','SMTPS'],['rdp','RDP / NLA (FreeRDP)'],['ssh','SSH (known host key required)'],['ftp','FTP'],['ftps','FTP with TLS'],['http-basic','HTTP Basic'],['https-basic','HTTPS Basic'],['mysql','MySQL'],['postgres','PostgreSQL'],['mssql','MSSQL'],['smb','SMB'],['snmp','SNMP community'],['mqtt','MQTT'],['vnc','VNC']].map(([value,label])=>`<label class="checkbox-label"><input type="checkbox" name="audit_protocols" value="${value}" checked>${label}</label>`).join('')}</div></div><small>All selects every protocol and uses each adapter that matches a discovered service. Uncheck individual protocols to limit the audit. TLS authentication requires trusted certificates. SNMP checks the community over UDP on a port that TCP discovery already recorded; UDP-only SNMP is not discovered. HTTP form logins are not implemented.</small></div><div class="field-row"><div class="field"><label for="audit-attempts">Maximum attempts per service</label><input id="audit-attempts" name="audit_attempts" type="number" min="1" max="3" value="3"></div><div class="field"><label for="audit-delay">Delay between attempts (ms)</label><input id="audit-delay" name="audit_delay" type="number" min="2000" max="10000" value="2000"></div></div><div class="field"><label for="audit-http-path">HTTP Basic protected path</label><input id="audit-http-path" name="audit_http_path" value="/" maxlength="2048" placeholder="/manager/html"><small>Used only by HTTP(S) Basic adapters; requests stay on the selected host and port.</small></div><div class="field"><label for="audit-domain">RDP domain · optional</label><input id="audit-domain" name="audit_domain" maxlength="256" placeholder="DOMAIN"></div><div class="field"><label for="audit-omp-ca">Manager trusted CA certificates · optional</label><textarea id="audit-omp-ca" name="audit_omp_ca_certificates" maxlength="65536" rows="3" placeholder="Public PEM CA certificates"></textarea><small>Additional public roots for OMP/GMP target inventory only. System roots and the selected host name are verified before sending credentials. Use a custom supplied pair and disable factory defaults.</small></div><div class="field"><label for="audit-mssql-ca">SQL Server trusted CA certificates · optional</label><textarea id="audit-mssql-ca" name="audit_mssql_ca_certificates" maxlength="65536" rows="3" placeholder="Public PEM CA certificates"></textarea><small>Additional public trust roots for SQL Server audits. Certificate and hostname verification remain required.</small></div><small>Passwords remain only in process memory during the task and are cleared when it finishes. A fresh list is required for a later audit.</small></div><div class="field space-top"><label for="scan-schedule">Scheduled start <span class="muted">(optional)</span></label><input id="scan-schedule" type="datetime-local" name="schedule"><small>Leave empty to join the queue now. Keep this application running for scheduled tasks.</small></div><p class="error-inline" id="scan-error" role="alert"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">Cancel</button><button class="button primary" type="submit">${icon('play')}Create scan task</button></div></form>`,'scan-dialog');
  initializeScanFlow();
}

function taskDetail(id){const t=state.tasks.find(t=>t.id===id);if(!t)return;if(t.discovery_mode==='ad'){
  const target=`data-id="${attr(id)}"`;
  showDialog(dialogHeader(esc(t.name),tr('Active Directory scan'))+`<div class="dialog-body"><p id="task-live" data-task="${attr(id)}" role="status">${badge(t.status)} · ${esc(t.phase)}</p><p class="mono">${esc(t.targets)}</p>${t.error?`<p class="error-box">${esc(t.error)}</p>`:''}<div class="actions">${scanActions(t)}${button('task-live-log','Live logs','activity',false,target)}${t.status==='completed'?button('ad-task-report','AD reports','reports',true,target):''}</div></div>`,'task-dialog');return;
}showDialog(dialogHeader(esc(t.name),'Discovery task details and controls')+`<div class="dialog-body"><div class="dialog-meta">${badge(t.status)}<span class="badge outline">${t.checked} / ${t.total} probes</span><span class="badge outline">${countLabel(t.assets.length,'asset')}</span></div>${t.error?`<div class="error-box">${esc(t.error)}</div>`:''}<p id="task-live" class="status-line space-top" data-task="${attr(t.id)}" role="status">${esc(t.status)} · ${t.checked}/${t.total} endpoints · ${esc(t.phase||'discovery')}</p><div class="scan-primary-controls actions">${scanActions(t)}${button('task-log-toggle','Show live task log','activity',false,`data-id="${attr(t.id)}"`)}</div>${taskPhaseStrip(t)}${scanEvidenceSummary(t)}${liveSpeedPanel(t,'task-detail')}<details class="scan-configuration"><summary>${tr('Scan configuration')}</summary><h3>Scan scope</h3><pre>${esc(t.targets)}</pre><h3>TCP ports</h3><pre>${t.advanced?.tcp===false?'TCP discovery disabled':esc(t.ports)}</pre><h3>Advanced discovery</h3><pre>${esc(JSON.stringify(t.advanced||{tcp:true},null,2))}</pre>${t.exclusions?`<h3>Exclusions</h3><pre>${esc(t.exclusions)}</pre>`:''}<p class="muted">Created ${date(t.created_at)}${t.scheduled_at?' · Scheduled '+date(t.scheduled_at):''}<br>Phase: ${esc(t.phase||'discovery')}<br>Discovery mode: ${esc(t.discovery_mode||state.settings.scan_mode||'pcap')}<br>Random scan IP: ${t.random_scan_ip?'on':'off'}<br>Service identification: on<br>Vulnerability scan: ${t.assessments!==false?'enabled':'disabled'} · Credential auditing ${t.audit?.enabled?'enabled · '+esc(t.audit?.safety_profile||'custom')+' profile':'disabled'} · ${countLabel(t.findings.length,'finding')}</p></details>${taskSummaryPanel(t)}<section id="nuclei-task-live" data-task="${attr(t.id)}">${nucleiTaskContents(t)}</section></div><div class="dialog-footer">${button('task-assets','View assets','assets',true,`data-id="${attr(t.id)}"`)}</div>`,'task-dialog');}

let assetContext=null;
function udpConfirmed(port){return Boolean(port&&port.status==='responded'&&port.protocol!=='UDP'&&!/unverified/i.test(port.protocol||''));}
function discoveryResponded(asset){return Boolean(asset.services.some(s=>Number(s.port)>0)||asset.discovery?.host_checks?.some(c=>c.status==='observed')||asset.discovery?.os_fingerprint||asset.discovery?.liveness?.outcome==='alive'||asset.discovery?.ping?.status==='responded'||(asset.discovery?.udp||[]).some(udpConfirmed));}
function livenessMethod(label,result){return result?`<div class="notice">${icon('network')}<span>${label}: <strong>${esc(result.status)}</strong>${result.latency_ms!==null&&result.latency_ms!==undefined?' · '+Number(result.latency_ms).toFixed(2)+' ms':''}<br>${esc(result.evidence)}</span></div>`:'';}
function additionalPortAnalysisOptions(task){const a=task?.advanced;if(!a?.extended_checks&&!a?.web_scanner?.enabled)return {};return {advanced:{...(a.extended_checks?{extended_checks:true,discovery_profile:a.discovery_profile||'',sap_control:Boolean(a.sap_control),dns_zone:a.dns_zone||'',dns_record_types:a.dns_record_types||[]}:{}),...(a.web_scanner?.enabled?{web_scanner:{...a.web_scanner,resume:null}}:{})}};}
function identityEvidencePanel(rows){return rows?.length?`<section><h3>${tr('Identity evidence sources')}</h3>${rows.map(r=>`<p><strong>${esc(r.product)}</strong> ${esc(r.version||'')} · ${esc(r.protocol)}<br><small>${esc(r.source)} · ${tr('Server advertisement')}${r.mac_address?' · '+esc(r.mac_address):''}${r.hostname?' · '+esc(r.hostname):''}${r.operating_system?' · '+esc(r.operating_system):''}</small></p>`).join('')}</section>`:'';}
function nativeDiscoveryPanel(report){
 const neighbor=report?.neighbor,path=report?.network_path;
 return (neighbor?`<section class="native-evidence"><h3>${tr('Local neighbor evidence')}</h3><p>${badge(neighbor.status)} <span class="mono">${esc(neighbor.mac||'—')}</span> · ${tr('Interface index')} ${Number(neighbor.interface_index||0)}</p><p>${esc(neighbor.evidence)}</p></section>`:'')+(path?`<section class="native-evidence"><h3>${tr('Observed network path')}</h3><p>${badge(path.status)} · UDP ${Number(path.port)} · ${esc(path.reason||'')}</p><ol class="network-hop-list">${(path.hops||[]).map(hop=>`<li><span class="mono">${Number(hop.ttl)}</span><strong class="mono">${esc(hop.address||tr('No reply'))}</strong><small>${hop.latency_ms==null?'—':Number(hop.latency_ms).toFixed(2)+' ms'} · ${esc(hop.reason)}</small></li>`).join('')}</ol><small>${tr('Intermediate addresses are observations; no physical links or host ownership are inferred.')}</small></section>`:'');
}
function nativeChecksPanel(rows){return (rows||[]).length?`<h3>${tr('Native protocol checks')}</h3>${rows.map(row=>`<details class="native-check"><summary>${badge(row.status)} ${esc(row.title)}</summary><p>${esc(row.evidence)}</p>${Object.entries(row.details||{}).map(([label,values])=>`<div class="native-check-values"><strong>${esc(label)}</strong><ul>${(Array.isArray(values)?values:[]).map(value=>`<li>${esc(value)}</li>`).join('')}</ul></div>`).join('')}<p>${esc(row.recommendation)}</p></details>`).join('')}`:'';}
function serviceDetectionPanel(value){return value?`<section class="native-evidence service-detection"><h3>${esc(tr('Native service identification'))}</h3><p>${badge(value.status)} <strong>${esc(value.protocol||tr('Unknown'))}</strong> · ${esc(value.transport)} · ${esc(value.attempts)} ${esc(tr('connection attempts'))}</p><p>${esc(value.evidence)}</p></section>`:'';}
function osDiscoveryPanel(fingerprint){if(!fingerprint)return '';return `<div class="notice">${icon('network')}<span><strong>${esc(fingerprint.family)}</strong> · ${esc(fingerprint.confidence)} confidence · ${fingerprint.observations} ${tr('responses')}. <br>${tr('Unverified network-stack estimate; it does not identify an exact operating system.')} ${(fingerprint.candidates||[]).map(candidate=>`${esc(candidate.family)}: ${Number(candidate.score)} ${tr('points')}`).join(' · ')}${(fingerprint.evidence||[]).length?`<details><summary>${tr('Network stack evidence')}</summary>${fingerprint.evidence.map(item=>`<p>${esc(item)}</p>`).join('')}</details>`:''}</span></div>`;}
function discoveryPanel(asset){const d=asset.discovery||{};const live=d.liveness;return `<h3>Advanced discovery evidence</h3><p>Resolved IP: <span class="mono">${esc(d.address||'Not recorded')}</span> · ${discoveryResponded(asset)?'A response was observed':'No response establishes host availability'}</p>${identityEvidencePanel(d.identity_evidence)}${nativeChecksPanel(d.host_checks)}${osDiscoveryPanel(d.os_fingerprint)}${nativeDiscoveryPanel(d)}${live?`<div class="notice">${icon('shield')}<span>Host liveness: <strong>${esc(live.outcome)}</strong><br>Port scanning ${live.outcome==='alive'?'proceeded after confirmation':'was skipped because no method confirmed the host'}.</span></div>${livenessMethod('ICMP',live.icmp)}${livenessMethod('TCP',live.tcp)}${livenessMethod('ARP',live.arp)}`:''}${d.ping&&!live?`<div class="notice">${icon('network')}<span>ICMP: <strong>${esc(d.ping.status)}</strong>${d.ping.latency_ms!==null&&d.ping.latency_ms!==undefined?' · '+Number(d.ping.latency_ms).toFixed(2)+' ms':''}<br>${esc(d.ping.evidence)}</span></div>`:(live?'':'<p class="muted">ICMP echo was not requested.</p>')}${(d.udp||[]).length?table(['UDP port','State / protocol','Evidence'],d.udp.map(port=>`<tr><td class="mono">${port.port}</td><td>${badge(port.status)}<small>${serviceProtocolBadge({name:port.protocol,port:port.port},'UDP')}</small></td><td>${esc(port.evidence)}${(port.records||[]).length?`<details><summary>Advertised records · ${port.records.length}</summary>${port.records.map(record=>`<p><strong>${esc(record.kind)} · ${esc(record.name)}</strong><br>${esc(record.value)}</p>`).join('')}</details>`:''}</td></tr>`)):'<p class="muted">UDP, mDNS and SSDP probes were not requested.</p>'}<p class="muted">Unknown UDP results mean no usable reply; they do not establish an open port. Discovery metadata is untrusted. Advertised addresses and URLs are not automatically contacted. Unconfirmed liveness is not proof that a host is offline.</p>`;}
Object.assign(trText,{
  'Asset history':'Varlık geçmişi','Loading asset history…':'Varlık geçmişi yükleniyor…',
  'Records use the same host address. Network tasks belong to this workspace. SMB scans are shared across workspaces.':'Kayıtlar aynı hedef adresine aittir. Ağ görevleri bu çalışma alanından, SMB taramaları çalışma alanları arasında paylaşılan arşivden gelir.',
  'Previous observation':'Önceki gözlem','Current observation':'Güncel gözlem',
  'Previous findings could not be reassessed':'Önceki bulgular tekrar değerlendirilemedi',
  'Recorded findings':'Kayıtlı bulgular','No recorded observations for this address.':'Bu adres için kayıtlı gözlem yok.',
  'Unreadable SMB records':'Okunamayan SMB kayıtları','Newer records':'Daha yeni kayıtlar','Older records':'Daha eski kayıtlar'
});
function assetHistoryPanel(){
  return `<div id="asset-history" aria-live="polite"><p>${tr('Loading asset history…')}</p></div>`;
}
function assetHistoryObservation(event,kind){
  if(!event)return '—';
  const source=button(kind==='TCP'?'task-detail':'smb-scan-task-open',esc(event.source||event.source_id),'tasks',false,`data-id="${attr(event.source_id)}"`);
  return `<strong>${esc(tr(event.state))}</strong><small>${date(event.stamp)}</small>${source}${event.findings==null?'':`<small>${tr('Recorded findings')}: ${Number(event.findings)}</small>`}`;
}
async function loadAssetHistory(task,host,offset=0){
  const node=document.getElementById('asset-history'),workspace=currentWorkspaceId();
  if(!node)return;
  const current=()=>node.isConnected&&dialog.open&&workspace===currentWorkspaceId();
  node.textContent=tr('Loading asset history…');
  try{
    const result=await api('/api/smb-scan/asset-history',{task,host,offset},60000);
    if(!current())return;
    const rows=result.rows.map(({kind,subject,current,previous})=>{
      const gap=kind.startsWith('SMB')&&current.state!=='completed';
      return `<tr><td>${esc(kind)} · ${esc(subject)}</td><td>${assetHistoryObservation(previous,kind)}</td><td>${assetHistoryObservation(current,kind)}</td><td>${esc(current.detail||'—')}${gap?`<small>${tr('Previous findings could not be reassessed')}</small>`:''}</td></tr>`;
    });
    const pager=(label,next)=>button('asset-history-page',tr(label),'arrow',false,`${dataAttrs(task,host)} data-offset="${next}"`);
    node.innerHTML=`<p class="muted">${tr('Records use the same host address. Network tasks belong to this workspace. SMB scans are shared across workspaces.')}</p>${result.unreadable?`<p>${tr('Unreadable SMB records')}: ${Number(result.unreadable)}</p>`:''}${rows.length?table(['Service','Previous observation','Current observation','Evidence'].map(tr),rows):`<p>${tr('No recorded observations for this address.')}</p>`}<div class="actions">${offset?pager('Newer records',Math.max(0,offset-50)):''}${offset+rows.length<result.total?pager('Older records',offset+50):''}</div>`;
  }catch(error){if(current())node.textContent=error.message;}
}
function discoveryDialog(task,asset,tab='discovery'){assetContext=null;showInspection({kind:'asset',taskId:task.id,host:asset.host,tab},dialogHeader(esc(asset.host),'Target evidence · '+esc(task.name))+`${assetIdentity(task,asset)}<form id="asset-form" data-task="${attr(task.id)}" data-host="${attr(asset.host)}"><div class="dialog-body"><div class="port-tabs" role="tablist">${['discovery','asset-history'].map(key=>`<button type="button" role="tab" aria-selected="${(tab==='asset-history')===(key==='asset-history')}" data-action="port-tab" ${dataAttrs(task.id,asset.host)} data-tab="${key}">${tr(key==='discovery'?'Discovery':'Asset history')}</button>`).join('')}</div><div role="tabpanel">${tab==='asset-history'?assetHistoryPanel():discoveryPanel(asset)}</div><div class="field"><label for="asset-tags">Tags</label><input id="asset-tags" name="tags" maxlength="300" value="${attr(asset.tags)}"></div><div class="field"><label for="asset-notes">Notes</label><textarea id="asset-notes" name="notes" maxlength="8000">${esc(asset.notes)}</textarea></div><p id="asset-error" class="error-inline" role="alert"></p></div><div class="dialog-footer">${button('close','Close','close')}<button class="button primary" type="submit">Save context</button></div></form>`);if(tab==='asset-history')loadAssetHistory(task.id,asset.host);}
function fingerprintFactValue(label,value,fingerprint){
  if(!value)return '<span class="muted">Unknown · no supporting evidence</span>';
  if(label==='Observed MAC'){
    const vendor=fingerprint?.hardware_vendor;
    return `${vendor?technologyIcon(vendor):technologyIcon(value,{brand:false,category:'network'})}<span class="mono">${esc(value)}</span>`;
  }
  if(label==='OS confidence'){
    return osConfidenceChip(value);
  }
  if(label==='Device class'){
    return `${deviceGlyph(value,value)}<span>${esc(value)}</span>`;
  }
  if(['Verified service','Software vendor','Product','Operating system','Interface OUI registrant'].includes(label)){
    return `${technologyIcon(value)}${esc(value)}`;
  }
  return esc(value);
}
function certificateInventoryPanel(cert){
  if(!cert)return '';
  const facts=[['Subject',cert.subject],['Issuer',cert.issuer],['SHA-256',cert.sha256],['Certificate SHA-1 (legacy)',cert.sha1],['Public key SHA-256 (SPKI)',cert.public_key_sha256],['Serial number',cert.serial_number_hex],['Signature algorithm',cert.signature_algorithm],['Public key algorithm',cert.public_key_algorithm],['Public key bits',cert.public_key_bits],['Not before',cert.not_before==null?'':date(cert.not_before)],['Not after',cert.not_after==null?'':date(cert.not_after)]];
  return `<section class="certificate-inventory"><h3>${tr('TLS certificate inventory')}</h3><p class="muted">${tr(cert.metadata_complete?'Complete bounded public certificate metadata':'Legacy or incomplete certificate metadata')}</p><dl class="fingerprint-facts">${facts.map(([label,value])=>`<div><dt>${esc(tr(label))}</dt><dd class="mono" data-no-translate>${esc(value==null||value===''?tr('Not recorded'):String(value))}</dd></div>`).join('')}</dl>${(cert.extensions||[]).length?`<details><summary>${tr('Public certificate extensions')} · ${cert.extensions.length}</summary>${cert.extensions.map(extension=>`<details class="technology-detail"><summary>${esc(extension.oid)} ${extension.critical?tr('Critical'):''}</summary><pre>${esc(extension.value||tr('No decoded display value'))}</pre><details><summary>${tr('Encoded public extension')}</summary><pre>${esc(extension.der_hex||'')}</pre></details></details>`).join('')}</details>`:''}</section>`;
}
function fingerprintPanel(service,context=''){
  const f=service.fingerprint||{};
  const facts=[['Verified service',f.service_name],['Software vendor',f.vendor],['Product',f.product],['Version',f.version],['Observed hostname',f.hostname],['Operating system',f.operating_system],['OS confidence',f.os_confidence],['Device class',f.device_class],['Observed MAC',f.mac_address],['Interface OUI registrant',f.hardware_vendor]];
  return (typeof safeObservationPanel==='function'?safeObservationPanel(f.safe_observation):'')+(typeof inventoryChecksPanel==='function'?inventoryChecksPanel(f.inventory_checks):'')+serviceDetectionPanel(f.service_detection)+identityEvidencePanel(f.identity_evidence)+nativeChecksPanel(f.protocol_checks)+nativeWebScanPanel(f.web_scans,context)+certificateInventoryPanel(f.certificate)+`<dl class="fingerprint-facts">${facts.map(([label,value])=>`<div><dt>${label}</dt><dd>${fingerprintFactValue(label,value,f)}</dd></div>`).join('')}</dl><h3>Observed technologies</h3>${(f.technologies||[]).map(t=>`<details class="technology-detail"><summary>${technologyIcon(t.name)}${esc(t.name)} ${esc(t.version||'')}</summary><pre>${esc(t.evidence)}</pre></details>`).join('')||'<p class="muted">No supported technology signature observed.</p>'}<h3>Protocol & identification evidence</h3>${(f.evidence||[]).map(e=>`<pre>${esc(e)}</pre>`).join('')}${(f.errors||[]).map(e=>`<p class="muted">${esc(e)}</p>`).join('')}<h3>OS fingerprint hints</h3>${(f.os_hints||[]).map(h=>`<p><strong>${technologyIcon(h.family)}${esc(h.family)}</strong> · ${esc(h.confidence)}<br>${esc(h.evidence)}</p>`).join('')||'<p class="muted">No explicit OS banner signature observed.</p>'}<h3>TCP/IP stack traits</h3>${f.tcp_stack?`<dl class="fingerprint-facts"><div><dt>TTL</dt><dd>${f.tcp_stack.ttl}</dd></div><div><dt>TCP window</dt><dd>${f.tcp_stack.window_size}</dd></div><div><dt>IPv4 DF</dt><dd>${f.tcp_stack.dont_fragment?'Set':'Not set'}</dd></div><div><dt>MSS</dt><dd>${f.tcp_stack.mss??'Not observed'}</dd></div><div><dt>Window scale</dt><dd>${f.tcp_stack.window_scale??'Not observed'}</dd></div><div><dt>TCP options</dt><dd>${(f.tcp_stack.tcp_options||[]).map(esc).join(', ')||'Not observed'}</dd></div></dl>`:'<p class="muted">Raw TCP/IP traits require packet-capture scan mode.</p>'}<h3>CDN / WAF</h3>${(f.edge_services||[]).map(e=>`<p><strong>${technologyIcon(e.name)}${esc(e.name)} · ${esc(e.kind)}</strong><br>${esc(e.evidence)}<small>${esc(e.confidence)}</small></p>`).join('')||'<p class="muted">No supported edge signature observed.</p>'}<h3>Web feature IDs</h3>${Object.entries(f.web_fids||{}).map(([url,fid])=>`<details><summary>${esc(url)}</summary><pre>${esc(fid)}</pre>${button('fid-filter','Find matching features','search',false,`data-fid="${attr(fid)}"`)}</details>`).join('')||'<p class="muted">No web feature ID recorded.</p>'}<p class="muted">OS hints can come from banners or TCP/IP traits and remain unverified; packet traits are only available in packet-capture mode. OUI alone never sets an OS. Device class is a coarse keyword label. Edge labels are header claims. FID v1 is not a product or vulnerability identity.</p>`;
}
function credentialPanel(task,service,host){const audit=service.audit||{attempts:0,matches:[],errors:[]};return `<div class="notice">${icon('shield')}<span>${task.audit?.enabled?'Credential auditing was enabled for this task. Accepted credentials are an authentication result, not automatically a vulnerability.':'Credential auditing was not enabled for this task. Select it separately when creating a new scan.'}</span></div><p><strong>${audit.attempts||0}</strong> attempts · <strong>${(audit.matches||[]).length}</strong> accepted credential sets</p><div class="actions">${button('configure-port-audit','Configure audit of this port','settings',true,`${dataAttrs(task.id,host)} data-port="${service.port}"`)}</div>${(audit.matches||[]).map(m=>`<div class="finding-row"><span class="badge completed">Accepted</span><span>${esc(tr(credentialOrigin(m)))} · ${esc(factoryProfile(m)?.product||'')} · ${esc(m.protocol)} · ${esc(m.username || ((m.protocol==='snmp'||m.protocol==='vnc')?'password entry':''))}<small>Supplied password entry ${m.password_index+1} · password value is not retained</small></span></div>`).join('')}${(audit.errors||[]).map(e=>`<div class="error-box">${esc(e)}</div>`).join('')}<p class="muted">TLS protocols require trusted certificates; SSH requires a known host key. Missing adapter dependencies and incomplete authentication are shown as errors rather than success.</p>`;}
function assetDetail(taskId,host,selectedPort=null,tab='evidence'){
  const task=state.tasks.find(t=>t.id===taskId);const rawAsset=task?.assets.find(a=>a.host===host);if(!rawAsset)return;const asset=assetObservationModel(rawAsset);
  const service=asset.services.find(s=>s.port===Number(selectedPort))||asset.services[0];if(!service){discoveryDialog(task,asset,tab);return;}
  const previousForm=dialog.open&&assetContext?.taskId===taskId&&assetContext?.host===host?dialog.querySelector('#asset-form'):null;
  const draftNotes=previousForm?.elements.notes.value??asset.notes;const draftTags=previousForm?.elements.tags.value??asset.tags;
  const port=service.port;const related=task.findings.filter(f=>f.host===host&&f.port===port);
  const analyses=state.tasks.filter(t=>t.targets.trim()===host&&t.ports.trim()===String(port));
  const attrs=`${dataAttrs(taskId,host)} data-port="${port}"`;
  const evidence=`<h3>Protocol identification</h3><p>${esc(service.basis)}</p><pre>${esc(service.evidence)}</pre>${service.web_probe_error?`<div class="error-box">${esc(service.web_probe_error)}</div>`:''}<h3>Web detection</h3><p class="muted">${(service.web_pages||[]).length} verified HTTP/HTTPS endpoint(s) on this port. Each discovered endpoint has independent screenshot status.</p>`;
  const web=((service.web_pages||[]).map(w=>screenshotCard(w,taskId,host,port)).join('')+desktopCaptureEntries(service).map(({capture,index})=>desktopScreenshotCard(capture,taskId,host,port,index)).join(''))||`<div class="empty compact"><h3>${tr('No saved interface captures')}</h3><p>${tr('Run an authorized scan with screenshot capture enabled to record Web, RDP or VNC interfaces.')}</p></div>`;
  const risk=related.length?related.map(f=>`<button class="finding-row" data-action="finding-detail" data-task="${attr(taskId)}" data-id="${attr(f.id)}">${badge(f.severity)}<span>${esc(f.title)}</span>${badge(f.status)}${icon('arrow')}</button>`).join(''):`<div class="notice">${icon('shield')}<span>No built-in exposure rule matched this port. This does not establish the absence of vulnerabilities.</span></div>`;
  const history=analyses.length?analyses.map(t=>`<button class="finding-row" data-action="task-detail" data-id="${attr(t.id)}">${icon('tasks')}<span>${esc(t.name)}<small>${date(t.created_at)}</small></span>${badge(t.status)}${icon('arrow')}</button>`).join(''):'<p class="muted">No additional single-port analysis yet. Analyze this port again to create a separate task and preserve the current evidence.</p>';
  const historical=task.status==='imported'&&task.phase===desktopReportPhase;
  const tabs={discovery:'Discovery',evidence:'Evidence',fingerprint:'Vendor & technologies',
    ...(!historical?{credentials:'Credential audit'}:{}),web:'Web & screenshots',findings:`Findings (${related.length})`,history:'Analysis history','asset-history':tr('Asset history')};
  if(!Object.hasOwn(tabs,tab))tab='evidence';
  showInspection({kind:'asset',taskId,host,port,tab},dialogHeader(esc(host),`Asset workspace · ${esc(task.name)}`)+`${assetIdentity(task,asset)}<div class="asset-workbench"><aside class="port-sidebar"><h3>Open TCP ports</h3>${asset.services.map(s=>{const svc=protocolServiceKey(s.fingerprint?.service_name||s.name);const fam=protocolFamilyKey(s.fingerprint?.service_name||s.name);return `<button class="port-choice protocol-tint ${s.port===port?'selected':''}" data-action="port-detail" data-protocol="${attr(svc)}" data-family="${attr(fam)}" ${dataAttrs(taskId,host)} data-port="${s.port}" ${s.port===port?'aria-current="true"':''}>${serviceIdentityIcon(s)}<strong>${s.port}</strong><span>${esc(s.name)}<small>${(s.web_pages||[]).length?`${s.web_pages.length} web endpoint(s)`:'TCP service'}</small></span>${icon('arrow')}</button>`;}).join('')}</aside><section class="port-analysis"><div class="port-heading"><div><span class="eyebrow">TCP PORT ${port}</span><h2>${serviceProtocolBadge(service)}</h2>${serviceTechnologyBadges(service)}<span class="status-line"><span class="online-dot"></span>${tr(historical?'Reported as open':'Open in this assessment')}</span></div><div class="actions">${historical?'':button('reanalyze-port','Analyze port again','refresh',true,attrs)}${button('asset-refresh','Reload results','refresh',false,attrs)}${button('export-port','Export evidence','download',false,attrs)}</div></div><div class="port-tabs" role="tablist" aria-label="Port analysis">${Object.entries(tabs).map(([key,label])=>`<button role="tab" aria-selected="${tab===key}" data-action="port-tab" ${attrs} data-tab="${key}">${label}</button>`).join('')}</div><div class="port-tab-content" role="tabpanel" aria-label="${tabs[tab]}">${({discovery:discoveryPanel(asset),evidence,fingerprint:fingerprintPanel(service,attrs),credentials:credentialPanel(task,service,host),web,findings:risk,history,'asset-history':assetHistoryPanel()})[tab]||evidence}</div></section></div><form id="asset-form" data-task="${attr(taskId)}" data-host="${attr(host)}"><div class="dialog-body"><div class="form-section">ASSET CONTEXT · SHARED ACROSS PORTS</div><div class="field-row"><div class="field"><label for="asset-tags">Tags</label><input id="asset-tags" name="tags" maxlength="300" placeholder="production, infrastructure" value="${attr(draftTags)}"></div><div class="field"><label for="asset-notes">Notes</label><textarea id="asset-notes" name="notes" maxlength="8000" placeholder="Add ownership or follow-up actions…">${esc(draftNotes)}</textarea></div></div><p class="error-inline" id="asset-error" role="alert"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">Close</button><button class="button primary" type="submit">${icon('check')}Save context</button></div></form>`);
  dialog.classList.add('asset-dialog');assetContext={taskId,host,port,tab};
  if(tab==='asset-history')loadAssetHistory(taskId,host);
}

function evidenceEvents(host,port,ruleId,findingId){
  const rows=new Map(),sources=new Set();
  for(const task of state.tasks)for(const finding of task.findings.filter(f=>f.host===host&&f.port===port&&f.rule_id===ruleId&&(!findingId||f.id===findingId))){
    sources.add(JSON.stringify([task.id,finding.id]));
    for(const event of finding.history?.length?finding.history:[{timestamp:task.finished_at||task.created_at,action:'observed',status:finding.status,evidence:finding.evidence}]){
      const stamp=event.timestamp||task.finished_at||task.created_at,key=JSON.stringify(['finding',stamp,event.action,event.status,event.evidence,finding.id]);
      if(!rows.has(key))rows.set(key,{key,stamp,kind:event.action==='observed'?'observation':'decision',label:event.action==='observed'?'Observed':'Status changed',status:event.status,evidence:event.evidence,taskId:task.id,source:task.name});
    }
  }
  for(const item of opsData?.cases||[]){if(!sources.has(JSON.stringify([item.task_id,item.finding_id])))continue;
    for(const event of item.history||[]){const key=JSON.stringify(['case',item.key,event.timestamp,event.action,event.note]);rows.set(key,{key,stamp:event.timestamp,kind:'decision',label:'Work history',status:event.action,evidence:event.note,source:item.title});}
  }
  for(const item of opsData?.operations?.verifications||[]){if(item.host!==host||item.port!==port||item.rule_id!==ruleId||(findingId&&item.finding_id!==findingId))continue;
    for(const finished of [false,true]){const stamp=finished?item.finished_at:item.requested_at;if(!stamp)continue;const key=JSON.stringify(['verification',item.id,finished]);rows.set(key,{key,stamp,kind:'verification',label:finished?'Verification result':'Verification requested',status:finished?item.status:'requested',evidence:finished?(item.current_evidence||item.error||'Not recorded'):item.previous_evidence,taskId:item.task_id,source:item.id});}
  }
  return Array.from(rows.values()).sort((a,b)=>a.stamp-b.stamp||a.key.localeCompare(b.key));
}
function findingTimeline(host,port,ruleId,findingId){
  const events=evidenceEvents(host,port,ruleId,findingId),groups=new Map(),locale=state.settings.language==='tr'?'tr-TR':'en-US';
  for(const event of events){const label=event.stamp?new Date(event.stamp*1000).toLocaleDateString(locale,{year:'numeric',month:'long',day:'numeric'}):tr('Not recorded');if(!groups.has(label))groups.set(label,[]);groups.get(label).push(event);}
  return `${!opsData?`<p class="muted">${tr(opsError?'Context unavailable':'Loading context…')}</p>`:''}`+(events.length?Array.from(groups,([day,rows])=>`<section class="evidence-day"><h4>${esc(day)}</h4><ol class="evidence-history">${rows.map(event=>`<li class="${event.kind}"><details data-evidence-key="${attr(event.key)}"><summary>${icon(event.kind==='observation'?'tasks':event.kind==='verification'?'refresh':'shield')}<time class="mono">${date(event.stamp)}</time><strong>${tr(event.label)}</strong><span>${esc(tr(event.status||'Not recorded'))}</span></summary><div><p>${esc(event.source)}</p><pre>${esc(event.evidence||tr('Not recorded'))}</pre>${event.taskId&&state.tasks.some(t=>t.id===event.taskId)?button('task-detail',tr('Source scan'),'tasks',false,`data-id="${attr(event.taskId)}"`):''}</div></details></li>`).join('')}</ol></section>`).join(''):`<p class="muted">${tr('No prior evidence events.')}</p>`);
}
function updateEvidenceTimeline(){
  const node=document.getElementById('finding-timeline');if(!node||inspectionContext?.kind!=='finding')return;
  const task=state.tasks.find(t=>t.id===inspectionContext.taskId),finding=task?.findings.find(f=>f.id===inspectionContext.id);if(!finding)return;
  const html=findingTimeline(finding.host,finding.port,finding.rule_id,finding.id);if(node.__evidenceHtml===html)return;
  const opened=new Set(Array.from(node.querySelectorAll('details[open]')).map(d=>d.dataset.evidenceKey));node.innerHTML=html;node.__evidenceHtml=html;for(const detail of node.querySelectorAll('details'))if(opened.has(detail.dataset.evidenceKey))detail.open=true;
}

function findingHttpEvidence(task,finding){
  if(finding.finding_type==='nuclei_template_match')return [];
  const locations=String(finding.evidence||'').split(/\s+/).filter(token=>/^https?:\/\//.test(token)).map(token=>token.replace(/[,;:)\].]+$/,''));
  return (task.assets||[]).filter(asset=>asset.host===finding.host).flatMap(asset=>(asset.services||[]).filter(service=>Number(service.port)===Number(finding.port))).flatMap(service=>(service.fingerprint?.web_scans||[]).flatMap(report=>(report.exchanges||[]).filter(exchange=>locations.some(location=>location===report.origin+exchange.path||location.startsWith(report.origin+exchange.path+'?'))).map(exchange=>({...exchange,origin:report.origin,assessed_at:report.assessed_at}))));
}
function findingPageContext(task,finding){
  if(finding.finding_type==='nuclei_template_match')return [];
  const locations=String(finding.evidence||'').split(/\s+/).filter(token=>/^https?:\/\//.test(token)).map(token=>token.replace(/[,;:)\].]+$/,''));
  return (task.assets||[]).filter(asset=>asset.host===finding.host).flatMap(asset=>(asset.services||[]).filter(service=>Number(service.port)===Number(finding.port))).flatMap(service=>(service.fingerprint?.web_scans||[]).flatMap(report=>{
    const pages=(report.pages||[]).filter(page=>locations.some(location=>location===report.origin+page.path||location.startsWith(report.origin+page.path+'?')));
    return pages.length?[{origin:report.origin,assessed_at:report.assessed_at,status:report.status,session:report.session,pages,surfaces:(report.surfaces||[]).filter(surface=>pages.some(page=>page.path===surface.path)),coverage:report.coverage,limitations:report.limitations}]:[];
  }));
}
function httpHeaderLines(headers){
  return Array.isArray(headers)&&headers.length?headers.map(row=>Array.isArray(row)?`${row[0]}: ${row[1]}`:String(row)).join('\n'):tr('Not retained.');
}
function httpExchangeDetails(exchange,open=false){
  if(!exchange||typeof exchange!=='object')return '';
  return `<details class="finding-http-exchange" ${open?'open':''}><summary>${tr('Captured exchange')} · <span class="mono">${esc(exchange.method||'GET')} ${esc(exchange.path||'/')}</span> · HTTP ${Number(exchange.status||0)}${exchange.truncated?' · '+tr('Truncated evidence'):''}</summary><h4>${tr('Sent request headers')}</h4><pre>${esc(httpHeaderLines(exchange.request_headers))}</pre><h4>${tr('Request body prefix')}</h4><pre>${esc(exchange.request_body_prefix||tr('No text body retained.'))}</pre><h4>${tr('Response headers')}</h4><pre>${esc(httpHeaderLines(exchange.response_headers))}</pre><h4>${tr('Response body prefix')}</h4><pre>${esc(exchange.response_body_prefix||tr('No text body retained.'))}</pre><p class="muted mono">SHA-256 ${esc(exchange.response_sha256||tr('Not reported yet'))} · ${Number(exchange.response_length||0).toLocaleString()} bytes</p></details>`;
}
function findingDescriptionBlock(finding){
  if(!finding?.description)return '';
  return `<h3>${tr('Vulnerability description')}</h3><p class="finding-description">${esc(finding.description)}</p>`;
}
Object.assign(trText,{
 'Finding-linked HTTP exchange':'Bulguya bağlı HTTP işlemi',
 'Related HTTP records (origin and path)':'İlgili HTTP kayıtları (origin ve yol)',
 'No HTTP exchange is linked to this finding.':'Bu bulguya bağlı HTTP kaydı yok.',
 'New Cumo web findings require a retained HTTP exchange. Other checks remain in scan coverage.':'Cumo’nun yeni web bulguları için kayıtlı HTTP işlemi gerekir. Diğer kontroller tarama kapsamında görünür.',
 'The template engine reported a summary for this observation. Its triggering request and response were not retained.':'Şablon motoru bu gözlem için bir özet verdi. Bulguyu tetikleyen istek ve yanıt kaydedilmedi.'
});
function findingHttpPanel(task,finding){
  const exchanges=findingHttpEvidence(task,finding);
  const direct=finding.http_exchange?'<h4>'+tr('Finding-linked HTTP exchange')+'</h4>'+httpExchangeDetails(finding.http_exchange,true):
    '<p class="notice">'+tr(finding.finding_type==='nuclei_template_match'?'The template engine reported a summary for this observation. Its triggering request and response were not retained.':'No HTTP exchange is linked to this finding.')+'</p>';
  const context=findingPageContext(task,finding);
  const pageContext=context.length?`<details class="finding-page-context"><summary>${tr('Page and assessment context')}</summary><pre>${esc(JSON.stringify(context,null,2))}</pre></details>`:'';
  const actions=button('finding-evidence-export','Download finding evidence','download',false,`data-task="${attr(task.id)}" data-id="${attr(finding.id)}"`)+['html','pdf'].map(format=>button('finding-scan-report',format==='html'?'Source scan HTML':'Source scan PDF','reports',false,`data-task="${attr(task.id)}" data-format="${format}"`)).join('');
  return `<section class="finding-http-evidence"><div class="panel-header"><div><h3>${tr('HTTP request and response')}</h3></div><div class="actions">${actions}</div></div>${direct}${pageContext}${exchanges.length?'<h4>'+tr('Related HTTP records (origin and path)')+'</h4>'+exchanges.map((exchange,index)=>`<details class="http-evidence-exchange" ${index===0?'open':''}><summary><strong>${tr('HTTP exchange')} ${index+1}</strong> <span class="mono">${esc(exchange.path)}</span> · HTTP ${Number(exchange.status)} ${exchange.truncated?`· ${tr('Truncated evidence')}`:''}</summary><p class="muted">${esc(exchange.body_note)}</p><p class="muted">${date(exchange.assessed_at)} · ${esc(exchange.origin)}</p><div class="http-evidence-pair"><section><h4>${tr('Sent request')}</h4><pre>${esc(exchange.request)}</pre><small class="mono">SHA-256 ${esc(exchange.request_sha256)}</small></section><section><h4>${tr('Received response')}</h4><h5>${tr('Response headers')}</h5><pre>${esc(exchange.response_headers)}</pre><h5>${tr('Response body')}</h5><pre>${esc(exchange.response_body||tr('No text body retained.'))}</pre><small class="mono">SHA-256 ${esc(exchange.response_sha256)}</small></section></div></details>`).join(''):''}</section>`;
}
function findingDetail(taskId,id){const task=state.tasks.find(t=>t.id===taskId);const f=task?.findings.find(f=>f.id===id);if(!f)return;const related=relatedFindings(task,f);const relatedHtml=relatedEvidenceCluster(taskId,f,related);const tlsCard=findingVisualKind(f)==='tls'?tlsCertCard(task,f):'';showInspection({kind:'finding',taskId,id},dialogHeader(esc(f.title),`${esc(f.host)}:${f.port} · ${esc(f.rule_id)}`)+`<form id="finding-form" data-task="${attr(taskId)}" data-id="${attr(id)}"><div class="dialog-body"><div class="dialog-meta">${badge(f.severity)}${badge(f.status)}${findingTypeBadge(f)}${f.vulnerability_id?`<span class="badge outline">${esc(f.vulnerability_id)}</span><span class="badge outline">${esc(f.finding_type)}</span>${f.cvss_score!==null&&f.cvss_score!==undefined?`<span class="badge outline">CVSS ${esc(f.cvss_score)}</span>`:''}${f.known_exploited?'<span class="badge danger">CISA KEV</span>':''}${f.epss_score!=null?`<span class="badge outline">EPSS ${Number(f.epss_score).toFixed(3)} · p${Number(f.epss_percentile||0).toFixed(2)}</span>`:''}`:f.finding_type==='osv_package_candidate'?`<span class="badge outline">${esc(f.finding_type)}</span>${f.epss_score!=null?`<span class="badge outline">EPSS ${Number(f.epss_score).toFixed(3)}</span>`:''}`:''}${confidenceMeter(f)}</div><div class="inspection-related">${task.assets.some(a=>a.host===f.host)?button('asset-detail','Affected asset','assets',false,dataAttrs(taskId,f.host)):''}${button('task-detail','Source scan','tasks',false,`data-id="${attr(taskId)}"`)}</div>${tlsCard}${findingDescriptionBlock(f)}<h3>Collected evidence</h3><pre>${esc(f.evidence)}</pre>${findingHttpPanel(task,f)}<h3>Evidence timeline</h3><section id="finding-timeline" class="event-timeline" aria-label="Evidence timeline">${findingTimeline(f.host,f.port,f.rule_id,f.id)}</section>${relatedHtml}<h3>Recommended follow-up</h3><p>${esc(f.recommendation)}</p>${f.references?.length?`<h3>Advisory references</h3><ul>${f.references.filter(url=>/^https?:\/\//i.test(url)).map(url=>`<li><a href="${attr(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a></li>`).join('')}</ul>`:''}<div class="field"><label for="finding-status">Review status</label><select name="status" id="finding-status">${['open','reviewed','accepted','resolved','not_applicable'].map(s=>`<option value="${s}" ${s===f.status?'selected':''}>${esc(tr(TRIAGE_LABELS[s]))}</option>`).join('')}</select><small>Changing status records your decision; it does not run another scan. ${tr('not_applicable')} means this candidate does not apply to the asset.</small></div><p class="error-inline" id="finding-error" role="alert"></p></div><div class="dialog-footer"><button class="button" type="button" data-action="close">Cancel</button><button class="button primary" type="submit">${icon('check')}Save review</button></div></form>`);}

Object.assign(trText,{
 'SMB file-share session inventory (requires TCP, extended checks and one supplied audit pair)':'SMB dosya paylaşım oturumları (TCP, genişletilmiş denetimler ve tek kimlik bilgisi gerekir)',
 'SMB domains, users and groups (requires TCP, extended checks and one supplied audit pair)':'SMB etki alanları, kullanıcılar ve gruplar (TCP, genişletilmiş denetimler ve tek kimlik bilgisi gerekir)',
 'Manager target inventory (verified TLS, custom audit pair and factory defaults off)':'Yönetim hedef envanteri (doğrulanmış TLS, özel kimlik bilgisi ve kapalı varsayılan parolalar)',
 'Manager trusted CA certificates · optional':'Yönetim sunucusu güvenilir CA sertifikaları · isteğe bağlı',
 'Location map':'Konum haritası','Prepare KML':'KML hazırla','Download KML':'KML indir',
 'Supplied coordinates':'Sağlanan koordinatlar','Generate map':'Harita oluştur',
 'Use one IP, latitude, longitude, optional label record per line. Up to 512 records; labels may contain commas. Coordinates are unverified.':'Her satıra IP, enlem, boylam ve isteğe bağlı etiket yazın. En fazla 512 kayıt; etiketler virgül içerebilir. Koordinatlar doğrulanmamıştır.',
 'No location lookup, target expansion or scan. The file is downloaded to your browser.':'Konum sorgusu, hedef genişletme veya tarama yapılmaz. Dosya tarayıcınıza indirilir.',
 'Coordinates changed; generate the map again.':'Koordinatlar değişti; haritayı yeniden oluşturun.',
 'Preparing location map…':'Konum haritası hazırlanıyor…','Ready for download':'İndirmeye hazır'
});
function openLocationMap(){
 showDialog(dialogHeader('Location map','No location lookup, target expansion or scan. The file is downloaded to your browser.')+`<form id="location-map-form"><div class="dialog-body"><div class="field"><label for="location-map-values">${tr('Supplied coordinates')}</label><textarea id="location-map-values" maxlength="131072" rows="8" spellcheck="false" required placeholder="192.0.2.5,41.01,28.97,Office&#10;2001:db8::1,39.93,32.86,Lab"></textarea><small>${tr('Use one IP, latitude, longitude, optional label record per line. Up to 512 records; labels may contain commas. Coordinates are unverified.')}</small></div><p id="location-map-status" role="status" aria-live="polite"></p></div><div class="dialog-footer"><button class="button primary" type="submit">${tr('Generate map')}</button><button class="button" id="location-map-download" type="button" disabled>${tr('Download KML')}</button></div></form>`);
 const form=document.getElementById('location-map-form'),input=document.getElementById('location-map-values'),status=document.getElementById('location-map-status'),save=document.getElementById('location-map-download'),submit=form.querySelector('[type=submit]');let revision=0,prepared=null;
 input.addEventListener('input',()=>{revision++;prepared=null;save.disabled=true;status.textContent=tr('Coordinates changed; generate the map again.');});
 form.addEventListener('submit',async event=>{event.preventDefault();const requested=++revision;prepared=null;save.disabled=true;submit.disabled=true;status.textContent=tr('Preparing location map…');try{const result=await api('/api/native/geolocation-kml',{values:input.value});if(!form.isConnected||revision!==requested)return;prepared=result;save.disabled=false;status.textContent=`${result.points} ${tr('points')} · ${result.duplicates} ${tr('duplicates removed')} · ${tr('Ready for download')}`;}catch(error){if(form.isConnected&&revision===requested)status.textContent=error.message;}finally{if(form.isConnected)submit.disabled=false;}});
 save.addEventListener('click',()=>{if(prepared)download(prepared.filename,prepared.content_type,prepared.kml);});
}
function download(filename,mime,text){const url=URL.createObjectURL(new Blob([text],{type:mime}));const a=document.createElement('a');a.href=url;a.download=filename;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function csvCell(value){let text=String(value??'');if(/^[\s\u0000-\u001f\ufeff]*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]/.test(text))text="'"+text;return '"'+text.replace(/"/g,'""')+'"';}
function exportCsv(){
  const rows=[['Host','Protocol','Port','Service','State','Identification basis','Software vendor','Product','Version','OS hint','FID','CDN / WAF','Evidence','Tags','Notes','Task']];
  const observations=scopedObservationAssets();
  const records=page==='assets'?observations.filter(matchesInventoryFilters):observations;
  for(const a of records){
    for(const service of a.services){
      const f=service.fingerprint||{};
      rows.push([a.host,'TCP',service.port,service.name,'open',service.basis,f.vendor,f.product,f.version,f.operating_system,f.fid,(f.edge_services||[]).map(e=>e.kind+': '+e.name).join('; '),service.evidence,a.tags,a.notes,a.taskName]);
    }
    for(const port of a.discovery?.udp||[])rows.push([a.host,'UDP',port.port,port.protocol,port.status,'Directed datagram probe','','','','','', '',port.evidence+' '+JSON.stringify(port.records||[]),a.tags,a.notes,a.taskName]);
    for(const check of a.discovery?.host_checks||[])rows.push([a.host,a.host.startsWith('local-link:')?'LINK':'HOST','',check.title,check.status,'Host-scoped observation','','','','','','',check.evidence+' '+JSON.stringify(check.details||{}),a.tags,a.notes,a.taskName]);
    for(const identity of a.discovery?.identity_evidence||[])rows.push([a.host,'HOST','',identity.protocol,'advertised',identity.source,'',identity.product,identity.version,identity.operating_system,'','',JSON.stringify(identity),a.tags,a.notes,a.taskName]);
    if(a.discovery?.ping)rows.push([a.host,'ICMP','',a.host.includes(':')?'Echo v4/v6':'Echo',a.discovery.ping.status,'Correlated echo probe','','','','','','',a.discovery.ping.evidence,a.tags,a.notes,a.taskName]);
  }
  download('cumo-assets.csv','text/csv;charset=utf-8','\uFEFF'+rows.map(r=>r.map(csvCell).join(',')).join('\r\n'));
  toast(`Exported ${rows.length-1} observation records`);
}

function exportRemediationPlan(){
  const rows=[['Severity','Host','Port','Finding','Rule ID','Finding type','CVE','CVSS','Known exploited (CISA KEV)','Advisory references','Evidence','Recommended action','Review status','Asset tags','Asset owner / notes','Task']];
  for(const task of selectedTasks()){
    if(!task.findings.length)continue;
    const assetsByHost=new Map();
    for(const asset of task.assets)if(!assetsByHost.has(asset.host))assetsByHost.set(asset.host,asset);
    for(const item of task.findings){
      const asset=assetsByHost.get(item.host);
      rows.push([item.severity,item.host,item.port,item.title,item.rule_id,item.finding_type||'exposure_observation',item.vulnerability_id||'',item.cvss_score??'',item.known_exploited?'yes':'no',(item.references||[]).join('; '),item.evidence,item.recommendation,item.status,asset?.tags||'',asset?.notes||'',task.name]);
    }
  }
  download('cumo-remediation-plan.csv','text/csv;charset=utf-8','\uFEFF'+rows.map(row=>row.map(csvCell).join(',')).join('\r\n'));
  toast(`Exported ${rows.length-1} remediation items`);
}

async function downloadReportPack(scope){
  const selected=taskFilter==='all'?'':'/'+encodeURIComponent(taskFilter);
  const result=await api('/api/report/'+encodeURIComponent(scope)+selected,undefined,180000);
  if(typeof result?.document!=='string'||!result.document)throw new Error('Report pack response was not a document');
  download('cumo-report-'+scope+'.html','text/html; charset=utf-8',result.document);
  toast('Report pack downloaded');
}
async function downloadReport(kind,template='technical'){
  if(!selectedTasks().length){toast('Create or import a task before generating a report');return;}
  const params=new URLSearchParams({template});
  if(taskFilter!=='all')params.set('tasks',taskFilter);
  const workspaceId=currentWorkspaceId();
  const headers=workspaceId?{'X-Cumo-Workspace':workspaceId}:{};
  const response=await fetch(`/api/report.${kind}?${params}`,{headers,signal:AbortSignal.timeout(180000)});
  if(!response.ok){const message=await response.text();throw new Error(message.slice(0,300)||'Report could not be created');}
  const blob=await response.blob();
  download(kind==='pdf'?'cumo-assessment.pdf':`cumo-assessment-${template}.html`,blob.type,blob);
  toast(kind==='pdf'?'PDF assessment downloaded':'HTML assessment downloaded');
}

document.addEventListener('click',async event=>{
  const element=event.target.closest('[data-action]');if(!element)return;
  const action=element.dataset.action;
  try{
    if(handleWorkspaceAction(element))return;
    if(await handleAssuranceAction(element))return;
    if(await handleOperationsAction(element))return;
    if(handleAnalysisAction(element))return;
    if(action==='ad-task-rerun'||action==='ad-task-report'){await openAdTask(element.dataset.id,action==='ad-task-rerun');return;}
    if(action==='ad-task-new'){adRerunDraft=null;adMessage='';render();return;}
    if(action.startsWith('go-')){location.hash=action.slice(3);return;}
    if(action==='native-web-resume'){prepareNativeWebContinuation(element);return;}
    if(action==='settings'){location.hash='settings';return;}
    if(action==='workspace-select'){
      if(busy)return;busy=true;
      try{await api('/api/workspaces/select',{id:element.dataset.id});adoptWorkspace(element.dataset.id);await refresh(true,true);if(typeof refreshOperations==='function')await refreshOperations(true);if(typeof refreshAssurance==='function')await refreshAssurance(true);if(!disconnected)toast(tr('Workspace switched'));}catch(error){toast(error.message);}finally{busy=false;}
      return;
    }
    if(action==='workspace-create'){openWorkspaceCreateDialog();return;}
    if(action==='workspace-delete'){openWorkspaceDeleteDialog(element.dataset.id,element.dataset.name||'');return;}
    if(action==='workspace-delete-confirm'){
      if(busy)return;busy=true;
      try{const result=await api(`/api/workspaces/${encodeURIComponent(element.dataset.id)}/delete`,{});dialog.close();if(result.active_id)adoptWorkspace(result.active_id);else invalidateWorkspaceCaches();await refresh(true,true);if(typeof refreshOperations==='function')await refreshOperations(true);if(typeof refreshAssurance==='function')await refreshAssurance(true);toast(tr('Workspace deleted'));}catch(error){toast(error.message);}finally{busy=false;}
      return;
    }
    if(action==='menu'){if(matchMedia('(min-width: 761px)').matches)setSidebarCollapsed(!sidebarCollapsed);else setNavigation(!document.body.classList.contains('menu-open'));return;}
    if(action==='close-menu'){setNavigation(false);return;}
    if(action==='vulnerability-update-nvd'){element.disabled=true;try{const result=await api('/api/vulnerability-intel/nvd/update',{});await refresh();toast(tr(result.started?'Full NVD update started':'An NVD update is already running'));}finally{if(element.isConnected)element.disabled=Boolean(state.vulnerability_intel_status?.mirror?.running);}return;}if(action==='close'){dialog.close();return;}if(action==='vulnerability-import-nvd'){document.getElementById('vulnerability-nvd-file').click();return;}if(action==='vulnerability-import-kev'){document.getElementById('vulnerability-kev-file').click();return;}if(action==='vulnerability-import-epss'){document.getElementById('vulnerability-epss-file').click();return;}if(action==='vulnerability-update-kev'){const output=document.getElementById('vulnerability-intel-error');if(busy)return;busy=true;element.disabled=true;try{if(output)output.textContent='Fetching the current CISA KEV catalog…';const result=await api('/api/vulnerability-intel/kev/update',{});await refresh();if(output)output.textContent=`${result.kev_ids} CISA KEV identifiers loaded; ${result.matched_cves} match imported version ranges.`;toast(tr('CISA KEV catalog updated'));}finally{busy=false;if(element.isConnected)element.disabled=false;}return;}if(action==='vulnerability-update-epss'){const output=document.getElementById('vulnerability-intel-error');if(busy)return;busy=true;element.disabled=true;try{if(output)output.textContent='Fetching the current FIRST EPSS catalog…';const result=await api('/api/vulnerability-intel/epss/update',{});await refresh();if(output)output.textContent=`${result.epss_scores} EPSS scores loaded.`;toast(tr('FIRST EPSS catalog updated'));}finally{busy=false;if(element.isConnected)element.disabled=false;}return;}if(action==='vulnerability-search-nvd'){const keyword=document.getElementById('vulnerability-search').value.trim();if(!keyword)throw new Error('Enter a vendor or product keyword');if(busy)return;busy=true;element.disabled=true;const output=document.getElementById('vulnerability-intel-error');try{if(output)output.textContent='Searching NVD CVE 2.0…';const result=await api('/api/vulnerability-intel/nvd/search',{keyword},35000);await refresh();if(output)output.textContent=tr(`Imported ${result.imported} product/version ranges; ${result.records} ranges total.`);toast(tr('NVD product search completed'));}finally{busy=false;if(element.isConnected)element.disabled=false;}return;}
    if(action==='nuclei-preset-balanced'){applyNucleiSpeedPreset('balanced');return;}
    if(action==='nuclei-preset-fast'){applyNucleiSpeedPreset('fast');return;}
    if(action==='nuclei-update'){element.disabled=true;try{await api('/api/nuclei/templates/update',{});await refresh();toast(tr('Nuclei template update started'));}finally{if(element.isConnected)element.disabled=Boolean(state.nuclei_status?.update?.running);}return;}
    if(action==='dictionary-edit'){await editDictionary(element.dataset.profile);return;}
    if(action==='dictionary-replace'){
      const input=document.createElement('input');input.type='file';input.accept='.txt,.dict,text/plain';input.onchange=async()=>{try{const file=input.files[0];if(!file)return;if(file.size>262144)throw new Error('Dictionary file exceeds 256 KiB');const area=document.getElementById('dictionary-content');if(!area)throw new Error('Open a dictionary before replacing it');area.value=(await file.text()).replace(/^\uFEFF/,'');toast('Dictionary file loaded. Save to keep this workspace copy.');}catch(error){toast(error.message);}};input.click();return;
    }
    if(action==='dictionary-reset'){const profile=element.dataset.profile;showDialog(dialogHeader('Restore the bundled dictionary?',esc(profile))+`<div class="dialog-body"><p>This discards the workspace copy and uses the shipped ${esc(profile)} dictionary again. Unsaved edits in the editor are discarded.</p></div><div class="dialog-footer"><button class="button" data-action="dictionary-edit" data-profile="${attr(profile)}">Back to editor</button><button class="button primary" data-action="dictionary-reset-confirm" data-profile="${attr(profile)}">Restore bundled</button></div>`);return;}
    if(action==='dictionary-reset-confirm'){await api('/api/dictionaries/'+encodeURIComponent(element.dataset.profile)+'/reset',{});dialog.close();await refresh();toast('Bundled dictionary restored');return;}
    if(action==='refresh'){await refresh(true,true);return;}
    if(action==='fofa-subdomains'){const domain=document.getElementById('fofa-domain').value.trim().toLowerCase();if(!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain))throw new Error('Enter a valid domain name');fofaQuery=`domain=\"${domain}\"`;render();return;}
    if(action==='fofa-import'){const targets=[...document.querySelectorAll('input[name=fofa-target]:checked')].map(input=>input.value).filter(Boolean);if(!targets.length)throw new Error('Select at least one target');newScan('Minimal');document.getElementById('scan-targets').value=[...new Set(targets)].join('\n');return;}
    if(action==='report-logo-clear'){const hidden=document.getElementById('report-logo-b64');const file=document.getElementById('report-logo');if(hidden)hidden.value='';if(file)file.value='';toast(tr('Report logo cleared'));return;}
    if(action==='new-scan'){newScan(element.dataset.preset||'Default');return;}
    if(action==='preset'){applyScanPortProfile(element.dataset.preset);return;}
    if(action==='rule-detail'){ruleDetail(element.dataset.id);return;}
    if(action==='export-rules'){download('cumo-exposure-rules.json','application/json',JSON.stringify(rules,null,2));return;}
    if(action==='unified-entry-detail'){unifiedEntryDetail(element.dataset.id,element.dataset.kind);return;}if(action==='unified-prev'||action==='unified-next'){unifiedPage=Math.max(0,unifiedPage+(action==='unified-next'?1:-1));const node=document.getElementById('unified-rule-results');if(node)node.innerHTML=unifiedCatalogView();return;}if(action==='task-log-toggle'){await openTaskLog(element.dataset.id);return;}if(action==='poc-load'){acceptPocCatalog(await api('/api/poc-rules'));renderPocRuntime();return;}
    if(action==='poc-debug'){pocDebug(Number(element.dataset.index));return;}
    if(action==='poc-typed-detail'){const rule=await api('/api/poc-rules/'+Number(element.dataset.index));showDialog(dialogHeader(esc(rule.name||rule.id),'Typed Rust rule structure')+`<div class="dialog-body"><pre>${esc(JSON.stringify(rule,null,2))}</pre></div><div class="dialog-footer">${button('poc-debug','Back to local runner','play',false,`data-index="${Number(element.dataset.index)}"`)}${button('close','Close','close')}</div>`);return;}
    if(action==='poc-prev'||action==='poc-next'){pocPage+=action==='poc-next'?1:-1;renderPocRuntime();return;}
    if(action==='custom-rules'){customRuleEditor();return;}
    if(action==='custom-rules-example'){const draft=customDraft();draft.rules.push(sampleCustomRule());document.getElementById('custom-rules-json').value=JSON.stringify(draft,null,2);return;}
    if(action==='custom-rules-export'){download('cumo-custom-rules.json','application/json',JSON.stringify(await api('/api/rules/export'),null,2));return;}
    if(action==='custom-rules-import'){const input=document.createElement('input');input.type='file';input.accept='.json,application/json';input.onchange=async()=>{try{const file=input.files[0];if(!file)return;if(file.size>1024*1024)throw new Error('Rule file exceeds 1 MiB');const value=JSON.parse(await file.text());if(value.version!==1||!Array.isArray(value.rules))throw new Error('Expected version 1 with a rules array');document.getElementById('custom-rules-json').value=JSON.stringify(value,null,2);toast('Draft loaded. Review and save to replace the custom library.');}catch(error){toast(error.message);}};input.click();return;}
    if(action==='custom-rules-validate'){const output=document.getElementById('custom-rule-result');try{const draft=customDraft();const index=Number(document.getElementById('custom-rule-index').value);if(!Number.isInteger(index)||!draft.rules[index])throw new Error('Choose an existing rule index');const result=await api('/api/rules/validate',{rule:draft.rules[index],host:document.getElementById('custom-rule-host').value,service:JSON.parse(document.getElementById('custom-rule-service').value)});output.textContent=JSON.stringify(result,null,2);}catch(error){output.textContent=error.message;}return;}
    if(action==='unified-rules-load'){const catalog=await api('/api/unified-rules');unifiedCatalog=catalog.entries;unifiedPage=0;const node=document.getElementById('unified-rule-results');if(node)node.innerHTML=unifiedCatalogView();return;}if(action==='reference-rules'){const [catalog,inventory,capabilities]=await Promise.all([api('/api/reference-rules'),api('/api/reference-inventory'),api('/api/poc-rules')]);acceptPocCatalog(capabilities);if(!Array.isArray(inventory.examples))throw new Error('Reference inventory response must contain an examples array');referenceInventory=inventory;acceptReferenceCatalog(catalog);renderReference();renderPocRuntime();return;}
    if(action==='reference-inventory-export'){if(referenceInventory)download('cumo-reference-source-inventory.json','application/json',JSON.stringify(referenceInventory,null,2));return;}
    if(action==='reference-rule-detail'){referenceDetail(Number(element.dataset.index));return;}
    if(action==='reference-prev'||action==='reference-next'){referencePage+=action==='reference-next'?1:-1;referencePage=Math.max(0,referencePage);renderReference();return;}
    if(action==='reference-export'){download('cumo-reference-rules.json','application/json',JSON.stringify({format:'cumo-original-rule-reference-v1',execution:'inert-reference-only',rules:referenceSelection().map(({rule})=>rule)},null,2));return;}
    if(action==='reference-export-one'){download('cumo-reference-rule.json','application/json',JSON.stringify({execution:'inert-reference-only',rules:[referenceRules[Number(element.dataset.index)]]},null,2));return;}
    if(action==='audit-users-file'||action==='audit-passwords-file'){
      const input=document.createElement('input');input.type='file';input.accept='.txt,text/plain';input.onchange=async()=>{try{const file=input.files[0];if(!file)return;if(file.size>65536)throw new Error('Credential list exceeds 64 KiB');const lines=(await file.text()).replace(/^\uFEFF/,'').split(/\r?\n/).filter(line=>line!=='');if(lines.length>100)throw new Error('Use at most 100 entries per credential list');if(action==='audit-passwords-file'){auditPasswords=lines;document.getElementById('audit-password-count').textContent=`${lines.length} passwords loaded (hidden)`;}else document.getElementById('audit-users').value=lines.join('\n');}catch(error){toast(error.message);}};input.click();return;
    }
    if(action==='export-port'){const backup=await api('/api/export');const task=backup.tasks.find(t=>t.id===element.dataset.task);const asset=task?.assets.find(a=>a.host===element.dataset.host);const service=asset?.services.find(s=>s.port===Number(element.dataset.port));if(service)download(`cumo-port-${service.port}.json`,'application/json',JSON.stringify({task:task.name,host:asset.host,service},null,2));return;}
    if(action==='target-file'){const input=document.createElement('input');input.type='file';input.accept='.txt,text/plain';input.onchange=async()=>{try{if(input.files[0].size>65536)throw new Error('Target text file exceeds 64 KiB');document.getElementById('scan-targets').value=await input.files[0].text();updateScanTargetValidation();}catch(error){toast(error.message);}};input.click();return;}
    if(action==='task-live-log'){await openTaskLog(element.dataset.id);return;}
    if(action==='task-log-monitor'){if(taskLogSession){taskLogSession.paused=!taskLogSession.paused;renderTaskLog();await pollTaskLog();}return;}
    if(action==='task-log-download'){if(taskLogSession)download(`cumo-task-${taskLogSession.id}.log`,'text/plain;charset=utf-8',taskLogSession.entries.map(entry=>`${new Date(entry.timestamp*1000).toISOString()} ${entry.message}`).join('\n'));return;}
    if(action==='task-detail'){taskDetail(element.dataset.id);return;}
    if(action==='compare-scans'){compareDialog();return;}
    if(action==='asset-history-page'){await loadAssetHistory(element.dataset.task,element.dataset.host,Number(element.dataset.offset));return;}
    if(action==='asset-detail'){assetDetail(element.dataset.task,element.dataset.host);return;}
    if(action==='port-detail'||action==='port-tab'){assetDetail(element.dataset.task,element.dataset.host,element.dataset.port,element.dataset.tab||'evidence');return;}
    if(action==='asset-refresh'){const previous=assetContext;await refresh();if(previous)assetDetail(previous.taskId,previous.host,previous.port,previous.tab);return;}
    if(action==='configure-port-audit'){
      newScan('Minimal');document.getElementById('scan-name').value=`Credential audit · ${element.dataset.host}:${element.dataset.port}`.slice(0,120);document.getElementById('scan-targets').value=element.dataset.host;document.getElementById('scan-ports').value=element.dataset.port;document.getElementById('scan-audit-enabled').checked=true;document.getElementById('audit-settings').hidden=false;return;
    }
    if(action==='reanalyze-port'){
      if(busy)return;busy=true;element.disabled=true;
      const result=await api('/api/tasks',{name:`Port analysis · ${element.dataset.host}:${element.dataset.port}`.slice(0,120),targets:element.dataset.host,ports:element.dataset.port,assessments:true,...additionalPortAnalysisOptions(state.tasks.find(t=>t.id===element.dataset.task))});
      await refresh();taskDetail(result.id);toast('New port analysis queued; existing evidence is preserved');return;
    }
    if(action==='risk-filter'){location.hash='findings';severityFilter=element.dataset.severity;render();return;}
    if(action==='finding-detail'){findingDetail(element.dataset.task,element.dataset.id);return;}
    if(action==='task-assets'){taskFilter=element.dataset.id;dialog.close();location.hash='assets';if(page==='assets')render();return;}
    if(action==='fid-filter'){query=element.dataset.fid;location.hash='web';render();return;}
    if(action==='protocol-filter'){const next=element.dataset.protocol||'';protocolFilter=protocolFilter===next?'':next;if(page!=='assets'&&page!=='network'&&page!=='overview'&&page!=='icons')location.hash='assets';render();return;}
    if(action==='protocol-filter-clear'){protocolFilter='';render();return;}
    if(action==='geolocation-kml'){openLocationMap();return;}
    if(action==='csv'){exportCsv();return;}
    if(action==='remediation-export'){exportRemediationPlan();return;}
    if(action==='json-export'){const ids=new Set(selectedTasks().map(task=>task.id));const backup=await api('/api/export',undefined,60000);backup.tasks=backup.tasks.filter(task=>ids.has(task.id));download('cumo-tasks.json','application/json',JSON.stringify(backup,null,2));toast('Task and vulnerability intelligence backup downloaded');return;}
    if(action==='html-report'||action==='pdf-report'){if(busy)return;busy=true;element.disabled=true;await downloadReport(action==='pdf-report'?'pdf':'html',element.dataset.template||'technical');element.disabled=false;return;}
    if(action==='report-pack'){if(busy)return;busy=true;element.disabled=true;try{await downloadReportPack(element.dataset.scope||'executive');}catch(error){toast(error.message);}finally{busy=false;if(element.isConnected)element.disabled=false;}return;}
    if(action==='task-append'){openTaskAppendDialog(element.dataset.id);return;}
    if(action==='task-append-confirm'){if(busy)return;busy=true;element.disabled=true;try{await api(`/api/tasks/${encodeURIComponent(element.dataset.id)}/append`,{});dialog.close();await refresh();toast(tr('Task added to the queue'));}catch(error){toast(error.message);}finally{busy=false;if(element.isConnected)element.disabled=false;}return;}
    if(action==='log-export'){download('cumo-events.json','application/json',JSON.stringify(state.events,null,2));return;}
    if(action==='import'){document.getElementById('import-file').click();return;}
    if(action==='web-scan-suggestion'){webScanDraft={...webScanDraft,targets:element.dataset.origin+'/',name:''};webScanPreview=null;webScanLaunchOpen=true;webScanTab='overview';const draft=document.querySelector('.web-scan-new-draft');if(draft)draft.open=true;render();document.getElementById('web-scan-targets')?.focus();return;}
    if(action.startsWith('task-')){
      if(busy)return;
      const operation=action.slice(5),id=element.dataset.id;
      if(['delete','rerun','restart'].includes(operation)){
        const task=state.tasks.find(t=>t.id===id);if(!task)return;
        showDialog(dialogHeader(operation==='delete'?'Delete this scan task?':operation==='restart'?'Restart scan':'Run this scan again?',esc(task.name))+`<div class="dialog-body"><p class="space-top">${operation==='delete'?'This removes the task and its stored assets and findings. Export a backup first if you need to keep them.':'This replaces the existing results, notes and reviews with a new discovery of the same scope. Export a backup first if you need the previous assessment.'}</p></div><div class="dialog-footer"><button class="button" data-action="close">Cancel</button><button class="button ${operation==='delete'?'danger':'primary'}" data-action="confirm-${operation}" data-id="${attr(id)}">${operation==='delete'?'Delete task':'Run again'}</button></div>`);return;
      }
      busy=true;element.disabled=true;await api(`/api/tasks/${id}/${operation}`,{});await refresh();if(dialog.open)taskDetail(id);toast(`Task ${operation==='stop'?'stopped':operation==='pause'?'paused':'resumed'}`);return;
    }
    if(action.startsWith('confirm-')){if(busy)return;busy=true;element.disabled=true;await api(`/api/tasks/${element.dataset.id}/${action.slice(8)}`,{});dialog.close();await refresh();toast(action==='confirm-delete'?'Task deleted':action==='confirm-restart'?'Restart requested':'Task added to the queue');}
  }catch(error){toast(error.message);if(element.isConnected)element.disabled=false;}finally{busy=false;}
});

document.addEventListener('submit',async event=>{
  if(['ops-form','assurance-form','assurance-coverage-form'].includes(event.target.id))return;
  event.preventDefault();const form=event.target;if(form.id==='scan-form'&&form.dataset.step!==undefined&&form.dataset.step!=='3'){setScanStep(Number(form.dataset.step)+1);return;}if(busy)return;const fields=form.id==='scan-form'?scanFormData(form):new FormData(form);let errorId;
  const submit=form.querySelector('[type=submit]');
  try{
    busy=true;if(submit)submit.disabled=true;
    if(form.id==='fofa-search-form'){errorId='fofa-error';fofaQuery=String(fields.get('query')||'');const result=await api('/api/integrations/fofa/search',{email:fields.get('email'),key:fields.get('key'),query:fofaQuery,size:100},25000);fofaResults=result.results||[];fofaTotal=result.total??fofaResults.length;render();toast(`Loaded ${fofaResults.length} FOFA results`);}
    else if(form.id==='comparison-form'){
      errorId='comparison-error';const baseline=fields.get('baseline');const current=fields.get('current');if(baseline===current)throw new Error('Choose two different scan tasks');
      const generation=refreshGeneration;
      const result=await api(`/api/tasks/compare?baseline=${encodeURIComponent(baseline)}&current=${encodeURIComponent(current)}`);
      if(generation!==refreshGeneration)return;
      comparisonResult=result;comparisonPages={};const output=document.getElementById('comparison-results');
      if(output){output.innerHTML=comparisonView(result);enhanceWorkspace(output);localizeDom(output);}
      toast(`${tr('Meaningful drift')} · ${(result.meaningful_changes||[]).length}`);
    }
    else if(form.id==='workspace-create-form'){
      errorId='workspace-create-error';
      const name=String(fields.get('name')||'').trim();
      if(!name)throw new Error(tr('Name the new workspace'));
      const created=await api('/api/workspaces',{name});
      await api('/api/workspaces/select',{id:created.id});
      adoptWorkspace(created.id);
      dialog.close();
      toast(tr('Workspace created'));
    }
    else if(form.id==='scan-form'){
      errorId='scan-error';const inventoryNeedsCustomPair=['advanced_smb_service_inventory','advanced_smb_registry_inventory','advanced_omp_target_inventory','advanced_metasploit_info_inventory'].some(name=>fields.has(name));if(inventoryNeedsCustomPair&&fields.has('audit_factory_defaults'))throw new Error('Turn off factory-default credential profiles for supplied-account inventory workflows.');
      const targetIssue=targetListIssue(String(fields.get('targets')||''))||targetListIssue(String(fields.get('exclusions')||''));
      if(targetIssue){updateScanTargetValidation();throw new Error(targetIssue);}
      const scheduled=fields.get('schedule')?Math.floor(new Date(fields.get('schedule')).getTime()/1000):0;
      if(scheduled && scheduled<=Date.now()/1000)throw new Error('Choose a scheduled time in the future, or leave it empty');
      const enabled=fields.has('audit_enabled');const passwords=enabled?[...auditPasswords]:[];if(enabled&&fields.get('audit_password'))passwords.push(fields.get('audit_password'));if(enabled&&fields.has('audit_empty_password'))passwords.push('');
      const audit=enabled?{enabled:true,factory_defaults:fields.has('audit_factory_defaults'),safety_profile:fields.get('audit_safety_profile')||'conservative',dictionary_source:fields.get('audit_dictionary_source')||'auto',usernames:String(fields.get('audit_users')||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean),passwords,protocols:(()=>{const chosen=fields.getAll('audit_protocols');const total=document.querySelectorAll('#audit-protocols input[name=audit_protocols]').length;return !chosen.length||chosen.length===total?[]:chosen;})(),domain:fields.get('audit_domain'),http_path:fields.get('audit_http_path'),mssql_ca_certificates:String(fields.get('audit_mssql_ca_certificates')||''),omp_ca_certificates:String(fields.get('audit_omp_ca_certificates')||''),form_username_field:fields.get('audit_form_username_field')||'username',form_password_field:fields.get('audit_form_password_field')||'password',max_attempts:Number(fields.get('audit_attempts')),delay_ms:Number(fields.get('audit_delay'))}:{enabled:false};
      await api('/api/tasks',{name:fields.get('name'),targets:fields.get('targets'),ports:fields.get('ports'),exclusions:fields.get('exclusions'),scheduled_at:scheduled,ad_discovery:fields.has('ad_discovery'),nuclei:fields.has('nuclei_enabled'),assessments:fields.has('assessments'),rule_ids:null,advanced:nativeScanOptions(fields),audit});auditPasswords=[];dialog.close();location.hash='tasks';toast('Scan task added to the queue');
    }else if(form.id==='nuclei-settings-form'){
      errorId='nuclei-settings-error';const list=key=>String(fields.get(key)||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean);const config={...nucleiDefaults(),...Object.fromEntries(['enabled','headless','fuzzing','oast','allow_unsigned'].map(key=>[key,fields.has(key)])),...Object.fromEntries(['rate_limit','concurrency','bulk_size','timeout_seconds','retries','max_host_errors','max_minutes'].map(key=>[key,Number(fields.get(key))])),binary_path:fields.get('binary_path'),templates_path:fields.get('templates_path'),extra_template_paths:list('extra_template_paths'),repositories:list('repositories'),minimum_severity:String(fields.get('minimum_severity')||'info'),interactsh_server:String(fields.get('interactsh_server')||'').trim()};await api('/api/nuclei/settings',config);toast(tr('Nuclei settings saved'));
    }else if(form.id==='settings-form'){
      errorId='settings-error';const mode=fields.get('scan_mode')||'pcap';const preset=fields.get('scan_rate_preset')||state.settings.scan_rate_preset||'normal';await api('/api/settings',{nuclei:state.settings.nuclei||nucleiDefaults(),timeout_ms:Number(fields.get('timeout_ms')),workers:Number(fields.get('workers')),theme:fields.get('theme'),language:fields.get('language')||'en',scan_mode:mode,scan_rate_preset:preset,scan_rate:SCAN_RATE_PRESETS[preset]||2000,socket_concurrency:Number(fields.get('socket_concurrency')||state.settings.socket_concurrency||256),random_scan_ip:document.getElementById('random-scan-ip').checked,deep_analysis:true,network_interface:fields.get('network_interface')||'',http_proxy:String(fields.get('http_proxy')||'').trim(),exclude_printers:fields.has('exclude_printers'),report_org_name:String(fields.get('report_org_name')||'').trim(),report_cover_title:String(fields.get('report_cover_title')||'').trim(),report_cover_blurb:String(fields.get('report_cover_blurb')||'').trim(),report_logo_png_base64:String(fields.get('report_logo_png_base64')||'').trim()});toast('Workspace settings saved');
    }else if(form.id==='asset-form'){
      errorId='asset-error';await api('/api/asset',{task_id:form.dataset.task,host:form.dataset.host,notes:fields.get('notes'),tags:fields.get('tags')});dialog.close();toast('Asset context saved');
    }else if(form.id==='poc-run-form'){
      errorId='poc-run-error';const index=Number(form.dataset.index);const phase=fields.get('phase');const rule=pocRules.find(rule=>rule.index===index);if(!rule||rule.disabled||!['scan','exploit'].includes(phase)||!rule[phase+'_supported'])throw new Error('Selected phase is unsupported or disabled');const target=localFixtureTarget(fields.get('target'));document.getElementById('poc-run-result').textContent='Running selected phase against the local fixture…';const result=await api('/api/poc-rules/run',{index,phase,target},20000);document.getElementById('poc-run-result').textContent=JSON.stringify(result,null,2);
    }else if(form.id==='custom-rules-form'){
      errorId='custom-rules-error';await api('/api/rules/import',customDraft());dialog.close();toast('Custom rule library saved');
    }else if(form.id==='dictionary-form'){
      errorId='dictionary-error';await api('/api/dictionaries/'+encodeURIComponent(form.dataset.profile),{content:fields.get('content')});dialog.close();toast('Credential dictionary saved');
    }else if(form.id==='finding-form'){
      errorId='finding-error';await api('/api/finding',{task_id:form.dataset.task,id:form.dataset.id,status:fields.get('status')});dialog.close();toast('Review status saved');
    }
    await refresh();
  }catch(error){if(form.id==='poc-run-form')document.getElementById('poc-run-result').textContent='No completed result: '+error.message;const target=document.getElementById(errorId);if(target)target.textContent=error.message;else toast(error.message);}finally{busy=false;if(submit?.isConnected)submit.disabled=false;}
});

document.addEventListener('toggle',event=>{if(event.target.matches?.('.nav-group')&&!(sidebarCollapsed&&matchMedia('(min-width: 761px)').matches)){navGroupOpen[event.target.dataset.group]=event.target.open;try{localStorage.setItem('cumo.navigationGroups',JSON.stringify(navGroupOpen));}catch{}}if(event.target.matches?.('[data-map-group]'))mapGroupOpen.set(event.target.dataset.mapGroup,event.target.open);if(event.target.matches?.('.column-settings')){if(event.target.open)openColumnSettings.add(event.target.dataset.columns);else openColumnSettings.delete(event.target.dataset.columns);}if(event.target.id==='nvd-update-details')nvdLogExpanded=event.target.open;},true);
document.addEventListener('change',async event=>{const el=event.target;if(el.id==='view-search'){document.getElementById('global-search').value=query;flushSearchRender();return;}if(el.id==='workspace-switcher'){if(busy||!el.value||el.value===state.workspace?.id)return;busy=true;try{await api('/api/workspaces/select',{id:el.value});adoptWorkspace(el.value);await refresh(true,true);if(typeof refreshOperations==='function')await refreshOperations(true);if(typeof refreshAssurance==='function')await refreshAssurance(true);if(!disconnected)toast(tr('Workspace switched'));}catch(error){toast(error.message);updateWorkspaceChrome();}finally{busy=false;}return;}if(el.id==='report-logo'){const file=el.files?.[0];const hidden=document.getElementById('report-logo-b64');if(!file||!hidden)return;if(file.size>90*1024){toast(tr('Report logo exceeds 90 KiB'));el.value='';return;}const reader=new FileReader();reader.onload=()=>{const result=String(reader.result||'');const marker='base64,';const idx=result.indexOf(marker);hidden.value=idx>=0?result.slice(idx+marker.length):'';toast(tr('Report logo ready to save'));};reader.readAsDataURL(file);return;}
if(el.id==='scan-mode'){const preset=document.getElementById('scan-rate-preset-field');const socket=document.getElementById('socket-concurrency-field');const concurrency=document.getElementById('socket-concurrency');if(preset)preset.hidden=el.value!=='pcap';if(socket)socket.hidden=el.value!=='socket';if(concurrency)concurrency.required=el.value==='socket';return;}if(el.id==='capture-current'||el.id==='capture-baseline'){captureViewer[el.id==='capture-current'?'current':'baseline']=el.value;renderCaptureViewer();document.getElementById(el.id)?.focus({preventScroll:true});return;}if(el.id==='comparison-baseline'||el.id==='comparison-current'){comparisonResult=null;document.getElementById('comparison-results').innerHTML='';return;}if(el.dataset.columnKey){const table=content.querySelector(`table[data-column-key="${el.dataset.columnKey}"]`);if(!table)return;const plan=columnPlan(el.dataset.columnKey,table.querySelectorAll('thead th').length),index=Number(el.dataset.columnIndex);plan.hidden=plan.hidden.filter(n=>n!==index);if(!el.checked)plan.hidden.push(index);tableColumnPreferences[el.dataset.columnKey]=plan;saveTableColumns();applyTableColumns(content);return;}if(el.matches?.('[data-section-select]')){const tab=document.getElementById(el.value);tab?.click();const replacement=document.querySelector('[data-section-select="'+el.dataset.sectionSelect+'"]');replacement?.focus({preventScroll:true});return;}if(handleAnalysisChange(el))return;if(el.id==='task-log-follow'&&taskLogSession){taskLogSession.follow=el.checked;if(el.checked){const log=document.getElementById('task-log-entries');if(log)log.scrollTop=log.scrollHeight;}return;}if(el.id==='vulnerability-epss-file'){const file=el.files?.[0];if(!file||busy)return;busy=true;const output=document.getElementById('vulnerability-intel-error');try{if(file.size>48*1024*1024)throw new Error('EPSS CSV exceeds 48 MiB');if(output)output.textContent='Importing and validating EPSS scores…';const text=await file.text();const result=await api('/api/vulnerability-intel/epss/import',text,120000);await refresh();if(output)output.textContent=`${result.epss_scores} EPSS scores are now available.`;toast(tr('FIRST EPSS catalog imported'));}catch(error){if(output)output.textContent=tr(error.message);else toast(tr(error.message));}finally{busy=false;el.value='';}return;}if(el.id==='vulnerability-nvd-file'||el.id==='vulnerability-kev-file'){const file=el.files?.[0];if(!file||busy)return;busy=true;const output=document.getElementById('vulnerability-intel-error');try{if(file.size>16*1024*1024)throw new Error('Vulnerability feed exceeds 16 MiB');if(output)output.textContent='Importing and validating the feed…';const documentData=JSON.parse(await file.text());const kind=el.id==='vulnerability-nvd-file'?'nvd':'kev';const result=await api(`/api/vulnerability-intel/${kind}/import`,documentData);await refresh();if(output)output.textContent=kind==='nvd'?`${result.records} product/version ranges are now available.`:`${result.kev_ids} KEV identifiers loaded; ${result.matched_cves} matched imported version records.`;toast(tr(kind==='nvd'?'NVD vulnerability ranges imported':'CISA KEV catalog imported'));}catch(error){if(output)output.textContent=tr(error.message);else toast(tr(error.message));}finally{busy=false;el.value='';}return;} if(el.id==='poc-filter'){pocFilter=el.value;pocPage=0;renderPocRuntime();return;}if(el.id==='reference-mode'){referenceMode=el.value;referencePage=0;renderReference();return;}if(el.id==='rule-category'){ruleCategory=el.value;render();return;}if(el.id==='rule-severity'){ruleSeverity=el.value;render();return;}if(el.id==='desktop-notifications'){configureDesktopNotifications(el);return;}if(el.id==='audit-safety-profile'){const caps={conservative:{max:3,minDelay:2000},balanced:{max:10,minDelay:1000},custom:{max:100,minDelay:250}}[el.value];const attempts=document.getElementById('audit-attempts');const delay=document.getElementById('audit-delay');attempts.max=String(caps.max);if(Number(attempts.value)>caps.max)attempts.value=String(caps.max);delay.min=String(caps.minDelay);if(Number(delay.value)<caps.minDelay)delay.value=String(caps.minDelay);return;}if(el.id==='desktop-notifications'){configureDesktopNotifications(el);return;}if(el.id==='scan-audit-enabled'){document.getElementById('audit-settings').hidden=!el.checked;return;}if(el.id==='audit-protocols-all'){el.checked=true;el.indeterminate=false;document.querySelectorAll('#audit-protocols input[name=audit_protocols]').forEach(box=>{box.checked=true;});return;}if(el.name==='audit_protocols'){const boxes=[...document.querySelectorAll('#audit-protocols input[name=audit_protocols]')];const all=document.getElementById('audit-protocols-all');if(all){const count=boxes.filter(box=>box.checked).length;all.checked=count===boxes.length;all.indeterminate=count>0&&count<boxes.length;}return;}if(el.id==='task-filter')taskFilter=el.value;else if(el.id==='severity-filter')severityFilter=el.value;else if(el.id==='status-filter')statusFilter=el.value;else if(el.id==='confidence-filter')confidenceFilter=el.value;else return;render();});
document.addEventListener('input',event=>{if(event.target.id==='fofa-query'){fofaQuery=event.target.value;return;}if(event.target.id==='unified-search'){unifiedQuery=event.target.value;unifiedPage=0;const node=document.getElementById('unified-rule-results');if(node)node.innerHTML=unifiedCatalogView();return;}if(event.target.id==='poc-search'){pocQuery=event.target.value;pocPage=0;renderPocRuntime();return;}if(event.target.id==='reference-search'){referenceQuery=event.target.value;referencePage=0;renderReference();}});
// Search filters large registers, so a keystroke must not rebuild the whole view.
// The query itself is assigned synchronously (other code reads it) and the
// re-render is coalesced. When the host cannot schedule a timer (the UI contract
// harness stubs setTimeout) we render immediately instead of silently dropping it.
// A debounced render replaces every node in the view. If it lands between
// pointerdown and pointerup, the browser dispatches no click at all (down and up
// hit different nodes) and the control under the cursor looks dead. Track only
// an in-flight press, so typing still renders as soon as the press is released.
let pressActive=false,pressStartedAt=0;
const releasePress=()=>{pressActive=false;};
document.addEventListener('pointerdown',()=>{pressActive=true;pressStartedAt=Date.now();},true);
document.addEventListener('pointerup',releasePress,true);
document.addEventListener('pointercancel',releasePress,true);
document.addEventListener('dragend',releasePress,true);
// A pointerup lost outside the window must not freeze search rendering.
function pressInFlight(){if(pressActive&&Date.now()-pressStartedAt>1000)pressActive=false;return pressActive;}
let lastSearchRenderAt=0;
function renderSearchNow(){lastSearchRenderAt=Date.now();render();}
function scheduleSearchRender(){
  if(searchRenderTimer!==null){clearTimeout(searchRenderTimer);searchRenderTimer=null;}
  // Leading edge: the first keystroke after a pause filters at once, so the list
  // never waits a full interval behind the field. Keystrokes that follow within
  // the window are coalesced into one trailing render.
  if(!pressInFlight()&&Date.now()-lastSearchRenderAt>200){renderSearchNow();return;}
  const run=()=>{
    searchRenderTimer=null;
    if(pressInFlight()){searchRenderTimer=setTimeout(run,120);return;}
    renderSearchNow();
  };
  const timer=setTimeout(run,180);
  if(timer===undefined||timer===null)run();else searchRenderTimer=timer;
}
function flushSearchRender(){
  if(searchRenderTimer!==null){clearTimeout(searchRenderTimer);searchRenderTimer=null;}
  // Clicking another control blurs the search field, which fires `change` during
  // pointerdown. Rendering synchronously there would replace the node the click
  // is aimed at; let the debounced path run after the press completes instead.
  if(pressInFlight()){scheduleSearchRender();return;}
  renderSearchNow();
}
document.getElementById('global-search').addEventListener('input',event=>{query=event.target.value;taskPage=0;scheduleSearchRender();});
document.getElementById('global-search').addEventListener('change',flushSearchRender);
document.addEventListener('input',event=>{if(event.target.id==='view-search'){query=event.target.value;taskPage=0;document.getElementById('global-search').value=query;scheduleSearchRender();}});
document.addEventListener('change',event=>{if(event.target.id==='view-search'){document.getElementById('global-search').value=query;flushSearchRender();}});
document.getElementById('import-file').addEventListener('change',async event=>{const file=event.target.files[0];if(!file)return;try{if(file.size>16*1024*1024)throw new Error('Import file exceeds 16 MiB');const result=await api('/api/import',JSON.parse(await file.text()));await refresh();location.hash='tasks';toast(`Imported ${result.imported} task(s). No scan was started.`);}catch(error){toast(error.message);}finally{event.target.value='';}});
let sidebarCollapsed=false;
function updateNavigationControl(){
  const desktop=matchMedia('(min-width: 761px)').matches;
  const expanded=desktop?!sidebarCollapsed:document.body.classList.contains('menu-open');
  const sidebar=document.getElementById('sidebar');
  if(sidebar)sidebar.inert=!desktop&&!expanded;
  const label=desktop?(expanded?'Collapse navigation':'Expand navigation'):'Toggle navigation';
  const control=document.querySelector('[data-action=menu]');if(!control)return;
  control.setAttribute('aria-expanded',String(expanded));
  control.__cumoOriginalAttrs={...control.__cumoOriginalAttrs,'aria-label':label,title:label};
  control.setAttribute('aria-label',tr(label));control.setAttribute('title',tr(label));
}
function setSidebarCollapsed(collapsed){
  sidebarCollapsed=collapsed;document.body.classList.toggle('nav-collapsed',collapsed);updateNavigationLinks();
  try{localStorage.setItem('cumo.navigationCollapsed',String(collapsed));}catch{}
  updateNavigationControl();
}
function restoreSidebarPreference(){
  try{sidebarCollapsed=localStorage.getItem('cumo.navigationCollapsed')==='true';}catch{}
  document.body.classList.toggle('nav-collapsed',sidebarCollapsed);updateNavigationControl();
}
function setNavigation(open){
  const wasOpen=document.body.classList.contains('menu-open');
  document.body.classList.toggle('menu-open',open);
  updateNavigationControl();
  const shell=document.querySelector('.shell');if(shell)shell.inert=open;
  if(open&&!wasOpen)document.querySelector('#sidebar .brand')?.focus();
  else if(!open&&wasOpen)document.querySelector('[data-action=menu]')?.focus();
}
matchMedia('(min-width: 761px)').addEventListener('change',()=>{setNavigation(false);});
document.getElementById('sidebar')?.addEventListener('click',event=>{
  const link=event.target.closest('a[href]');
  if(link?.hash===location.hash&&document.body.classList.contains('menu-open'))setNavigation(false);
});
document.addEventListener('keydown',event=>{
  if(!document.body.classList.contains('menu-open'))return;
  if(event.key==='Escape'){
    event.preventDefault();
    setNavigation(false);
  }
  if(event.key==='Tab'){
    const sidebar=document.getElementById('sidebar');
    const controls=Array.from(sidebar.querySelectorAll('a[href],summary,select:enabled')).filter(el=>el.getClientRects().length);
    const first=controls[0],last=controls.at(-1);
    const focused=document.activeElement;
    if(!sidebar.contains(focused)||focused===(event.shiftKey?first:last)){
      event.preventDefault();
      (event.shiftKey?last:first)?.focus();
    }
  }
});
window.addEventListener('hashchange',()=>{rememberViewFilters();page=location.hash==='#ad'?'active-directory':pageNames[location.hash.slice(1)]?location.hash.slice(1):'overview';restoreViewFilters();if(page==='findings'&&pendingFindingSeverity){severityFilter=pendingFindingSeverity;statusFilter='open';}pendingFindingSeverity=null;setNavigation(false);render();window.scrollTo(0,0);});
matchMedia('(prefers-color-scheme: dark)').addEventListener('change',applyTheme);
restoreVisualPreferences();restoreSidebarPreference();hydrateIcons();refresh();setInterval(()=>{if(!busy&&!refreshInFlight&&!document.hidden&&page!=='web-scan')refresh(page!=='settings');},2000);

dialog.addEventListener('close',()=>{captureViewer=null;captureReturn=null;inspectionContext=null;inspectionHistory=[];inspectionDrafts.clear();markInspectedAsset();const opsForm=document.getElementById('ops-form');if(opsForm){opsForm.__passphrase='';const pass=opsForm.querySelector('[name=passphrase]');if(pass)pass.value='';}taskLogSession=null;auditPasswords=[];const password=dialog.querySelector('#audit-password');if(password)password.value='';});

setInterval(()=>{if(!document.hidden)pollTaskLog();},2000);
document.addEventListener('input',event=>{if(event.target.id==='task-log-filter'&&taskLogSession){taskLogSession.filter=event.target.value;renderTaskLog();}});


Object.assign(trText,{'Change the search or task status filter.':'Aramayı veya görev durumu filtresini değiştirin.','Task status':'Görev durumu','All statuses':'Tüm durumlar','tasks':'görev'});

document.addEventListener('keydown',event=>{if(!event.target.matches?.('.capture-protocol-tabs [role=tab]')||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;const tabs=Array.from(document.querySelectorAll('.capture-protocol-tabs [role=tab]'));let index=tabs.indexOf(event.target);index=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;event.preventDefault();screenshotKind=tabs[index].dataset.kind;screenshotPage=0;render();document.getElementById('screenshots-tab-'+screenshotKind)?.focus({preventScroll:true});});
function nativeSessionReferences(value){
 let result;try{result=JSON.parse(value||'[]');}catch{throw new Error(tr('Invalid public session references.'));}
 if(!Array.isArray(result)||result.length>3||result.some(ref=>!ref||typeof ref.id!=='string'||typeof ref.role!=='string'||Object.keys(ref).some(key=>!['id','role'].includes(key))||!/^[A-Za-z0-9_-]{1,100}$/.test(ref.id)||!/^[A-Za-z0-9_-]{1,50}$/.test(ref.role)||ref.role==='anonymous')||new Set(result.map(ref=>ref.id)).size!==result.length||new Set(result.map(ref=>ref.role)).size!==result.length)throw new Error(tr('Use at most three distinct live session references and role names.'));
 return result;
}
function initializeNativeSessions(form,panel){
 const widget=document.createElement('details');widget.className='native-session-options';
 widget.innerHTML=`<summary>${tr('Authenticated discovery')}</summary><p>${tr('Select live workspace sessions for one explicit HTTP(S) URL and port. Anonymous discovery and roles share the page, request, body and time budgets. Missing sessions remain unassessed.')}</p><p class="muted">${tr('A session journey runs only with browser discovery. Reserve an initial state plus its steps per role; refresh and identity checks need additional allowance.')}</p><input type="hidden" name="native_web_sessions" value="[]"><input type="hidden" name="native_session_workspace" value="${attr(currentWorkspaceId())}"><button type="button" class="button small native-session-load">${tr('Load available sessions')}</button><p class="native-session-message" role="status"></p><div class="native-session-choices"></div><div class="native-session-selected"></div>`;
 panel.querySelector('div').append(widget);form.dataset.nativeSessionWorkspace=currentWorkspaceId();
 widget.querySelector('.native-session-load').addEventListener('click',async event=>{
  const context=currentWorkspaceId(),button=event.currentTarget;button.disabled=true;
  try{if(form.dataset.nativeSessionWorkspace!==context)throw new Error(tr('The workspace changed. Reopen this scan form.'));const result=await api('/api/native/web-sessions');if(!form.isConnected||context!==currentWorkspaceId())return;
   form.nativeSessionChoices=result.sessions||[];widget.querySelector('.native-session-choices').innerHTML=form.nativeSessionChoices.map(session=>`<label class="check-row"><input type="checkbox" data-native-session="${attr(session.id)}"><span>${esc(session.role)} · ${esc(session.origin)}${esc(session.root)} · ${esc(tr(session.state))}${session.browser_journey_steps?' · '+Number(session.browser_journey_steps)+' '+esc(tr('Browser journey steps')):''}</span></label>`).join('');updateNativeSessionControls(form);
  }catch(error){if(context===currentWorkspaceId())widget.querySelector('.native-session-message').textContent=error.message;}finally{if(button.isConnected)button.disabled=false;}
 });
 const updateChoice=event=>{
  const input=event.target.closest('[data-native-session]');if(!input)return;
  const field=form.elements.native_web_sessions,session=(form.nativeSessionChoices||[]).find(session=>session.id===input.dataset.nativeSession);if(!session)return;
  try{const previous=nativeSessionReferences(field.value),next=previous.filter(ref=>ref.id!==session.id);if(input.checked)next.push({id:session.id,role:session.role});nativeSessionReferences(JSON.stringify(next));field.value=JSON.stringify(next);updateScanSelection(form);field.dispatchEvent(new Event('input',{bubbles:true}));}
  catch(error){input.checked=false;widget.querySelector('.native-session-message').textContent=error.message;}
 };
 widget.addEventListener('input',updateChoice);widget.addEventListener('change',updateChoice);
 widget.addEventListener('click',event=>{const button=event.target.closest('[data-native-session-remove]');if(!button)return;event.preventDefault();form.elements.native_web_sessions.value=JSON.stringify(nativeSessionReferences(form.elements.native_web_sessions.value).filter(ref=>ref.id!==button.dataset.nativeSessionRemove));updateScanSelection(form);form.elements.native_web_sessions.dispatchEvent(new Event('input',{bubbles:true}));});
}
function updateNativeSessionControls(form){
 const field=form.elements.native_web_sessions,widget=form.querySelector('.native-session-options');if(!field||!widget)return;
 let refs;try{refs=nativeSessionReferences(field.value);}catch{return;}
 const metadata=Number(!!form.elements.native_web_robots?.checked)+Number(!!form.elements.native_web_sitemap?.checked),controls=2*Number(!!form.elements.native_web_soft404?.checked),pages=(refs.length+1)*(metadata+controls+1),requests=metadata+controls+1+refs.length*(metadata+2*controls+(form.elements.native_web_browser_enabled.checked?4:2));
 const contexts=refs.length+1;for(const [name,min] of [['states',contexts],['events',16*contexts],['cpu_seconds',contexts]])form.elements['native_web_browser_'+name].min=String(min);
 if(form.elements.native_web_pages)form.elements.native_web_pages.min=refs.length?String(pages):'1';
 if(form.elements.native_web_requests)form.elements.native_web_requests.min=refs.length?String(Math.max(requests,Number(form.elements.native_web_pages?.value)||pages)):'1';
 widget.querySelector('.native-session-selected').innerHTML=refs.map(ref=>`<p class="native-session-reference">${esc(ref.role)} · <code>${esc(ref.id)}</code> <button type="button" class="button small" data-native-session-remove="${attr(ref.id)}">${tr('Remove')}</button></p>`).join('');
 for(const input of widget.querySelectorAll('[data-native-session]')){
  const session=(form.nativeSessionChoices||[]).find(session=>session.id===input.dataset.nativeSession);let allowed=false;
  try{const target=new URL(form.elements.targets.value.trim()),origin=new URL(session.origin);const root=session.root||'/';allowed=target.origin===origin.origin&&Number(form.elements.ports.value)===Number(target.port||(target.protocol==='https:'?443:80))&&(root==='/'||target.pathname===root||target.pathname.startsWith(root+'/'));}catch{}
  input.checked=refs.some(ref=>ref.id===session.id);input.disabled=(!input.checked&&(refs.length>=3||refs.some(ref=>ref.role===session.role)))||!allowed||session.state!=='ready'||!form.elements.native_web_enabled.checked||form.elements.advanced_udp.checked||!!form.elements.native_web_resume.value||form.dataset.nativeSessionWorkspace!==currentWorkspaceId();input.title=input.disabled?tr('Enable native discovery and select the session URL/port with UDP off.'):'';
 }
 widget.querySelector('.native-session-message').textContent=refs.length?`${tr('Shared minimum')}: ${pages} ${tr('Maximum pages')} · ${requests} ${tr('Maximum requests')}${form.elements.native_web_browser_enabled.checked?` · ${contexts} ${tr('Maximum browser states')} · ${16*contexts} ${tr('Maximum browser events')} · ${contexts} ${tr('Browser CPU budget (seconds)')}`:''}`:'';
 const selected=refs.map(ref=>(form.nativeSessionChoices||[]).find(session=>session.id===ref.id&&session.role===ref.role));
 if(form.elements.native_web_browser_enabled.checked&&selected.some(session=>session?.browser_journey_steps)){
  const states=1+selected.reduce((n,session)=>n+1+Number(session?.browser_journey_steps||0),0),interactions=selected.reduce((n,session)=>n+Number(session?.browser_journey_interactions??session?.browser_journey_steps??0),0);
  const attempts=metadata+controls+1+selected.reduce((n,session)=>n+metadata+2*controls+(Number(session?.browser_journey_steps)?Number(session.browser_journey_min_requests||6+6*session.browser_journey_steps):4),0);
  const missing=Number(form.elements.native_web_browser_states.value)<states||Number(form.elements.native_web_browser_interactions.value)<interactions||Number(form.elements.native_web_requests.value)<attempts;
  widget.querySelector('.native-session-message').textContent+=` · ${tr('Declared journey minimum')}: ${states} ${tr('Maximum browser states')} · ${interactions} ${tr('Maximum browser interactions')} · ${attempts} ${tr('Maximum requests')} · ${tr('Assets and refresh require additional allowance.')}${missing?' '+tr('Entered limits leave steps unassessed.'):''}`;
 }

}
function nativeSessionReview(config){return config.sessions?.length?`<p>${tr(config.browser.enabled?'Authenticated browser discovery':'Authenticated discovery')} · ${tr('Shared budgets')}</p>${config.sessions.map(ref=>`<p>${esc(ref.role)} · <code>${esc(ref.id)}</code></p>`).join('')}`:'';}
function nativeSessionReport(report){
 const session=report.session;if(!session)return `<p>${tr('Discovery context')}: ${tr('Anonymous')}</p>`;
 return `<div class="native-session-report"><p><strong>${tr('Discovery context')}: ${esc(session.reference.role)}</strong> · ${esc(tr({observed:'Identity and response observed',unassessed:'Not assessed',limited:'Limited',unavailable:'Not available'}[session.state]||session.state))}</p><p><code>${esc(session.reference.id)}</code> · ${tr('Session generation')}: ${session.initial_generation?Number(session.initial_generation)+'–'+Number(session.final_generation):tr('Not assessed')} · ${tr('Last assertion')}: ${date(session.asserted_at)}</p><p>${esc(session.reason)}</p></div>`;
}
function prepareNativeSessionDiscovery(id){
 const panel=document.getElementById('detection-panel');if(panel?.dataset.detectionWorkspace!==currentWorkspaceId())throw new Error(tr('The workspace changed. Reopen this scan form.'));
 const session=(detectionData?.web_sessions||[]).find(session=>session.id===id&&session.state==='ready');if(!session)throw new Error(tr('Select a live verified session first.'));
 const origin=new URL(session.origin);newScan('Web');const form=document.getElementById('scan-form');
 form.elements.name.value=('Authenticated discovery · '+session.role).slice(0,120);form.elements.targets.value=session.origin+(session.root||'/');form.elements.ports.value=origin.port||(origin.protocol==='https:'?'443':'80');form.elements.advanced_udp.checked=false;form.elements.advanced_udp_ports.value='';form.elements.advanced_tcp.checked=true;form.elements.native_web_enabled.checked=true;form.elements.assessments.checked=true;form.elements.nuclei_enabled.checked=false;
 form.elements.native_web_sessions.value=JSON.stringify([{id:session.id,role:session.role}]);form.querySelector('.native-session-options').open=true;form.elements.ports.dispatchEvent(new Event('input',{bubbles:true}));updateScanSelection(form);
}
Object.assign(trText,{'Authenticated static discovery':'Oturumlu statik keşif','Select live workspace sessions for one explicit HTTP(S) URL and port. Anonymous discovery and roles share the page, request, body and time budgets. Missing sessions remain unassessed.':'Tek bir açık HTTP(S) URL ve port için bu çalışma alanındaki canlı oturumları seçin. Anonim keşif ve roller sayfa, istek, veri ve süre bütçelerini paylaşır. Eksik oturumlar değerlendirilmez.','Load available sessions':'Kullanılabilir oturumları yükle','Invalid public session references.':'Geçersiz açık oturum referansları.','Use at most three distinct live session references and role names.':'En fazla üç farklı canlı oturum referansı ve rol adı kullanın.','The workspace changed. Reopen this scan form.':'Çalışma alanı değişti. Bu tarama formunu yeniden açın.','Selected sessions require static TCP discovery. Clear the sessions first.':'Seçilen oturumlar statik TCP keşfi gerektirir. Önce oturum seçimlerini kaldırın.','Enable static native discovery and select the session URL/port with UDP and browser discovery off.':'Statik yerel keşfi açın; UDP ve tarayıcı keşfi kapalıyken oturumun URL ve portunu seçin.','Shared minimum':'Ortak asgari sınır','Shared budgets':'Ortak bütçeler','Discovery context':'Keşif bağlamı','Anonymous':'Anonim','Session generation':'Oturum nesli','Identity and response observed':'Kimlik ve yanıt gözlemlendi','Not available':'Kullanılamıyor','Last assertion':'Son doğrulama','Session maintenance requests':'Oturum bakım istekleri','Session maintenance bytes':'Oturum bakım verisi','Select a live verified session first.':'Önce canlı ve doğrulanmış bir oturum seçin.'});

Object.assign(trText,{'Pages and counters are retained from the earlier assessment shown above. This attempt did not establish current coverage.':'Sayfalar ve sayaçlar yukarıda tarihi gösterilen önceki değerlendirmeden korunmuştur. Bu deneme güncel kapsamı doğrulamadı.'});

Object.assign(trText,{"Authenticated discovery": "Oturumlu keşif", "Authenticated browser discovery": "Oturumlu tarayıcı keşfi", "Selected sessions require TCP discovery. Clear the sessions first.": "Seçili oturumlar TCP keşfi gerektirir. Önce oturum seçimlerini kaldırın.", "Enable native discovery and select the session URL/port with UDP off.": "Yerel keşfi açın; UDP kapalıyken oturumun URL ve portunu seçin.", "Independent of Nuclei. Bounded same-origin discovery and passive checks, with optional isolated browser execution. Explicit live sessions support scoped GET discovery; discovered forms and injection verification are not executed.": "Nuclei’den bağımsızdır. Aynı kaynakta sınırlı keşif ve pasif kontroller, isteğe bağlı izole tarayıcı çalıştırması. Açıkça seçilen canlı oturumlar kapsamlı GET keşfini destekler; keşfedilen formlar ve enjeksiyon doğrulaması çalıştırılmaz.", "Explores bounded client states and link/button interactions through scoped GET requests. Select live sessions for authenticated contexts. Browser-added credentials and non-GET requests are blocked. Chromium and supported Linux isolation are required.": "Kapsamdaki GET istekleriyle sınırlı istemci durumlarını ve bağlantı/düğme etkileşimlerini araştırır. Oturumlu bağlamlar için canlı oturum seçin. Tarayıcının eklediği kimlik bilgileri ve GET dışındaki istekler engellenir. Chromium ve desteklenen Linux izolasyonu gerekir.", "Browser states and advertisements do not prove vulnerability or complete coverage. GET caches belong to one discovery context and generation. Authenticated reuse requires live identity checks. Raw DOM, session and input values are omitted.": "Tarayıcı durumları ve bildirimleri zafiyet veya eksiksiz kapsam kanıtı değildir. GET önbellekleri tek keşif bağlamına ve oturum nesline aittir. Oturumlu yeniden kullanım canlı kimlik doğrulaması gerektirir. Ham DOM, oturum ve girdi değerleri saklanmaz.", "Response replayed in its discovery context": "Yanıt kendi keşif bağlamında yeniden kullanıldı", "Live session identity or scope unavailable": "Canlı oturum kimliği veya kapsamı kullanılamıyor", "Session changed; a fresh browser context is required": "Oturum değişti; yeni bir tarayıcı bağlamı gerekir"});

Object.assign(trText,{"Web security": "Web güvenliği", "Cumo and Nuclei web findings, evidence and review decisions in one place.": "Cumo ve Nuclei web bulguları, kanıtları ve inceleme kararları tek yerde.", "New web scan": "Yeni web taraması", "Web inventory": "Web envanteri", "Open web findings": "Açık web bulguları", "High / critical": "Yüksek / kritik", "Affected endpoints": "Etkilenen uç noktalar", "Findings in view": "Görünümdeki bulgular", "Web finding summary": "Web bulgu özeti", "Web finding register": "Web bulgu listesi", "Template matches, response indicators and software candidates keep their original evidence and confidence.": "Şablon eşleşmeleri, yanıt göstergeleri ve yazılım adayları özgün kanıt ve güven düzeyleriyle gösterilir.", "Finding source": "Bulgu kaynağı", "All sources": "Tüm kaynaklar", "Assessment type": "Değerlendirme türü", "All assessment types": "Tüm değerlendirme türleri", "Response policies": "Yanıt politikaları", "Web/API checks": "Web/API kontrolleri", "Web exposure": "Web maruziyeti", "TLS & certificates": "TLS ve sertifikalar", "Software candidates": "Yazılım adayları", "Template matches": "Şablon eşleşmeleri", "Source scan": "Kaynak tarama", "Clear filters": "Filtreleri temizle", "Export filtered findings": "Filtrelenen bulguları dışa aktar", "No web findings in this view": "Bu görünümde web bulgusu yok", "Change the filters or review a scan with recorded web findings.": "Filtreleri değiştirin veya web bulguları kaydedilmiş bir taramayı inceleyin.", "Web findings exported": "Web bulguları dışa aktarıldı"});

Object.assign(trText,{'Template match':'Şablon eşleşmesi','Version candidate':'Sürüm adayı','Response policy indicator':'Yanıt politikası göstergesi','Observed behavior':'Gözlenen davranış'});

Object.assign(trText,{'Browser session contexts':'Tarayıcı oturum bağlamları','Each refreshed session uses a fresh browser context. Earlier states keep their generation; counters share the same run allowance.':'Yenilenen her oturum yeni bir tarayıcı bağlamı kullanır. Önceki durumların oturum nesli korunur; sayaçlar aynı çalışma bütçesini paylaşır.','Session refreshed':'Oturum yenilendi','Browser states':'Tarayıcı durumları','No state collected':'Durum toplanmadı','Session refreshed; previous context stopped':'Oturum yenilendi; önceki bağlam durduruldu'});
Object.assign(trText,{'Explicit browser journey':'Açık tarayıcı akışı','Browser journey steps':'Tarayıcı akış adımları','Checkpoints match URL and visible DOM conditions; they do not confirm a vulnerability or server-side workflow state.':'Kontrol noktaları URL ve görünür DOM koşullarını eşleştirir; zafiyet veya sunucu tarafı iş akışı durumunu doğrulamaz.','Initial checkpoint':'Başlangıç kontrol noktası','Browser state':'Tarayıcı durumu','Checkpoint matched':'Kontrol noktası eşleşti','URL and DOM condition matched':'URL ve DOM koşulu eşleşti','Expected URL or DOM condition did not match':'Beklenen URL veya DOM koşulu eşleşmedi','Action target was missing, ambiguous, hidden or unsupported':'Eylem hedefi eksik, belirsiz, gizli veya desteklenmiyor','A complete live DOM state was unavailable':'Eksiksiz canlı DOM durumu kullanılamadı','Shared allowance prevented this step':'Paylaşılan bütçe bu adımı engelledi','Execution ended before checkpoint verification':'Kontrol noktası doğrulanmadan çalışma sona erdi'});

Object.assign(trText,{'A session journey runs only with browser discovery. Reserve an initial state plus its steps per role; refresh and identity checks need additional allowance.':'Oturum akışı yalnızca tarayıcı keşfinde çalışır. Her rol için başlangıç durumu ve adımları kadar bütçe ayırın; yenileme ve kimlik kontrolleri ek bütçe gerektirir.'});

Object.assign(trText,{'Browser execution profile':'Tarayıcı çalışma profili','Bounded':'Sınırlı','Workflow':'İş akışı','Select Bounded before disabling browser discovery.':'Tarayıcı keşfini kapatmadan önce Sınırlı profilini seçin.','Reduce states, interactions and requests to the Bounded limits first.':'Önce durum, etkileşim ve istek sayılarını Sınırlı profilinin sınırlarına indirin.','Workflow permits 32 states, 32 interactions and 256 requests. Enter budgets explicitly; time, CPU, body and page limits remain shared.':'İş akışı profili 32 durum, 32 etkileşim ve 256 isteğe izin verir. Bütçeleri açıkça girin; süre, CPU, veri ve sayfa sınırları ortak kalır.','Bounded permits 8 states, 16 interactions and 64 requests. Profile selection preserves entered budgets.':'Sınırlı profil 8 durum, 16 etkileşim ve 64 isteğe izin verir. Profil seçimi girilen bütçeleri korur.','Declared journey minimum':'Tanımlı akışların asgari bütçesi','Assets and refresh require additional allowance.':'Kaynak dosyaları ve yenileme ek bütçe gerektirir.','Entered limits leave steps unassessed.':'Girilen sınırlar bazı adımları değerlendirme dışında bırakır.'});

Object.assign(trText,{
 'Web scan':'Web taraması','Start a scan':'Tarama başlat','Start a web scan':'Web taraması başlat','Start an SMB scan':'SMB taraması başlat','Start an Active Directory assessment':'Active Directory denetimi başlat','Network scan':'Ağ taraması',
 'Launch a bounded engine-only web scan, follow it live, and review Cumo and optional Nuclei findings.':'Sınırlı, yalnızca motor kapsamlı bir web taraması başlatın, canlı izleyin ve Cumo ile isteğe bağlı Nuclei bulgularını inceleyin.',
 'Scan one or more targets with a profile, follow the phases live, and review Cumo and optional Nuclei findings.':'Bir veya daha fazla hedefi bir profille tarayın, aşamaları canlı izleyin ve Cumo ile isteğe bağlı Nuclei bulgularını inceleyin.',
 'Refresh status':'Durumu yenile',
 'Web scan launcher':'Web taraması başlatıcı',
 'One explicit target. Cumo follows only that origin with the configured page, request, body, depth and time budgets.':'Tek bir açık hedef. Cumo yalnızca bu kaynağı yapılandırılmış sayfa, istek, veri, derinlik ve süre bütçeleriyle izler.',
 'Engine-only':'Yalnızca motor',
 'Target (IP, domain or URL)':'Hedef (IP, alan adı veya URL)',
 'Auto':'Otomatik',
 'Port (optional)':'Port (isteğe bağlı)',
 'Nuclei (optional)':'Nuclei (isteğe bağlı)',
 'Adds Nuclei template matching to this scan. Nuclei findings are tagged separately from the Cumo engine.':'Bu taramaya Nuclei şablon eşleştirmesi ekler. Nuclei bulguları Cumo motorundan ayrı etiketlenir.',
 'Limits':'Sınırlar',
 'Pages':'Sayfalar',
 'Requests':'İstekler',
 'Depth':'Derinlik',
 'Body budget (KiB)':'Veri bütçesi (KiB)',
 'Time budget (seconds)':'Süre bütçesi (saniye)',
 'Preview':'Önizle',
 'Start web scan':'Web taramasını başlat',
 'Preview the prepared request before starting. Preview never contacts the target.':'Başlatmadan önce hazırlanan isteği önizleyin. Önizleme hedefe hiçbir zaman bağlanmaz.',
 'Prepared request':'Hazırlanan istek',
 'Target':'Hedef',
 'Port':'Port',
 'Scope':'Kapsam',
 'Engine-only scope (Cumo native web scanner)':'Yalnızca motor kapsamı (Cumo yerel web tarayıcısı)',
 'Nuclei':'Nuclei',
 'On':'Açık',
 'Off':'Kapalı',
 'Page limit':'Sayfa sınırı',
 'Request limit':'İstek sınırı',
 'Depth limit':'Derinlik sınırı',
 'Body limit (KiB)':'Veri sınırı (KiB)',
 'Time limit (seconds)':'Süre sınırı (saniye)',
 'Warnings':'Uyarılar',
 'Nuclei is off: every finding from this scan is tagged Cumo; no Nuclei source is recorded.':'Nuclei kapalı: bu taramadaki her bulgu Cumo olarak etiketlenir; Nuclei kaynağı kaydedilmez.',
 'Nuclei is enabled: Cumo engine findings are tagged Cumo; Nuclei template matches are tagged Nuclei.':'Nuclei açık: Cumo motoru bulguları Cumo, Nuclei şablon eşleşmeleri Nuclei olarak etiketlenir.',
 'Nuclei state was not declared in the prepared request; source tags follow the recorded request.':'Hazırlanan istekte Nuclei durumu belirtilmedi; kaynak etiketleri kaydedilen isteği izler.',
 'Prepared task request':'Hazırlanan görev isteği',
 'The prepared request is sent unchanged when the scan starts.':'Hazırlanan istek, tarama başladığında değiştirilmeden gönderilir.',
 'Live scan flow':'Canlı tarama akışı',
 'No web-scan tasks yet':'Henüz web taraması görevi yok',
 'Start a web scan above. The live flow and explorer activate when a web-scan task exists.':'Yukarıdan bir web taraması başlatın. Canlı akış ve bulgu gezgini bir web taraması görevi oluştuğunda etkinleşir.',
 'Web scan task':'Web taraması görevi',
 'Select web scan task':'Web taraması görevini seç',
 'Not recorded':'Kaydedilmedi',
 'HTTP pages':'HTTP sayfaları',
 'Cumo engine':'Cumo motoru',
 'Elapsed':'Geçen süre',
 'Since queued':'Kuyruğa alındığından beri',
 'Cumo findings':'Cumo bulguları',
 'Nuclei findings':'Nuclei bulguları',
 'Scan queued':'Tarama kuyruğa alındı',
 'Scan is queued. No probes have run yet.':'Tarama kuyruğa alındı. Henüz sonda çalışmadı.',
 'Scan in progress':'Tarama sürüyor',
 'Scan is running. Counts are partial and coverage is not established until it finishes.':'Tarama çalışıyor. Sayaçlar kısmi olup kapsam tarama bitene kadar doğrulanmaz.',
 'Scan paused':'Tarama duraklatıldı',
 'Scan is paused. Counts are partial and coverage is not established until it finishes.':'Tarama duraklatıldı. Sayaçlar kısmi olup kapsam tarama bitene kadar doğrulanmaz.',
 'Scan completed':'Tarama tamamlandı',
 'The scan finished. Counts reflect recorded evidence; completion does not prove every route was reachable.':'Tarama tamamlandı. Sayaçlar kaydedilen kanıtı yansıtır; tamamlanma her rotanın erişilebilir olduğunu kanıtlamaz.',
 'Scan failed':'Tarama başarısız',
 'The scan failed. Only recorded evidence is shown; coverage is incomplete.':'Tarama başarısız oldu. Yalnızca kaydedilen kanıt gösterilir; kapsam eksiktir.',
 'Scan stopped':'Tarama durduruldu',
 'The scan stopped before completion. Only recorded evidence is shown; coverage is incomplete.':'Tarama tamamlanmadan durdu. Yalnızca kaydedilen kanıt gösterilir; kapsam eksiktir.',
 'Scan cancelled':'Tarama iptal edildi',
 'The scan was cancelled before completion. Only recorded evidence is shown; coverage is incomplete.':'Tarama tamamlanmadan iptal edildi. Yalnızca kaydedilen kanıt gösterilir; kapsam eksiktir.',
 'Scan interrupted':'Tarama kesildi',
 'The scan was interrupted before completion. Only recorded evidence is shown; coverage is incomplete.':'Tarama tamamlanmadan kesildi. Yalnızca kaydedilen kanıt gösterilir; kapsam eksiktir.',
 'Scan limited':'Tarama sınırla durdu',
 'The scan stopped at a configured limit. Omitted work is unassessed, not clean.':'Tarama yapılandırılmış bir sınırda durdu. Atlanan işler değerlendirilmedi; temiz sayılmaz.',
 'Scan state not recorded':'Tarama durumu kaydedilmedi',
 'No completion record is available; counts may be partial.':'Tamamlanma kaydı yok; sayaçlar kısmi olabilir.',
 'Task selection never starts a scan. Actions use the existing task endpoints.':'Görev seçimi hiçbir zaman tarama başlatmaz. İşlemler mevcut görev uç noktalarını kullanır.',
 'Findings explorer':'Bulgu gezgini',
 'Recorded Cumo engine and Nuclei findings for the selected web-scan task.':'Seçili web taraması görevi için kaydedilmiş Cumo motoru ve Nuclei bulguları.',
 'Search':'Ara',
 'Search findings, rules, hosts or evidence':'Bulgu, kural, hedef veya kanıt ara',
 'All severities':'Tüm önem düzeyleri',
 'Rule / family':'Kural / aile',
 'All rules / families':'Tüm kurallar / aileler',
 'Finding':'Bulgu',
 'Source':'Kaynak',
 'Endpoint':'Uç nokta',
 'Family / rule':'Aile / kural',
 'No web findings for this task':'Bu görev için web bulgusu yok',
 'Change the filters or search text.':'Filtreleri veya arama metnini değiştirin.',
 'Run a web scan or choose another task to inspect recorded web findings.':'Kaydedilmiş web bulgularını incelemek için bir web taraması çalıştırın veya başka bir görev seçin.',
 'Web scan analysis':'Web taraması analizi',
 'Grouped counts for the selected task, plus the highest-severity open items.':'Seçili görev için gruplanmış sayımlar ve en yüksek önem düzeyindeki açık öğeler.',
 'Findings by source':'Kaynağa göre bulgular',
 'Findings by severity':'Önem düzeyine göre bulgular',
 'Findings by rule / family':'Kural / aileye göre bulgular',
 'None recorded':'Kayıt yok',
 'Current focus':'Güncel odak',
 'Highest-severity open items in this task.':'Bu görevdeki en yüksek önem düzeyindeki açık öğeler.',
 'No open items.':'Açık öğe yok.',
 'Web-scan report':'Web taraması raporu',
 'Exports use the selected task and the web report template.':'Dışa aktarımlar seçili görevi ve web rapor şablonunu kullanır.',
 'HTML and PDF reports render the selected web-scan task with template=web.':'HTML ve PDF raporları seçili web taraması görevini template=web ile oluşturur.',
 'HTML report':'HTML raporu',
 'PDF report':'PDF raporu',
 'Select a web-scan task before generating a report.':'Rapor oluşturmadan önce bir web taraması görevi seçin.',
 'Web-scan report could not be created':'Web taraması raporu oluşturulamadı',
 'Web-scan PDF report downloaded':'Web taraması PDF raporu indirildi',
 'Web-scan HTML report downloaded':'Web taraması HTML raporu indirildi',
 'Web scan request prepared':'Web taraması isteği hazırlandı',
 'Web scan queued':'Web taraması kuyruğa alındı',
 'The prepare response did not include a task request.':'Hazırlama yanıtı bir görev isteği içermiyor.',
 'The task response did not include a task id.':'Görev yanıtı bir görev kimliği içermiyor.',
 'Enter at least one target. Use one target per line, or separate targets with commas or semicolons.':'En az bir hedef girin. Her satıra bir hedef yazın veya hedefleri virgül ya da noktalı virgülle ayırın.',
 'A target is longer than 2048 characters.':'Bir hedef 2048 karakterden uzun.',
 'A web scan supports at most 1000 targets.':'Bir web taraması en fazla 1000 hedef destekler.',
 'The scan name must be 120 characters or fewer.':'Tarama adı en fazla 120 karakter olabilir.',
 'The selected file is larger than 1 MiB.':'Seçilen dosya 1 MiB sınırından büyük.',
 'The selected file has more than 1000 target lines.':'Seçilen dosyada 1000 satırdan fazla hedef var.',
 'The selected file did not contain any targets.':'Seçilen dosyada hedef bulunmadı.',
 'The selected file contains binary or NUL content.':'Seçilen dosya ikili veya NUL içeriği barındırıyor.',
 'The selected file could not be read.':'Seçilen dosya okunamadı.',
 'This browser cannot read local files.':'Bu tarayıcı yerel dosyaları okuyamıyor.',
 'Targets loaded from file.':'Hedefler dosyadan yüklendi.',
 'Port must be a whole number between 1 and 65535.':'Port 1 ile 65535 arasında bir tam sayı olmalıdır.',
 'Probes':'Sondalar',
 'HTTP':'HTTP',
 'HTTPS':'HTTPS',
 'Scan one or more targets with a profile. There are no operator limits, but Cumo keeps internal safety ceilings and the scan can be stopped at any time.':'Bir veya daha fazla hedefi bir profille tarayın. Operatör sınırı yoktur; ancak Cumo iç güvenlik tavanlarını korur ve tarama her an durdurulabilir.',
 'Scan name (optional)':'Tarama adı (isteğe bağlı)',
 'Web scan · example.test':'Web taraması · example.test',
 'Targets (one per line or comma/semicolon separated)':'Hedefler (her satıra bir tane veya virgül/noktalı virgülle ayrılmış)',
 'targets':'hedef',
 'Load target file':'Hedef dosyası yükle',
 'The file is read in this browser only. It is never uploaded or sent anywhere.':'Dosya yalnızca bu tarayıcıda okunur. Hiçbir yere yüklenmez veya gönderilmez.',
 'Scan profile':'Tarama profili',
 'Full automated scan':'Tam otomatik tarama',
 'Crawl and path discovery only':'Yalnızca tarama ve yol keşfi',
 'Headers/cookie policy only':'Yalnızca başlık/çerez politikası',
 'XSS only':'Yalnızca XSS',
 'SQL injection only':'Yalnızca SQL enjeksiyonu',
 'SQL error-based differential only':'Yalnızca SQL hata tabanlı fark testi',
 'SQL timing only':'Yalnızca SQL zamanlama testi',
 'Path traversal only':'Yalnızca yol geçişi',
 'Template checks only':'Yalnızca şablon kontrolleri',
 'NoSQL injection only':'Yalnızca NoSQL enjeksiyonu',
 'SSRF only':'Yalnızca SSRF',
 'XSS execution only':'Yalnızca XSS çalıştırma',
 'Command injection only':'Yalnızca komut enjeksiyonu',
 'LDAP injection only':'Yalnızca LDAP enjeksiyonu',
 'XPath injection only':'Yalnızca XPath enjeksiyonu',
 'CRLF injection only':'Yalnızca CRLF enjeksiyonu',
 'Open redirect only':'Yalnızca açık yönlendirme',
 'Headers/cookie policy':'Başlık/çerez politikası',
 'XSS':'XSS',
 'SQL injection':'SQL enjeksiyonu',
 'SQL error-based differential':'SQL hata tabanlı fark testi',
 'SQL timing':'SQL zamanlama testi',
 'Path traversal':'Yol geçişi',
 'Template checks':'Şablon kontrolleri',
 'NoSQL injection':'NoSQL enjeksiyonu',
 'SSRF':'SSRF',
 'XSS execution':'XSS çalıştırma',
 'Command injection':'Komut enjeksiyonu',
 'LDAP injection':'LDAP enjeksiyonu',
 'XPath injection':'XPath enjeksiyonu',
 'CRLF injection':'CRLF enjeksiyonu',
 'Profile policy':'Profil politikası',
 'Crawl and path discovery run first; detection families run only after the crawl completes.':'Önce tarama ve yol keşfi çalışır; tespit aileleri yalnızca tarama tamamlandıktan sonra çalışır.',
 'Crawl and path discovery are disabled for this profile.':'Bu profilde tarama ve yol keşfi kapalıdır.',
 'Crawl and path discovery':'Tarama ve yol keşfi',
 'Enabled families':'Etkin aileler',
 'No detection families':'Tespit ailesi yok',
 'Scans have no operator limits. Internal safety ceilings still bound every run, and crawling always completes before detection begins.':'Taramalarda operatör sınırı yoktur. İç güvenlik tavanları her çalışmayı sınırlar ve tarama her zaman tespitten önce tamamlanır.',
 'Not reported yet':'Henüz bildirilmedi',
 'Name':'Ad',
 'Target count':'Hedef sayısı',
 'Effective targets':'Etkin hedefler',
 'Effective ports':'Etkin portlar',
 'Profile':'Profil',
 'Queued':'Kuyrukta',
 'Crawling':'Tarama',
 'Detection':'Tespit',
 'Completed':'Tamamlandı',
 'Scan phases':'Tarama aşamaları',
 'Latest findings':'Son bulgular',
 'Latest 10 findings, newest first':'En yeni 10 bulgu, en yeniden eskiye',
 'No findings recorded yet.':'Henüz bulgu kaydedilmedi.',
 'Untitled finding':'Adsız bulgu',
 'Scan partial':'Tarama kısmi',
 'The scan ended with partial coverage. Omitted work is unassessed, not clean.':'Tarama kısmi kapsamla sona erdi. Atlanan işler değerlendirilmedi; temiz sayılmaz.'
});

// Hidden advanced fields must still reveal native validation errors.
document.addEventListener('invalid',event=>{for(let group=event.target.parentElement;group;group=group.parentElement)if(group.tagName==='DETAILS')group.open=true;},true);

document.addEventListener('click',async event=>{
  const element=event.target.closest('[data-action]');
  if(!element||!['finding-evidence-export','finding-scan-report'].includes(element.dataset.action))return;
  const task=state.tasks.find(task=>task.id===element.dataset.task);if(!task)return;
  if(element.dataset.action==='finding-evidence-export'){
    const finding=task.findings.find(finding=>finding.id===element.dataset.id);if(!finding)return;
    download('cumo-finding-evidence.json','application/json',JSON.stringify({version:1,task:{id:task.id,name:task.name},finding,http_evidence_status:finding.http_exchange?'finding_linked':'unavailable',context_relationship:'origin_and_path',page_context:findingPageContext(task,finding),exchanges:findingHttpEvidence(task,finding)},null,2));return;
  }
  element.disabled=true;
  try{
    const format=element.dataset.format==='pdf'?'pdf':'html';
    const response=await fetch(`/api/report.${format}?tasks=${encodeURIComponent(task.id)}&template=web`,{headers:{'X-Cumo-Token':token,'X-Cumo-Workspace':currentWorkspaceId()}});
    if(!response.ok)throw Error(await response.text());
    const blob=await response.blob(),link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download=`cumo-web-assessment.${format}`;link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  }catch(error){toast(error.message);}finally{element.disabled=false;}
});

Object.assign(trText,{'Reviewed build digests':'İncelenmiş derleme özetleri','One SHA-256 per line from cumo --review-build-artifact FILE.':'cumo --review-build-artifact DOSYA çıktısından her satıra bir SHA-256 girin.','Personal JSON field policies':'Kişisel JSON alan kuralları','For authenticated GET responses, declare the exact path, digits (length) or uuid (true), and roles allowed to receive the full value.':'Oturumlu GET yanıtları için tam yolu, digits (basamak sayısı) veya uuid (true) biçimini ve tam değeri görebilen rolleri belirtin.'});
