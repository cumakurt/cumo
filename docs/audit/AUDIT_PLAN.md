# Web Güvenlik Açığı Tarayıcısı — Derinlemesine Denetim Planı

> **Sürüm:** 1.0 · **Hedef araç:** Cursor (Agent / Plan modu) · **Dil:** TR
> **Amaç:** Tarayıcının *kodunu, mantığını, içeriğini ve görsel arayüzünü* ölçülebilir kriterlerle denetlemek; bulguların **güvenilir, kanıta dayalı ve log destekli** olmasını garanti altına almak.

---

## İçindekiler

0. [Bu doküman nasıl kullanılır](#0-bu-doküman-nasıl-kullanılır)
1. [Amaç, kapsam, başarı kriterleri](#1-amaç-kapsam-başarı-kriterleri)
2. [Denetim ilkeleri (Cursor için bağlayıcı kurallar)](#2-denetim-ilkeleri-cursor-için-bağlayıcı-kurallar)
3. [Ortak sözleşmeler (şablon, önem seviyesi, etiketler)](#3-ortak-sözleşmeler)
4. [Faz 0 — Keşif ve envanter](#4-faz-0--keşif-ve-envanter)
5. [Faz 1 — Tarayıcının kendi güvenliği](#5-faz-1--tarayıcının-kendi-güvenliği)
6. [Faz 2 — Tarama motoru mantık ve mimari denetimi](#6-faz-2--tarama-motoru-mantık-ve-mimari-denetimi)
7. [Faz 3 — Zafiyet kapsam (coverage) denetimi](#7-faz-3--zafiyet-kapsam-coverage-denetimi)
8. [Faz 4 — Kanıt, log ve güvenilirlik](#8-faz-4--kanıt-log-ve-güvenilirlik)
9. [Faz 5 — GUI / UX denetimi](#9-faz-5--gui--ux-denetimi)
10. [Faz 6 — Tespit doğruluğu ve benchmark](#10-faz-6--tespit-doğruluğu-ve-benchmark)
11. [Faz 7 — Performans, dayanıklılık, ölçeklenebilirlik](#11-faz-7--performans-dayanıklılık-ölçeklenebilirlik)
12. [Faz 8 — İçerik denetimi](#12-faz-8--içerik-denetimi)
13. [Faz 9 — Test, CI/CD, dokümantasyon](#13-faz-9--test-cicd-dokümantasyon)
14. [Cursor prompt kütüphanesi ve `.cursor/rules`](#14-cursor-prompt-kütüphanesi-ve-cursorrules)
15. [Çıktılar, puan kartı, kabul kriterleri](#15-çıktılar-puan-kartı-kabul-kriterleri)
16. [Yol haritası](#16-yol-haritası)
17. [Kapalı döngü düzeltme ve doğrulama](#17-kapalı-döngü-düzeltme-ve-doğrulama)
18. [Ekler (A–G)](#18-ekler)

---

## 0. Bu Doküman Nasıl Kullanılır

1. Bu dosyayı repo köküne `docs/audit/AUDIT_PLAN.md` olarak koy.
2. [Bölüm 14.1](#141-cursorrulesauditmdc) içindeki kural dosyasını `.cursor/rules/audit.mdc` olarak oluştur.
3. **Her faz için ayrı bir Cursor sohbeti/Agent oturumu** aç (bağlam taşmasını ve "yüzeysel tarama"yı önler). Her oturumun başında `docs/audit/PROGRESS.md` dosyasını okut.
4. Fazları sırayla çalıştır. **Faz 0–5 ve Faz 8 salt-okunurdur** (kod değiştirme yok; sadece rapor). Düzeltmeler ayrı oturumlarda, **[Bölüm 17](#17-kapalı-döngü-düzeltme-ve-doğrulama)'deki kapalı döngü protokolüyle** yapılır: *düzelt → bağımsız doğrula → yeniden test → kapat* (tek seferlik düzeltme için: [Prompt 14.12](#1412-düzeltme-oturumu)).
5. Faz 6 (benchmark), Faz 1–2'deki **P0/P1 düzeltmeleri yapıldıktan sonra** koşulmalıdır; aksi halde ölçüm anlamsızdır.
6. Her fazın sonunda Cursor şu dosyaları üretir/günceller: faz raporu, `PROGRESS.md`, `findings.json` (makine okunur).

### Çalışma modları

| Mod | Fazlar | Kod değişikliği | Ağ erişimi |
|---|---|---|---|
| **SALT-OKUNUR** | 0, 1, 2, 3, 4, 5, 8, 9 | ❌ Yok | Sadece yerel lab |
| **ÖLÇÜM** | 6, 7 | ❌ Yok (sadece benchmark/test kodu eklenebilir) | Yalnızca izole lab hedefleri |
| **DÜZELTME** (Bölüm 17) | Faz sonrası | ✅ Küçük, izole PR'lar; bulgu başına RED→GREEN→bağımsız doğrulama | Yalnızca lab |

> ⚠️ **Etik/Yasal çerçeve:** Denetim sırasında tarayıcı **yalnızca sahibi olduğun veya yazılı izin aldığın hedeflere** (yerel lab, Docker) karşı çalıştırılır. Üçüncü taraf sistemlere asla.

---

## 1. Amaç, Kapsam, Başarı Kriterleri

### 1.1 Beş ana denetim sorusu

| # | Soru | Bölüm |
|---|---|---|
| Q1 | Tarayıcı **kendisi güvenli mi?** (kullanan kişiyi/ortamı tehlikeye atıyor mu?) | Faz 1 |
| Q2 | Motorun **mantığı doğru mu?** (kapsam, oturum, baseline, karar verme) | Faz 2, 7 |
| Q3 | **Gerçekten derin mi?** (modern web teknolojilerinin zafiyet sınıfları kapsanıyor mu?) | Faz 3, 6 |
| Q4 | Bulgular **kanıtlı, tekrarlanabilir, log destekli mi?** | Faz 4 |
| Q5 | GUI **kolay mı ve istenince derine inilebiliyor mu?** | Faz 5 |

### 1.2 Kapsam

**Kapsam içi:** kaynak kod, mimari, tarama motoru, crawler, dedektörler, payload/imza verileri, kanıt/log altyapısı, veritabanı, API, GUI (tüm ekranlar), rapor üretimi, bilgi tabanı içerikleri, test/CI/dokümantasyon, Docker/dağıtım.
**Kapsam dışı:** tarayıcının yetkisiz üçüncü taraflara karşı çalıştırılması; üretim ortamı verisiyle test.

### 1.3 Ölçülebilir başarı kriterleri (başlangıç hedefleri — Faz 6 baseline sonrası kalibre et)

| Metrik | Hedef |
|---|---|
| Kritik/Yüksek bulgularda **kanıt tamlığı** | %100 |
| **Replay edilebilirlik** (bulgu → aynı sonuç) | ≥ %98 (kararsız sinyaller "Likely" olur, "Confirmed" olamaz) |
| `Confirmed` bulgularda **precision** (lab ground-truth) | ≥ %95 |
| Kategori bazında **TPR** (OWASP Benchmark/WAVSEP/lab) | ≥ %85 (hedef sınıflar için) |
| Kategori bazında **FPR** | ≤ %5 |
| **Scope dışı istek sayısı** | 0 (audit log ile kanıtlanabilir) |
| GUI **görev başarı oranı** (Bölüm 9.2 görevleri) | ≥ %90 |
| GUI **SUS** skoru (insan testi yapılırsa) | ≥ 80 |
| **WCAG 2.2 AA** kritik ihlal | 0 |
| P0 denetim bulgusu (yayın öncesi) | 0 |

---

## 2. Denetim İlkeleri (Cursor için Bağlayıcı Kurallar)

| Kural | İçerik |
|---|---|
| **R1 — Kanıt zorunlu** | Her bulgu: `dosya:satır` + ≤10 satır kod alıntısı + etki + yeniden üretim adımı içerir. Kanıtsız iddia yazma. |
| **R2 — Varsayım ≠ bulgu** | Her iddia etiketlenir: `[DOĞRULANDI]` (çalıştırıldı/okundu), `[VARSAYIM]`, `[DOĞRULANAMADI]`. |
| **R3 — Çalıştırarak doğrula** | Mümkünse test yaz/çalıştır, komut çıktısını rapora ekle. Sadece okuyarak "hata var" deme. |
| **R4 — Kapsam beyanı** | Okunan ve **okunmayan** dosyaları listele. "Tüm kodu inceledim" deme; sayıyla belirt (örn. 212/240 dosya). |
| **R5 — Salt-okunur fazlarda değişiklik yok** | Dosya düzenleme/silme/format yok. Sadece `docs/audit/` altına yazılır. |
| **R6 — Gürültü yok** | Aynı kök nedeni grupla. Stil/zevk meselelerini P3 altına topla. |
| **R7 — Önem seviyesi sözleşmesi** | Bölüm 3.2'deki P0–P3 tanımlarına uy. |
| **R8 — Her bulgu için üçlü** | (a) Kök neden, (b) önerilen düzeltme, (c) regresyon testi önerisi. |
| **R9 — Sır maskeleme** | Token/şifre/anahtar görürsen raporda `****` ile maskele; yerini belirt. |
| **R10 — Lab dışı istek yok** | Yalnızca `localhost`/Docker ağındaki hedefler. |
| **R11 — Belirsizlikte işaretle** | Niyet belirsizse varsayım yapma; "Açık Sorular" bölümüne yaz. |
| **R12 — Sabit çıktı formatı** | Bölüm 3.1 şablonu + `findings.json`. |
| **R13 — Çapraz doğrulama** | P0/P1 bulguları ikinci bir yöntemle (test, statik araç, manuel okuma) doğrula. |
| **R14 — İlerleme kaydı** | Her oturum sonunda `PROGRESS.md` güncelle (tamamlanan kontrol ID'leri, kalan, bloklayıcılar). |

---

## 3. Ortak Sözleşmeler

### 3.1 Bulgu şablonu

```markdown
### [ID] Kısa başlık
- **Faz / Kategori:** (örn. Faz 2 / Tespit motoru)
- **Önem:** P0 | P1 | P2 | P3
- **Güven:** [DOĞRULANDI] | [VARSAYIM] | [DOĞRULANAMADI]
- **Konum:** `path/to/file.ext:120-134`
- **Kanıt:** (kod alıntısı ≤10 satır / komut çıktısı / ekran görüntüsü yolu)
- **Açıklama:** Ne yanlış, neden önemli?
- **Etki:** Kimi/neyi nasıl etkiler? (tarayıcı kullanıcısı / hedef / sonuç doğruluğu / UX)
- **Yeniden üretim:** Adım adım komut veya test.
- **Önerilen düzeltme:** Somut, uygulanabilir.
- **Regresyon testi:** Hangi test eklenmeli?
- **Çaba:** S | M | L
- **İlgili kontrol ID'leri:** S-04, L-12 ...
```

### 3.2 Denetim önem seviyeleri (tarayıcının zafiyeti değil, *denetim bulgusunun* önemi)

| Seviye | Tanım | Örnek |
|---|---|---|
| **P0 — Blokör** | Kullanıcıyı/ortamı tehlikeye atar **veya** sistematik olarak yanıltıcı sonuç üretir | GUI'de hedef kaynaklı stored XSS; scope bypass; kanıtsız "Confirmed" bulgu; credential'ın başka hedefe sızması |
| **P1 — Kritik** | Büyük bir zafiyet sınıfı kaçırılıyor, yüksek FP/FN, kanıt/log eksik, ciddi UX bariyeri | Time-based SQLi tek ölçümle onaylanıyor; WAF block sayfası "zafiyet" sayılıyor |
| **P2 — Önemli** | Güvenilirliği/kullanılabilirliği belirgin düşürür ama çözüm yolu var | Filtre kaydedilemiyor; bazı dedektörlerin fixture'ı yok |
| **P3 — İyileştirme** | Kalite, tutarlılık, stil | İsimlendirme, mikro-metin |

### 3.3 Bulgu durumu (tarayıcının ürettiği zafiyet bulguları için — Bölüm 8 ile uyumlu)

`Confirmed` (bağımsız doğrulama geçti) · `Likely` (güçlü sinyal, tek yöntem) · `Possible` (zayıf sinyal, manuel inceleme) · `Informational` · `False Positive` · `Accepted Risk` · `Fixed` · `Retest-Pending`

### 3.4 Çıktı dosya adlandırma

```
docs/audit/
├── AUDIT_PLAN.md
├── PROGRESS.md
├── 00-architecture-and-inventory.md
├── 01-self-security-report.md
├── 02-engine-logic-report.md
├── 03-coverage-matrix.md
├── 04-evidence-and-logging-report.md
├── 05-gui-ux-report.md
├── 06-detection-benchmark-report.md
├── 07-performance-resilience-report.md
├── 08-content-report.md
├── 09-test-ci-docs-report.md
├── 10-consolidated-roadmap.md
├── 11-remediation-ledger.md      # Bölüm 17: düzeltme/kapatma defteri
├── remediation/<BULGU-ID>/       # fix-record, red/green çıktıları, verification.md, bench-delta.json
├── findings.json          # tüm bulgular, makine okunur
└── findings.sarif         # opsiyonel (SARIF 2.1.0)
```

---

## 4. Faz 0 — Keşif ve Envanter

**Mod:** SALT-OKUNUR · **Çıktı:** `00-architecture-and-inventory.md`

| ID | Görev | Kabul kriteri |
|---|---|---|
| 0.1 | **Repo haritası:** dizin ağacı, dil/LOC dağılımı, giriş noktaları (CLI, API, GUI, worker) | Tüm üst düzey dizinler tek satırla açıklanmış |
| 0.2 | **Mimari diyagram (Mermaid):** GUI, API, iş kuyruğu, tarama motoru, crawler, dedektör modülleri, headless tarayıcı, OOB sunucusu, kanıt deposu, DB, rapor üretici | Diyagramdaki her kutu kodda bir konuma bağlı |
| 0.3 | **Veri akışı + güven sınırları:** "Hedeften gelen **her şey** güvenilmezdir" ilkesiyle hedef kaynaklı verinin (gövde, header, cookie, URL, hata metni) tüm yolu | Her akış için "temizleme/escape noktası" işaretli |
| 0.4 | **Bağımlılık envanteri + SBOM** (CycloneDX/SPDX) | Doğrudan/dolaylı bağımlılıklar, lisanslar listelenmiş |
| 0.5 | **Dedektör/modül envanteri** | Tablo: `ID · Ad · Tür (pasif/aktif) · CWE · Payload kaynağı · Doğrulama yöntemi · Fixture/test var mı · Sahip` |
| 0.6 | **Yapılandırma envanteri:** env değişkenleri, config dosyaları, varsayılan değerler, tehlikeli ayarlar | Her ayar için varsayılan + risk notu |
| 0.7 | **Test/CI durumu:** mevcut testleri çalıştır, coverage ölç | Gerçek çıktı rapora eklenmiş |
| 0.8 | **Derle/çalıştır doğrulaması:** proje ayağa kalkıyor mu, ilk smoke scan (yerel lab) | Komutlar ve çıktı kaydedilmiş |
| 0.9 | **Okuma kapsamı beyanı** | `okunan/toplam` dosya sayısı + okunmayanların nedeni |
| 0.10 | **Açık sorular** | Niyeti belirsiz tasarım kararları listelenmiş |

---

## 5. Faz 1 — Tarayıcının Kendi Güvenliği

**Mod:** SALT-OKUNUR (+ izole lab'da PoC testleri) · **Çıktı:** `01-self-security-report.md`
**Temel ilke:** Bir güvenlik tarayıcısı **saldırgan kontrollü veriyi** (hedef yanıtları) işler. Bu yüzden tarayıcının kendisi en yüksek riskli hedeflerden biridir.

| ID | Kontrol | Nasıl test edilir |
|---|---|---|
| **S-01** | **Scope enforcement:** allow/deny listesi, redirect takibinde scope yeniden kontrolü, alt alan adı eşleştirme hatası (`evil-example.com` ↔ `example.com` sonek hatası), IP biçimleri (ondalık/sekizlik/hex/IPv6/IPv4-mapped), port ve şema kontrolü, DNS rebinding | Birim testler + kasıtlı kötü redirect zincirleri içeren lab hedefi |
| **S-02** | **Hedef kaynaklı veri → GUI render (Stored XSS in scanner):** response gövdesi, header değerleri, URL, cookie adı/değeri, form alan adları, `<title>`, hata mesajları, bulgu başlıkları, Markdown/SVG/HTML içeren her alan | "Canary hedef": zararsız HTML/JS işaretleyicileri dönen sahte sunucu → GUI'de **hiçbir** ekranda çalışmamalı |
| **S-03** | **Rapor/dışa aktarma enjeksiyonu:** HTML raporda escape, **CSV formül enjeksiyonu** (`=`, `+`, `-`, `@` ile başlayan hücreler), PDF üretici (headless tarayıcı hedef içeriğini render ediyorsa SSRF/yerel dosya okuma riski), Markdown raporu | Hedef kaynaklı alanlarla dışa aktarma → çıktıyı incele |
| **S-04** | **Parser güvenliği:** XML (XXE, entity genişlemesi) — sitemap/WSDL/XML yanıtları; JSON derin iç içelik; **sıkıştırma bombaları** (gzip/br); devasa yanıtlar; **ReDoS** (dedektör regex'leri saldırgan kontrollü metin üzerinde çalışır!); güvensiz YAML/pickle yükleme | Regex envanteri çıkar → ReDoS analizi (örn. `rxxr2`, `safe-regex`, fuzz); büyük/bozuk yanıt fixture'ları |
| **S-05** | **Headless tarayıcı izolasyonu:** `--no-sandbox` kullanımı, ayrıcalıklı container, dosya erişimi, `file://`/`chrome://`, indirme davranışı, izinler, popup/dialog yönetimi, sonsuz döngü/CPU tüketimi, geçici profil temizliği | Konfig incele + kötü niyetli sayfa fixture'ı (sonsuz döngü, otomatik indirme) |
| **S-06** | **Komut enjeksiyonu / subprocess:** `shell=True`, string birleştirme ile harici araç çağrısı (nmap, wkhtmltopdf, vb.), hedef/kullanıcı kaynaklı değerlerin argv'ye girişi | SAST + manuel grep (`exec`, `spawn`, `system`, `popen`) |
| **S-07** | **Sır yönetimi:** hedef için girilen credential/cookie/token'ların saklanışı (düz metin DB?), şifreleme, loglara/rapora/HAR'a sızma, repo içinde hardcoded sır | `gitleaks`/`trufflehog` + DB dosyası incelemesi + log taraması |
| **S-08** | **GUI/API kimlik doğrulama ve yetkilendirme:** varsayılan kimlik bilgisi, `0.0.0.0` bind, CSRF, CORS, WebSocket Origin kontrolü, oturum yönetimi, RBAC, **scan/finding ID'leri üzerinde IDOR**, rate limit, API token yönetimi | Çoklu kullanıcı senaryosu testi |
| **S-09** | **Tarayıcının kötüye kullanımı (SSRF-as-a-service):** hedef olarak `localhost`, `169.254.169.254`, iç ağ aralıkları verilebiliyor mu? | Varsayılan: özel/yerel aralıklar **engelli**, açık onay + log gerekir |
| **S-10** | **Yetki/rıza kapısı:** "Bu hedefi test etme yetkim var" onayı + audit kaydı; tehlikeli (yıkıcı/DoS riskli/smuggling vb.) modüllerin **opt-in** olması | GUI + API akışı incele |
| **S-11** | **Dosya sistemi:** kanıt/rapor indirmede path traversal; OpenAPI/HAR/proje içe aktarmada dosya yükleme güvenliği; **zip-slip**; geçici dosya izinleri | Birim + manuel test |
| **S-12** | **Tedarik zinciri:** sürüm sabitleme, lockfile, bilinen CVE'ler, typosquat, install script'leri, Docker taban imajı | `osv-scanner`, `pip-audit`/`npm audit`, `trivy` |
| **S-13** | **Kendi veritabanı sorguları:** bulgu listesi sıralama/filtre parametrelerinde SQL enjeksiyonu, ORM raw query, migration güvenliği, DB dosya izinleri, at-rest şifreleme seçeneği | Kod incelemesi + parametre fuzz |
| **S-14** | **Eklenti (plugin) yükleme = RCE yüzeyi:** imza doğrulama, izolasyon, dinamik import | Mimari inceleme |
| **S-15** | **Eşzamanlılık ve izolasyon:** race condition, paylaşılan global durum, **cookie jar'ın hedefler arasında karışması** (A hedefinin oturumunun B'ye gönderilmesi), credential scope | Çok hedefli paralel tarama testi |
| **S-16** | **Güvensiz varsayılanlar:** TLS doğrulamasının sessizce kapalı olması (opsiyon olabilir ama **görünür ve loglu** olmalı), debug modu, ayrıntılı hata mesajları, telemetri | Config incele |
| **S-17** | **Log güvenliği:** hedef kaynaklı veride CRLF/kontrol karakteri (log injection), PII, log boyutu/rotasyonu | Canary hedef + log incele |
| **S-18** | **Docker/dağıtım:** root kullanıcı, `privileged`, `docker.sock` mount, gereksiz açık port, salt-okunur FS, kaynak limitleri | `Dockerfile`/`compose` incele, `hadolint`, `trivy config` |

### 5.1 Statik analiz araç seti (stack'e göre seç)

| Amaç | Python | JS/TS | Go | Java | Genel |
|---|---|---|---|---|---|
| SAST | `bandit`, `semgrep` | `eslint-plugin-security`, `semgrep` | `gosec` | `spotbugs`+`find-sec-bugs` | `semgrep --config auto` |
| SCA | `pip-audit` | `npm audit`, `osv-scanner` | `govulncheck` | `OWASP dependency-check` | `osv-scanner`, `trivy fs` |
| Sır taraması | — | — | — | — | `gitleaks`, `trufflehog` |
| Container/IaC | — | — | — | — | `trivy image`, `hadolint`, `checkov` |
| SBOM | `cyclonedx-py` | `cyclonedx-npm` | `cyclonedx-gomod` | `cyclonedx-maven` | `syft` |

> Cursor, araçları **çalıştırır**, ham çıktıyı `docs/audit/artifacts/` altına kaydeder, **FP'leri eler** ve her bulguyu kendi kod okumasıyla doğrular (R3, R13).

---

## 6. Faz 2 — Tarama Motoru Mantık ve Mimari Denetimi

**Mod:** SALT-OKUNUR (+ test çalıştırma) · **Çıktı:** `02-engine-logic-report.md`
**Temel soru:** Motor, "bir şey buldum" demeden önce gerçekten **doğru soruyu** soruyor mu?

### 6.1 Kapsam sınırları ve güvenlik rayları (L-01…)

| ID | Kontrol |
|---|---|
| L-01 | Scope kuralları **her isteğin** gönderilmesinden hemen önce merkezi bir noktada uygulanıyor mu? (modül/crawler/headless tarayıcı/OOB hepsi aynı kapıdan geçiyor mu?) |
| L-02 | Headless tarayıcının **alt istekleri** (XHR, görüntü, iframe, WebSocket) de scope'a tabi mi? |
| L-03 | "Güvenli mod / tam mod" ayrımı net mi? Yıkıcı olabilecek istekler (DELETE, ödeme, e-posta gönderme, hesap silme, logout) varsayılanda engelli mi? |
| L-04 | İstek bütçesi (toplam istek, host başına RPS, derinlik, süre) zorlanıyor mu? |
| L-05 | Durdur/duraklat komutu havuzdaki uçuştaki istekleri ve headless sayfaları gerçekten sonlandırıyor mu? |

### 6.2 Crawler / keşif (C-01…)

| ID | Kontrol |
|---|---|
| C-01 | **URL normalizasyonu ve tekilleştirme:** parametre sırası, fragment, sondaki `/`, büyük/küçük harf, yüzde-kodlama, izleme parametreleri |
| C-02 | **Durum patlaması koruması:** takvim, sayfalama, sonsuz kaydırma, oturum ID'li URL'ler, sonsuz redirect |
| C-03 | **Form işleme:** method, `enctype` (urlencoded/multipart), gizli alanlar, CSRF token'ları, select/radio/checkbox varsayılanları, zorunlu alanlar, JS ile doğrulanan formlar, dosya girdileri |
| C-04 | **JS render / SPA:** hash ve History API rotaları, tıklama/hover tetikleme, **XHR/fetch yakalama ile API uç noktası keşfi**, iframe, Shadow DOM, lazy-load, service worker |
| C-05 | **Statik JS analizi:** bundle'lardan endpoint çıkarımı, source map, gömülü sırlar |
| C-06 | **Girdi kaynakları:** sitemap, robots, `security.txt`, **OpenAPI/Swagger, GraphQL introspection, WSDL, Postman, HAR içe aktarma** |
| C-07 | **Parametre keşfi:** query, form body, **JSON (iç içe)**, XML, multipart, header, cookie, path segmentleri (`/users/123`), GraphQL değişkenleri |
| C-08 | **Soft-404 / catch-all tespiti:** her zaman 200 dönen sayfalar için baseline parmak izi |
| C-09 | **Kimlikli tarama güvenliği:** logout/silme bağlantılarından kaçınma, oturum canlı tutma |
| C-10 | **Teknoloji parmak izi** (sunucu, framework, CMS, JS kütüphaneleri) → modül seçimi akıllı mı? |
| C-11 | **Coverage metrikleri:** keşfedilen/test edilen URL, parametre, form, API uç noktası sayıları raporlanıyor mu? |
| C-12 | Content-Type/charset/sıkıştırma/chunked/kısmi yanıt işleme |

### 6.3 Kimlik doğrulama ve oturum (A-01…)

| ID | Kontrol |
|---|---|
| A-01 | **Çoklu bağlam:** anonim, kullanıcı A, kullanıcı B, admin — yetkilendirme testleri için ≥2 bağlam eşzamanlı yönetilebiliyor mu? |
| A-02 | Login yöntemleri: form, JSON API, Basic/Bearer/API key, OAuth/OIDC, SAML, MFA/TOTP, **headless kayıt-tekrar (record/replay)** |
| A-03 | **Oturum canlılık algılama** (logged-in/out göstergeleri), otomatik yeniden giriş, token yenileme |
| A-04 | Anti-CSRF / dinamik nonce / istek-başı token yönetimi |
| A-05 | **Cookie jar izolasyonu** (bağlam ve hedef bazında); credential'lar yalnızca ilgili host'a gidiyor mu? |
| A-06 | Oturum kaybı sırasında üretilen **yanlış bulgular** (login sayfasına redirect → "zafiyet") engelleniyor mu? |

### 6.4 İstek motoru (H-01…)

| ID | Kontrol |
|---|---|
| H-01 | HTTP/1.1 ve HTTP/2 desteği; **ham (raw) istek kontrolü** (header sırası/büyük-küçük harf korunumu, çift header, kodlama varyantları, `Transfer-Encoding`) — kütüphaneler isteği "düzeltir"; smuggling gibi testler için ham soket gerekir |
| H-02 | TLS seçenekleri (SNI, istemci sertifikası, cipher/protokol probları), proxy, bağlantı yeniden kullanımı |
| H-03 | Timeout/retry/**jitter'lı backoff**, 429/503/ban algılama, **uyarlanabilir eşzamanlılık**, WAF algılama |
| H-04 | **İdempotensi farkındalığı:** non-idempotent isteklerin körlemesine tekrarlanmaması |
| H-05 | Yanıt boyut sınırı; **kırpılmış yanıtların kanıtta işaretlenmesi** |
| H-06 | Zaman ölçümü: monotonic saat, ağ gürültüsü modellemesi |
| H-07 | İstek iptali, graceful shutdown, bağlantı sızıntısı |

### 6.5 Tespit motoru — en kritik bölüm (D-01…)

| ID | Kontrol | Neden önemli |
|---|---|---|
| D-01 | **Oracle tasarımı:** her modülde *tetikleyici → gözlem → karar* ayrık mı? **Tek sinyalle onay yok** (500 hatası ≠ SQLi; yansıma ≠ çalışan XSS) | FP'nin birincil kaynağı |
| D-02 | **Baseline:** parametre başına N normal istek; dinamik içerik maskeleme (zaman damgası, nonce, CSRF, reklam); varyans modeli; kararlı/kararsız sayfa ayrımı | Boolean/diff tabanlı tespitin temeli |
| D-03 | **Negatif kontrol:** benzer ama zararsız girdiyle farkın *yok olduğu* doğrulanıyor mu? (true / false / **true-kontrol** üçlüsü) | Rastgele farkları eler |
| D-04 | **Zaman tabanlı tespit:** ≥3 tekrar, **farklı gecikme değerlerinde doğrusal ilişki**, baseline jitter istatistiği, gürültü payı | Ağ gecikmesi FP'si |
| D-05 | **OOB (out-of-band):** istek başına benzersiz korelasyon ID'si, callback↔istek↔parametre↔payload eşleme, geç callback penceresi, kendi sunucu, erişilebilirlik ön testi | Kör (blind) zafiyetler |
| D-06 | **Yansıma bağlam analizi:** HTML gövde, tırnaklı/tırnaksız attribute, JS string, URL, CSS, yorum, SVG/MathML, JSON-in-HTML; encoding/sanitizasyon tespiti | XSS FP/FN dengesi |
| D-07 | **Yürütme kanıtı (XSS):** headless tarayıcıda dialog/DOM probe/MutationObserver; CSP etkisi (yansıyor ama CSP engelliyor → önem ayarı) | "Yansıdı" ≠ "çalıştı" |
| D-08 | **Hata tabanlı tespit:** DB/framework hata imza veritabanı doğruluğu; dokümantasyon sayfasında geçen hata metinleri FP'si | |
| D-09 | **WAF/blok sayfası ayrımı:** engelleme sayfası, CAPTCHA, rate-limit yanıtı zafiyet sinyali olarak yorumlanmıyor | FP'nin ikinci büyük kaynağı |
| D-10 | **Payload yönetimi:** bağlam-farkındalıklı, encoding varyantları, **zararsız canary** işaretleyiciler, kalıcı zarar riski (stored/yazma uçları), **temizlik (cleanup)** | Hedefe zarar vermeme |
| D-11 | **Çok adımlı/durumlu zafiyetler:** ikinci-derece (second-order) enjeksiyon, stored XSS (enjeksiyon sayfası ≠ render sayfası), korelasyon motoru | Derinlik farkı |
| D-12 | **Banner/sürüm → CVE eşleme:** backport'lar (Debian/RHEL) için yanlış pozitif; yalnızca banner'a dayanan bulgular `Informational/Possible` mi? | |
| D-13 | **Güven skoru (confidence):** algoritma şeffaf mı (hangi sinyal kaç puan)? Lab verisiyle kalibre mi? Önem ile **karıştırılmıyor** mu? | |
| D-14 | **Dedup/korelasyon:** aynı kök neden farklı parametrelerde gruplanıyor mu? Aynı endpoint farklı method? | Gürültü azaltma |
| D-15 | **Pasif analiz kuralları:** header/cookie/TLS/JS kütüphane kuralları regex kesinliği | |
| D-16 | **Modül başına karar mantığının birim testi:** her dedektör için en az 1 TP, 1 TN, 1 "tuzak" (FP-bait) fixture | |

### 6.6 Modül yaşam döngüsü ve eklenti mimarisi (M-01…)

| ID | Kontrol |
|---|---|
| M-01 | Modül sözleşmesi (girdi/çıktı/cleanup/timeout) tanımlı ve zorunlu mu? |
| M-02 | Bir modülün çökmesi/takılması taramayı etkilemiyor mu (izolasyon)? |
| M-03 | Modül bazında aç/kapa, sürüm, istatistik (istek sayısı, bulgu, FP geri bildirimi) |
| M-04 | Modül sürümü ve payload seti sürümü **her bulguya** yazılıyor mu? (tekrarlanabilirlik) |

### 6.7 Kenar durumlar (E-01…)

Non-UTF8 charset · gzip/br/deflate · devasa/binary yanıt · yarım kalan/chunked yanıt · bağlantı reseti · TLS/DNS hatası · redirect döngüsü · CAPTCHA · **honeypot/tarpit** · wildcard DNS · büyük/küçük harf duyarlı yol farkları · çok uzun URL · Unicode normalizasyonu. Her biri için "motor ne yapıyor?" **test veya kanıtla** belirtilir.

### 6.8 Durum yönetimi (ST-01…)

| ID | Kontrol |
|---|---|
| ST-01 | Tarama yaşam döngüsü durum makinesi (`queued/running/paused/stopping/failed/completed/partial`) — geçersiz geçişler engelli mi? |
| ST-02 | Checkpoint/devam etme (resume), çökme sonrası kurtarma, idempotent işler |
| ST-03 | DB işlemleri (transaction), eşzamanlı yazmalarda tutarlılık |
| ST-04 | `partial` sonuçların GUI/raporda **açıkça** belirtilmesi ("bu tarama eksik tamamlandı") |

---

## 7. Faz 3 — Zafiyet Kapsam (Coverage) Denetimi

**Mod:** SALT-OKUNUR · **Çıktı:** `03-coverage-matrix.md`
**Hedef:** Aracın "gerçekten derin" olup olmadığını, standart sınıflandırmalara karşı **kanıta dayalı** ölçmek.

**Eşleme referansları:** OWASP Top 10 (2021 ve güncel 2025 sürümü — farkları eşle) · OWASP API Security Top 10 (2023) · OWASP WSTG · OWASP ASVS (4.0.3 / 5.0) · CWE Top 25 · CAPEC.

**Durum göstergeleri:** ✅ Tam · 🟡 Kısmi · ❌ Yok · ⚠️ Var ama güvenilmez (FP/FN yüksek veya kanıtsız)

Cursor her satır için: **durum + kod konumu + test/fixture + benchmark sonucu (Faz 6'dan)** doldurur. "Derinlik beklentisi" **minimum** çıtadır.

### 7.A Enjeksiyon sınıfı

| ID | Sınıf | Minimum derinlik beklentisi | Zorunlu kanıt | Yaygın FP tuzağı |
|---|---|---|---|---|
| A1 | **SQLi** | Error / boolean / time / union / stacked / OOB / **second-order**; DB parmak izi (MySQL, PostgreSQL, MSSQL, Oracle, SQLite); query/body/JSON/header/cookie/path girdileri | Baseline ↔ true/false/kontrol farkı; hata imzası; zaman serisi | Dinamik içerik, WAF 403, genel 500 |
| A2 | **NoSQLi** | Operatör enjeksiyonu (JSON ve query-string biçimleri), kimlik doğrulama atlatma, sonuç sayısı farkı | Farklı sonuç kümesi + kontrol | Rastgele sıralama |
| A3 | **OS komut enjeksiyonu** | Zaman / OOB / zararsız marker çıktısı yansıması | Benzersiz marker veya OOB callback | Yavaş sunucu |
| A4 | **SSTI** | Motor parmak izi (Jinja2, Twig, Freemarker, Velocity, Thymeleaf, ERB, Smarty, Handlebars, Pug…); matematik-probe farkı | Hesaplanmış değer + motor ayrımı | İstemci-tarafı şablon (CSTI) ayrı sınıf |
| A5 | **XXE** | OOB / hata / zararsız dosya imzası; XML, SOAP, SVG/DOCX yükleme; JSON→XML content-type değişimi | OOB callback veya imza | XML kabul etmeyen uç |
| A6 | **Diğer enjeksiyonlar** | LDAP, XPath, CRLF/header, e-posta header, EL/OGNL/SpEL, JNDI-tipi, SSI, GraphQL arg enjeksiyonu | Sınıfa özgü gözlem + kontrol | Girdi sanitizasyonu yansıması |
| A7 | **Host header / header enjeksiyonu** | Host/X-Forwarded-* zehirlenmesi, parola sıfırlama bağlantısı, response splitting | Yansıyan/kullanılan değer kanıtı | CDN'in header'ı yeniden yazması |
| A8 | **Güvensiz deserialization** | Java/PHP/.NET/Python/Node imza tespiti (magic bytes, base64 serileştirilmiş nesne), güvenli OOB probları | İmza + güvenli tetik kanıtı | Rastgele base64 |

### 7.B XSS ve istemci tarafı

| ID | Sınıf | Minimum derinlik beklentisi | Zorunlu kanıt | FP tuzağı |
|---|---|---|---|---|
| B1 | **Reflected XSS** | Bağlam-farkındalıklı payload, encoding/filtre analizi | Headless'ta **yürütme kanıtı** + ekran görüntüsü/DOM | Yansıyor ama encode |
| B2 | **Stored XSS** | Çok adımlı: enjeksiyon → render sayfası korelasyonu; **temizlik** | Render sayfasında yürütme | Başka kullanıcının eski verisi |
| B3 | **DOM XSS** | Headless **taint takibi**: source (`location.*`, `document.referrer`, `postMessage`, storage, `window.name`) → sink (`innerHTML`, `document.write`, `eval`, `setTimeout(str)`, jQuery `html()`, `location` ataması…) | Source→sink izi + yürütme | Sanitize edilmiş sink |
| B4 | **CSTI** | Angular/Vue vb. istemci şablon enjeksiyonu | İstemcide değerlendirme kanıtı | Sunucu tarafı yansıma |
| B5 | **Prototype pollution** | İstemci ve sunucu tarafı | Gözlemlenen nesne özelliği değişimi | Kütüphane davranışı |
| B6 | **postMessage / DOM clobbering / client-side redirect / JSONP** | Origin kontrolü eksikliği, tehlikeli sink | Mesaj→sink izi | |
| B7 | **CSP analizi** | `unsafe-inline/eval`, joker, `base-uri`, script gadget'ları, report-only | Politika ayrıştırma + gerekçe | Gerçekte kullanılmayan direktifler |
| B8 | **Clickjacking** | `X-Frame-Options` / `frame-ancestors`; **yalnızca hassas eylem sayfalarında önem yükselt** | Header + iframe yükleme denemesi | Statik sayfalar |
| B9 | **CORS** | Yansıyan origin, `null`, credentials, regex atlatma | Preflight + gerçek istek kanıtı | Herkese açık veri |
| B10 | **SRI, mixed content, 3. parti script, source map, JS'te sır** | Sağlayıcıya özgü sır formatı + entropi + (mümkünse) güvenli doğrulama | Konum + sır türü | Test/örnek anahtarlar |

### 7.C Kimlik doğrulama, oturum, erişim kontrolü

| ID | Sınıf | Minimum derinlik beklentisi | Zorunlu kanıt | FP tuzağı |
|---|---|---|---|---|
| C1 | **IDOR/BOLA** | Sayısal/UUID/hash ID; **çok bağlamlı diferansiyel test** (A'nın kaynağına B erişebiliyor mu) | İki bağlamın istek/yanıt çifti | Gerçekten herkese açık kaynak |
| C2 | **BFLA / yetki yükseltme / forced browsing** | Düşük yetkiyle admin uçları; HTTP method override; yol normalizasyon atlatmaları; header tabanlı (`X-Original-URL` vb.) | Yetkisiz bağlamda başarılı yanıt | Login'e redirect'in "başarı" sanılması |
| C3 | **Mass assignment** | Ek alan enjeksiyonu ve etkisinin doğrulanması | Durum değişikliği kanıtı | Alanın yok sayılması |
| C4 | **Kimlik doğrulama zayıflıkları** | Varsayılan kimlik bilgisi, kullanıcı numaralandırma (yanıt/zaman farkı), kilitleme/brute-force koruması, parola sıfırlama (token tahmin edilebilirliği, yeniden kullanım, süre), MFA bypass/rate limit | Diferansiyel yanıt/zaman ölçümü | Genel hata mesajı |
| C5 | **Oturum yönetimi** | Cookie bayrakları (`Secure/HttpOnly/SameSite/__Host-`), fixation, logout sonrası geçersizleşme, **token entropi analizi (istatistiksel)**, URL'de oturum | Cookie özellikleri + oturum yaşam döngüsü testi | Oturum dışı cookie'ler |
| C6 | **JWT** | `alg:none`, zayıf HMAC sırrı (çevrimdışı sözlük), algoritma karışıklığı, `kid/jku/x5u/jwk` enjeksiyonu, `exp/nbf/aud/iss` doğrulaması, hassas veri | Sunucunun değiştirilmiş token'ı kabul ettiği kanıtı | İmza doğrulayan sunucu |
| C7 | **OAuth/OIDC/SAML** | `redirect_uri` doğrulaması, `state/nonce`, PKCE, implicit flow, referrer sızıntısı, SAML imza sarma | Akış kaydı + sonuç | |
| C8 | **CSRF** | Token varlığı/doğrulaması, SameSite'a güvenme, method değişimi, Origin/Referer doğrulaması, JSON CSRF; **durum değiştiren uçların tespiti** | Token'sız/yabancı-origin isteğin kabulü | Idempotent GET |
| C9 | **Rate limit / anti-otomasyon yokluğu** | Hassas uçlarda (login, OTP, reset) | İstek serisi + yanıt | Genel IP limiti |

### 7.D Sunucu tarafı ve altyapı

| ID | Sınıf | Minimum derinlik beklentisi | Zorunlu kanıt | FP tuzağı |
|---|---|---|---|---|
| D1 | **SSRF** | OOB, URL parametreleri, webhook, dosya içe aktarma, PDF üreticileri, header'lar (`Referer`, `X-Forwarded-Host`); **bulut metadata imzası**; kör (blind) | OOB callback + eşleşen korelasyon ID | Sunucunun kendi istek önbelleği |
| D2 | **Path traversal / LFI / RFI** | Encoding varyantları, OS farkları; zararsız bilinen dosya imzası | Dosya içeriği imzası | Genel hata sayfası |
| D3 | **Dosya yükleme** | Uzantı/MIME/içerik kontrolü, çift uzantı, polyglot (zararsız), yol tahmin edilebilirliği, SVG XSS, boyut limiti, zip-slip | Yüklenen dosyaya erişim kanıtı | Yükleme başarısı ≠ çalıştırılabilirlik |
| D4 | **Open redirect** | Parametre + header; auth akışlarında yüksek önem | `Location` canary domain'e | Dahili redirect |
| D5 | **HTTP request smuggling/desync** | CL.TE, TE.CL, TE.TE, H2.CL/H2.TE downgrade, CL.0, client-side desync; **ham soket**; **"tehlikeli" katman** (diğer kullanıcıları etkileyebilir) | Zamanlama/diferansiyel kanıt + güvenli tetik | Proxy zaman aşımı |
| D6 | **Cache poisoning / deception** | Unkeyed header, yol karışıklığı | İkinci istekte zehirli içerik | Cache yok |
| D7 | **Race condition** | Limit aşımı; HTTP/2 tek-paket tekniği (ileri seviye) | Birden fazla başarılı yanıt | Sunucu idempotent |
| D8 | **Bilgi sızıntısı** | `.git/.svn/.env`, yedek dosyalar, IDE dosyaları, stack trace, debug uçları (Spring Actuator, phpinfo, Django debug, Laravel Telescope/Ignition, Symfony profiler), dizin listeleme, source map, API dokümanı açığı, varsayılan sayfalar, admin panelleri, yorumlarda sır | İçerik imzası (sır değeri maskeli) | Soft-404 |
| D9 | **TLS / taşıma güvenliği** | Protokol/cipher, sertifika (zincir, host, süre), HSTS (max-age, includeSubDomains, preload), güvenli redirect, mixed content; header seti (`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/COEP/CORP, hassas sayfalarda `Cache-Control`) | Ham handshake/header çıktısı | CDN/edge farkı |
| D10 | **DNS / subdomain takeover / e-posta güvenliği** | Dangling CNAME, SPF/DKIM/DMARC | DNS kaydı + sağlayıcı imzası | |
| D11 | **Bilinen CVE / bileşen analizi** | Parmak izi → sürüm → CVE (NVD/OSV/**CISA KEV**/EPSS); güvenli doğrulama kontrolleri; **backport duyarlılığı** | Sürüm kanıtı + doğrulama yöntemi + güven seviyesi | Banner gizleme/backport |
| D12 | **CMS** | WordPress/Drupal/Joomla: eklenti/tema numaralandırma, xmlrpc, kullanıcı numaralandırma | Sürüm/eklenti kanıtı | |
| D13 | **HTTP metotları / WebDAV** | TRACE/PUT/DELETE/OPTIONS | Gerçek davranış kanıtı | OPTIONS'ın yalnızca "izin verilen" bildirmesi |
| D14 | **İş mantığı (yarı-otomatik)** | İş akışı adımı atlama, negatif/taşma değerleri, fiyat/miktar manipülasyonu, kupon yeniden kullanımı → **GUI'de rehberli test** (körlemesine otomasyon değil) | Adım kaydı + sonuç | |

### 7.E API ve modern yüzey

| ID | Sınıf | Minimum derinlik beklentisi | Zorunlu kanıt |
|---|---|---|---|
| E1 | **REST (OpenAPI güdümlü)** | Şema ihlali fuzzing, tip karışıklığı, BOLA, **aşırı veri ifşası** (yanıt alanı ↔ şema/PII), **envanter** (eski `/v1` sürümler), kaynak tüketimi (sayfalama limiti), SSRF | İstek/yanıt + şema referansı |
| E2 | **GraphQL** | Introspection, alan önerisi sızıntısı, **derinlik/karmaşıklık/alias/batching limitleri**, arg enjeksiyonu, alan/resolver bazında yetkilendirme, GET üzerinden CSRF, subscription | Sorgu + yanıt |
| E3 | **WebSocket** | Origin kontrolü (CSWSH), kimlik doğrulama, mesaj enjeksiyonu | Handshake + mesaj kaydı |
| E4 | **gRPC / SOAP** | Reflection açık mı, WSDL açığı, XXE | Servis tanımı çıktısı |
| E5 | **Gölge/zombi API'ler** | Dokümante edilmemiş uçlar | Keşif kaydı |
| E6 | **Web LLM özellikleri (opsiyonel/yol haritası)** | Prompt enjeksiyonu, güvensiz çıktı işleme | Girdi/çıktı kaydı |

### 7.F Coverage Gap Analizi (Cursor çıktısı)

`03-coverage-matrix.md` sonunda şunlar zorunlu:
1. **Özet tablo:** sınıf başına ✅/🟡/❌/⚠️ sayısı ve yüzdesi.
2. **Top-10 boşluk** (etki × olasılık ile sıralı) + önerilen uygulama sırası.
3. **"Var ama güvenilmez" (⚠️) listesi** — kanıt: hangi FP/FN senaryosu, hangi test eksik.
4. **Mimari engeller:** mevcut mimarinin desteklemediği sınıflar (örn. ham soket yoksa smuggling imkânsız; headless yoksa DOM XSS imkânsız).

---

## 8. Faz 4 — Kanıt, Log ve Güvenilirlik

**Mod:** SALT-OKUNUR (+ test çalıştırma) · **Çıktı:** `04-evidence-and-logging-report.md`
**İlke:** *Kanıtı olmayan bulgu, bulgu değildir.* Her bulgu, tarayıcıyı hiç bilmeyen bir uzmanın **tek başına** doğrulayabileceği kadar eksiksiz olmalıdır.

### 8.1 Üç katmanlı kayıt mimarisi

| Katman | İçerik | Gereksinim |
|---|---|---|
| **1. Tarama audit logu** | Giden **her** isteğin kaydı (zaman, hedef, method, URL, modül, amaç, scope kararı, yanıt kodu/boyut/süre) | Append-only, **hash zinciri** (her kayıt önceki kaydın hash'ini içerir), değiştirilemezlik doğrulanabilir, "scope dışı istek yok" kanıtı bu katmandan |
| **2. Motor/debug logu** | Yapılandırılmış JSON log; **korelasyon ID'leri:** `scan_id · job_id · module_id · request_id · finding_id` | Seviyeler (DEBUG/INFO/WARN/ERROR), UTC zaman, rotasyon, **hassas veri maskeleme**, log injection koruması |
| **3. Kanıt deposu (evidence store)** | Bulguya bağlı ham istek/yanıt, baseline, diff, oracle gözlemleri, ekran görüntüsü, OOB callback kayıtları | İçerik adresli (SHA-256), manifest'li, dışa aktarılabilir paket |

### 8.2 Kanıt tamlık kontrol listesi (her bulgu için)

| # | Alan | Zorunlu mu? |
|---|---|---|
| 1 | Benzersiz `finding_id`, `scan_id`, `module_id` + **modül sürümü** + **payload seti sürümü** | ✅ |
| 2 | Hedef: tam URL, method, etkilenen **parametre/konum** (query/body/header/cookie/path) | ✅ |
| 3 | **Ham istek** (tam; hassas değerler maskeli *görünüm* ile, ham hali şifreli/korumalı depoda) | ✅ |
| 4 | **Ham yanıt** (status, header, gövde; kırpıldıysa **işaretli**) | ✅ |
| 5 | **Baseline** istek/yanıt(lar)ı (N adet) + varyans özeti | ✅ (diff/zaman tabanlı için) |
| 6 | **Kontrol (negatif/pozitif) istekleri** ve sonuçları | ✅ |
| 7 | **Oracle kararı:** hangi sinyaller gözlemlendi, her birinin ağırlığı, eşikler | ✅ |
| 8 | **Neden-bulundu açıklaması** (insan okunur gerekçe zinciri) | ✅ |
| 9 | Zaman ölçümleri (ham seri, istatistik) — zaman tabanlı için | ✅ |
| 10 | OOB: korelasyon ID, callback zamanı, kaynak IP, protokol | ✅ (OOB için) |
| 11 | Yürütme kanıtı: ekran görüntüsü/DOM anlık görüntü/dialog logu — XSS için | ✅ (XSS için) |
| 12 | **Yeniden üretim:** `curl` komutu **ve** ham HTTP; adım adım | ✅ |
| 13 | Güven skoru + **durum** (`Confirmed/Likely/Possible…`) + doğrulama yöntemi sayısı | ✅ |
| 14 | Önem (CVSS vektörü + gerekçe) ve CWE/OWASP eşlemesi | ✅ |
| 15 | Tarama bağlamı: scanner sürümü, konfig anlık görüntüsü, kimlik bağlamı (rol), zaman, tarama profili | ✅ |
| 16 | Kanıt bütünlük hash'i (SHA-256) + manifest | ✅ |
| 17 | Çözüm önerisi + referanslar | ✅ |

> **Kural:** `Confirmed` durumuna geçmek için en az **iki bağımsız** sinyal/yöntem + başarılı replay gerekir. Aksi halde `Likely` veya `Possible`.

### 8.3 Doğrulama (verification) hattı

```
Tespit (aday)  →  Otomatik tekrar (N kez)  →  Bağımsız ikinci yöntem  →  Replay  →  Confirmed
      │                    │                          │                    │
   Possible            kararsızsa                 tek yöntemse         farklıysa
                       Possible                     Likely             Likely/Possible'a düşür
```

Denetim sorusu: Bu hat kodda **gerçekten** var mı, yoksa "tespit = onay" mı? Her dedektör için **doğrulama aşaması** ve **düşürme (downgrade) kuralları** ayrı ayrı belgelenmeli.

### 8.4 Replay ve tekrarlanabilirlik

| ID | Kontrol |
|---|---|
| E-01 | Bulgudan tek tıkla **"Yeniden test et"**: aynı istek(ler) tekrar gönderilir, sonuç eski kanıtla **karşılaştırılır** |
| E-02 | Replay, bağlam (cookie/token/rol) gereksinimini ve oturum süresi dolmasını yönetiyor mu? |
| E-03 | Aynı taramayı 5 kez çalıştır → bulgu **kararlılığı** (aynı hedefte aynı Confirmed seti) |
| E-04 | Kanıt paketi dışa aktarılıp **başka makinede** doğrulanabiliyor mu? |
| E-05 | Her bulguda scanner + modül + payload sürümü ve konfig anlık görüntüsü mevcut mu? |

### 8.5 Bütünlük ve gizlilik

| ID | Kontrol |
|---|---|
| E-06 | Kanıt dosyalarının SHA-256 hash'i ve manifest'i; (opsiyonel) HMAC/imza |
| E-07 | Audit log hash zinciri doğrulama aracı (`verify-audit-log`) var mı? |
| E-08 | **Maskeleme politikası:** token, parola, kredi kartı/TCKN gibi PII — log, GUI, rapor, HAR dışa aktarımda tutarlı mı? "Maskesiz görüntüle" yetkisi ayrı ve loglu mu? |
| E-09 | Saklama süresi, silme (kanıt silinirse bulguya ne olur?), yedekleme |
| E-10 | Aşırı büyük kanıt (MB+): kırpma stratejisi **kanıtın anlamını bozmuyor** mu? |

### 8.6 Önem ve risk puanlaması

| ID | Kontrol |
|---|---|
| E-11 | **CVSS v3.1 ve/veya v4.0 vektörü** her bulguda; gerekçe (kimlik doğrulama gerekli mi, kullanıcı etkileşimi, etki) |
| E-12 | **Önem ≠ Güven:** iki ayrı eksen; GUI/raporda ayrı gösteriliyor mu? |
| E-13 | Modül→varsayılan önem eşlemesi tutarlı mı? Aynı bulgu türü farklı yerlerde farklı önem mi alıyor? |
| E-14 | Bağlamsal ayarlama (CSP engelliyor, kimlik doğrulama gerekli, hassas veri) — şeffaf mı? |
| E-15 | CVE bulgularında **EPSS/CISA KEV** zenginleştirmesi ve kaynağın tarih damgası |

### 8.7 False positive yönetimi

| ID | Kontrol |
|---|---|
| E-16 | FP işaretleme **zorunlu gerekçe** ister mi? Kapsam: bulgu / endpoint / modül / proje |
| E-17 | Bastırma (suppression) kuralları görünür, süreli ve denetlenebilir mi? |
| E-18 | **FP geri bildirimi → fixture'a dönüşüm** süreci (Faz 6.6) var mı? |

### 8.8 Kanıt ve log test senaryoları

| ID | Senaryo | Beklenen |
|---|---|---|
| ET-01 | Bir bulgunun kanıt dosyası silinir | Bulgu "kanıt eksik" işaretlenir; `Confirmed` düşer |
| ET-02 | Yanıt 50 MB | Kırpma işaretli, kanıt anlamlı kalır, UI donmaz |
| ET-03 | Aynı bulgu 3 kez replay | Aynı karar veya açıklanmış sapma |
| ET-04 | Loglarda sır taraması | Hiçbir token/parola yok |
| ET-05 | Audit log'dan scope dışı istek sorgusu | Sıfır sonuç **ve** zincir doğrulaması geçer |
| ET-06 | Audit log kaydı elle değiştirilir | Doğrulama aracı bozulmayı yakalar |
| ET-07 | Hedef yanıtında CRLF/kontrol karakteri | Log satırı bölünmez |
| ET-08 | Tarama ortasında oturum sona erer | Sonraki istekler "oturumsuz" etiketlenir, yanlış bulgu üretilmez |
| ET-09 | Kanıt paketi başka makinede açılır | Hash'ler tutar, replay çalışır |

---

## 9. Faz 5 — GUI / UX Denetimi

**Mod:** SALT-OKUNUR (+ Playwright ile çalıştırma) · **Çıktı:** `05-gui-ux-report.md`
**Bu fazın ağırlığı en yüksektir (puan kartında %16).**

### 9.1 Tasarım ilkesi: *Kolay başlangıç, istenince derinlik*

| İlke | Açıklama | Denetim sorusu |
|---|---|---|
| **Aşamalı ifşa (progressive disclosure)** | 3 katman: **Özet → Detay → Ham kanıt**. Kullanıcı her katmana en fazla 1–2 tıkla ulaşır | Bulgu listesinden ham isteğe kaç tıkla gidiliyor? |
| **Basit / Gelişmiş mod** | Basit: sihirbaz + güvenli varsayılanlar. Gelişmiş: tüm motor ayarları | Basit modda sıfır yapılandırmayla anlamlı tarama başlatılabiliyor mu? |
| **"Neden?" her yerde** | Her bulgu, her atlanan test, her uyarı için gerekçe | "Neden bu bulundu / neden test edilmedi?" cevaplanabiliyor mu? |
| **Şeffaflık** | Ne test edildi, ne edilmedi, hangi istek gönderildi görünür | Coverage ekranı var mı? |
| **Geri alınabilirlik/güvenlik** | Yıkıcı/aktif işlemlerde onay, durdur/duraklat/devam | Yanlışlıkla tehlikeli tarama başlatılabilir mi? |

### 9.2 Personalar ve görev senaryoları

**Personalar:** (P1) Pentester/güvenlik mühendisi — derinlik ve kontrol ister · (P2) Geliştirici — düzeltme rehberi ve hızlı retest ister · (P3) Yönetici/denetçi — özet, trend ve rapor ister.

| ID | Görev | Başarı kriteri | Ölçüm |
|---|---|---|---|
| G-01 | Yeni tarama başlat (hedef + güvenli varsayılan) | ≤ 3 adım, ≤ 60 sn | Adım/süre |
| G-02 | Scope'u tanımla (dahil/hariç), kontrol et | Dışarıda kalan URL örnekleri önizleniyor | Hata oranı |
| G-03 | Kimlik doğrulama bağlamı ekle (form login + 2. kullanıcı) | Test-login butonu sonucu gösterir | Başarı |
| G-04 | Canlı taramayı izle, duraklat, devam ettir, durdur | Durum net, eylem anında yansır | Gecikme |
| G-05 | En kritik bulguyu bul (filtre/sırala) | ≤ 2 tıklama | Tıklama |
| G-06 | Bir bulgunun **neden** bulunduğunu anla | Gerekçe zinciri tek ekranda | Süre |
| G-07 | Ham isteği/yanıtı incele, payload'ı vurgulat | Syntax highlight + arama + vurgu | Başarı |
| G-08 | Baseline ↔ test **diff**'ini gör | Yan yana diff | Başarı |
| G-09 | İsteği düzenleyip yeniden gönder (Repeater) | Sonuç anında, kaydedilebilir | Başarı |
| G-10 | Bulguyu **tek başına yeniden test et** | Eski kanıtla karşılaştırma | Süre |
| G-11 | Bulguyu FP işaretle (gerekçeyle) ve benzer bulguları bastır | Kapsam seçimi net | Başarı |
| G-12 | İki taramayı karşılaştır (yeni/düzelen/tekrarlayan) | Net kategoriler | Başarı |
| G-13 | Rapor üret (yönetici özeti + teknik) ve farklı formatta indir | HTML/PDF/JSON/SARIF/CSV | Başarı |
| G-14 | `curl` olarak kopyala ve terminalde çalıştır | **Doğru kaçışlı** komut | Doğruluk |
| G-15 | Saldırı yüzeyini (endpoint/parametre/teknoloji) incele ve dışa aktar | Aranabilir tablo + CSV | Başarı |
| G-16 | "Neler test edilmedi?" sorusunu yanıtla | Coverage ekranı | Başarı |
| G-17 | Hatalı istekleri/WAF bloklarını/timeout'ları gör | Hata paneli | Başarı |
| G-18 | Taramayı zamanla / CI'dan tetikle | UI + API/CLI | Başarı |
| G-19 | Kayıtlı bir görünümü/filtreyi tekrar aç | Kalıcı | Başarı |
| G-20 | Klavye ile tüm akışı tamamla | Tuzağa düşme yok | Başarı |

### 9.3 Ekran envanteri ve beklenen yetenekler

| Ekran | Beklenen yetenekler |
|---|---|
| **Dashboard** | Son taramalar, açık bulgu trendi, önem dağılımı, uyarılar (başarısız/kısmi tarama), hızlı başlat |
| **Yeni tarama sihirbazı** | Hedef → Scope (önizlemeli) → Kimlik bağlamları → Profil (Hızlı/Dengeli/Derin/Özel) → Zamanlama → **Yetki onayı** → Özet/Başlat; yanında **Gelişmiş panel** |
| **Canlı izleme** | İlerleme (aşama bazlı), istek/sn, hata sayacı, canlı bulgu akışı, **filtrelenebilir canlı log**, duraklat/devam/durdur, kaynak kullanımı |
| **Saldırı yüzeyi** | Site ağacı, endpoint/parametre/form/API tabloları, teknoloji parmak izi, kimlikli/anonim görünüm farkı |
| **Bulgu listesi** | Arama, çoklu filtre (önem/güven/durum/CWE/modül/endpoint/etiket), gruplama (kök neden), sıralama, **kayıtlı görünümler**, toplu işlem, sanallaştırılmış tablo |
| **Bulgu detayı** | Sekmeler: **Özet · Neden bulundu · İstek · Yanıt · Baseline/Diff · Kanıt (ekran görüntüsü/OOB/zaman) · Yeniden üret · Çözüm · Geçmiş/Notlar** |
| **Kanıt görüntüleyici** | Raw/Pretty/Hex/Güvenli-render; arama; payload ve kanıt satırı vurgusu; kopyala/indir; kırpılma uyarısı |
| **Repeater** | İsteği düzenle/gönder, geçmiş, bulguya geri kaydet |
| **Tarama karşılaştırma** | Yeni / Düzelen / Tekrarlayan / Regresyon |
| **Coverage** | Test edilen/edilmeyen yüzey, modül matrisi, atlama nedenleri, kısmi tarama uyarısı |
| **Yetkilendirme matrisi** | Rol × endpoint ızgarası (erişim kontrolü bulgularını görselleştirir) |
| **Raporlar** | Şablonlar, yönetici özeti, teknik detay, metodoloji/sınırlamalar, imza/hash |
| **Ayarlar** | Profiller, modüller, payload setleri, OOB sunucusu durumu, proxy, entegrasyonlar, kullanıcılar/roller |
| **Aktivite/Audit** | Kim/ne zaman/ne yaptı; scope kararları |
| **Yardım/Bilgi tabanı** | Her zafiyet için kart, bağlamsal yardım ("Daha fazla bilgi") |

### 9.4 Detay takibi için ek özellik kataloğu (öncelikli)

**Must (olmazsa olmaz)**

| # | Özellik | Neden |
|---|---|---|
| F-01 | İstek/yanıt görüntüleyici (Raw/Pretty/Hex/Render-safe, arama, vurgu) | Doğrulamanın temeli |
| F-02 | **Baseline ↔ test diff** görünümü | Boolean/diff tabanlı bulguların anlaşılması |
| F-03 | **"Neden bulundu?" gerekçe zinciri** + güven skoru ayrıştırması (hangi sinyal kaç puan) | Güven |
| F-04 | **Tek bulgu retest** + önceki kanıtla karşılaştırma | Düzeltme doğrulama |
| F-05 | **Repeater** (düzenle/gönder) | Manuel derinleşme |
| F-06 | `curl` / ham HTTP / **HAR** kopyala-indir | Taşınabilirlik |
| F-07 | **Durum iş akışı** (Open/Confirmed/FP/Accepted/Fixed/Retest) + not + etiket + atama | Triage |
| F-08 | Güçlü **filtre + kayıtlı görünüm + toplu işlem** | Ölçek |
| F-09 | **Canlı log akışı** (filtreli: seviye/modül/istek ID'si) | İzlenebilirlik |
| F-10 | **Tarama zaman çizelgesi** (hangi aşama ne zaman/ne kadar) | Teşhis |
| F-11 | **Coverage ekranı** ("test edilenler/edilmeyenler + neden") | Şeffaflık |
| F-12 | **Hata paneli** (başarısız istekler, WAF blokları, timeout, rate limit) | Güvenilirlik |
| F-13 | **Tarama karşılaştırma** (yeni/düzelen/regresyon) | Trend |
| F-14 | Çoklu rapor formatı (HTML, PDF, JSON, **SARIF**, CSV, Markdown) | Entegrasyon |

**Should (güçlü öneri)**

| # | Özellik |
|---|---|
| F-15 | Site haritası/ağaç + **saldırı yüzeyi envanteri** (CSV dışa aktarım) |
| F-16 | **Yetkilendirme matrisi** (rol × endpoint) |
| F-17 | Modül bazında istatistik ("kaç test denendi, kaç istek, kaç bulgu") ve **payload şeffaflığı** |
| F-18 | Bulgu **kök neden gruplama** (aynı kaynaktan N parametre → 1 grup) |
| F-19 | Komut paleti (`Ctrl/Cmd+K`) + klavye kısayolları + kısayol yardımı |
| F-20 | Bildirimler (webhook/Slack/e-posta) ve **zamanlanmış taramalar** |
| F-21 | CI/CD entegrasyonu: CLI + API + `--fail-on` eşikleri + SARIF çıktı |
| F-22 | Tarama **profilleri/şablonları** + dışa/içe aktarım |
| F-23 | OOB sunucusu **durum göstergesi** (erişilebilir mi?) |
| F-24 | TR/EN **çok dil**, karanlık mod, yoğunluk (compact/comfortable) ayarı |

**Could (fark yaratan)**

| # | Özellik |
|---|---|
| F-25 | Saldırı zinciri görselleştirme |
| F-26 | Ticket entegrasyonu (Jira/GitHub Issues) |
| F-27 | Risk ısı haritası, zaman içinde trend |
| F-28 | **İş mantığı için rehberli test** akışı (adım kaydı) |
| F-29 | AI destekli açıklama/özet — **mutlaka "AI üretimi" etiketli, kanıtın yerine geçmez** |
| F-30 | Kanıt paketi paylaşımı (salt-okunur bağlantı/paket) |

**Kapalı döngü özellikleri (F-31…F-36):** düzeltme önerisi/yama taslağı, otomatik hedefli retest, üçlü retest sonucu (`Inconclusive` asla Fixed değildir), pozitif kontrol + bypass varyantları, önce/sonra kanıt, regresyon izleme → ayrıntı: [Bölüm 17.15](#17-kapalı-döngü-düzeltme-ve-doğrulama). Bunlar **Must** önceliğindedir.

### 9.5 Nielsen 10 sezgisel kural — denetim rehberi

| # | Kural | Denetlenecek |
|---|---|---|
| 1 | Sistem durumunun görünürlüğü | Tarama aşaması, kuyruk, yükleniyor, kısmi sonuç, OOB durumu |
| 2 | Gerçek dünyayla eşleşme | Dil/terminoloji (TR), jargon açıklamaları, ikonlar |
| 3 | Kullanıcı kontrolü/özgürlüğü | Duraklat/iptal/geri al, vazgeç, çıkış yolları |
| 4 | Tutarlılık/standartlar | Aynı eylem aynı yerde/aynı isimle; önem renkleri tüm ekranlarda aynı |
| 5 | Hata önleme | Scope önizleme, tehlikeli mod onayı, kimlik doğrulama testi |
| 6 | Hatırlama yerine tanıma | Son kullanılanlar, kayıtlı görünümler, otomatik tamamlama |
| 7 | Esneklik/verimlilik | Kısayollar, toplu işlem, profiller, gelişmiş mod |
| 8 | Estetik/minimalist | Gürültü, yoğunluk, görsel hiyerarşi, aşırı rozet/renk |
| 9 | Hata tanıma/kurtarma | Eyleme dönük hata mesajları ("ne oldu, neden, ne yapmalı") |
| 10 | Yardım/dokümantasyon | Bağlamsal yardım, bilgi tabanı bağlantıları |

### 9.6 Bileşen düzeyi kontroller

- **Tablolar:** sanallaştırma, sabit başlık, sütun yapılandırma, kalıcı sıralama/filtre, boş durum, çok satırlı seçim, kopyala.
- **Grafikler:** renk körü güvenli palet, **yalnız renge dayanmayan** önem göstergesi (ikon/metin), erişilebilir alternatif (tablo).
- **Formlar:** satır içi doğrulama, akıllı varsayılanlar, yardım metni, bellek (son girilenler), gelişmiş alanlar katlanır.
- **Durumlar:** yükleniyor (iskelet), boş (yönlendirici), hata (eyleme dönük), kısmi, çevrimdışı/bağlantı koptu.
- **Uzun işlemler:** ilerleme + iptal + arka planda devam; sayfa yenilenince durum korunur.
- **Yıkıcı eylemler:** onay + etki özeti; geri alma/undo mümkünse.
- **Mikro-metin:** kısa, eyleme dönük, tutarlı; TR/EN eşdeğer.

### 9.7 Erişilebilirlik (WCAG 2.2 AA)

Klavye ile tam kullanım · görünür odak · kontrast (4.5:1 / 3:1) · ARIA rolleri/etiketleri · ekran okuyucu uyumu (canlı bölgeler: tarama durumu) · `prefers-reduced-motion` · %200 yakınlaştırmada yeniden akış · hedef boyutu (≥24×24 px) · sürükle-bırak için alternatif.

### 9.8 GUI performansı

| ID | Kontrol | Hedef |
|---|---|---|
| UP-01 | İlk anlamlı render | < 2 sn (yerel) |
| UP-02 | **100.000 bulgu** listesinde filtre/sıralama etkileşimi | p95 < 200 ms |
| UP-03 | **1.000.000 satır log** görüntüleme (sanal kaydırma + sunucu taraflı arama) | Donma yok |
| UP-04 | Canlı akış (WebSocket/SSE) **backpressure**; sekme arka plandayken davranış | Bellek sızıntısı yok |
| UP-05 | Uzun oturumda (8 saat) bellek artışı | Sınırlı |

### 9.9 GUI güvenliği (S-02 ile çapraz)

- Ham yanıt render'ı: **`sandbox` özellikli iframe (script yok)** veya salt metin; `innerHTML` ile ham içerik **yasak**.
- GUI'nin kendi **CSP**'si (`script-src` sıkı, `frame-ancestors`), `Content-Disposition` ile indirmeler, MIME sniffing kapalı.
- **"curl olarak kopyala" kaçışı:** hedef kaynaklı değerler (header, gövde) kabuk enjeksiyonuna yol açmayacak şekilde kaçışlanıyor mu? *(kullanıcı terminale yapıştırır → tarayıcı kullanıcısına saldırı yüzeyi)*
- Panoya kopyalama, dosya indirme adları (hedef kaynaklı dosya adı → path/enjeksiyon).

### 9.10 Otomatik GUI test planı

| Araç | Amaç |
|---|---|
| **Playwright** | Altın yol E2E (G-01…G-20), ekran görüntüleri, çoklu tarayıcı |
| **axe-core / pa11y** | Erişilebilirlik otomatik taraması |
| **Lighthouse** | Performans/erişilebilirlik/en iyi uygulama |
| **Görsel regresyon** (Playwright snapshot / Percy / Chromatic) | Beklenmeyen arayüz değişikliği |
| **Canary hedef E2E** | Hedef kaynaklı zararsız HTML/JS işaretleyicileri → GUI'de çalışmadığını doğrula |
| **Büyük veri fixture'ı** | 100k bulgu / 1M log satırı ile performans |

### 9.11 İnsan kullanılabilirlik testi (Cursor hazırlar, insan yürütür)

5 katılımcı (P1/P2/P3 karışık) · think-aloud · G-01…G-20'den 8–10 görev · ölçümler: görev başarı oranı, süre, hata sayısı, **SUS** anketi · bulgular `05-gui-ux-report.md` Ek bölümüne işlenir. Cursor: test betiği, görev kartları, anket, sonuç tablosu şablonunu üretir.

### 9.12 GUI rapor formatı (zorunlu)

Her GUI bulgusu için: **Ekran · Sorun · İlgili heuristic/WCAG maddesi · Etkilenen persona · Önem (P0–P3) · Ekran görüntüsü yolu · Öneri (+ ASCII/Mermaid wireframe) · Kabul kriteri.**
Sonunda: **(1) Bilgi mimarisi önerisi, (2) eksik özellik listesi (F-01…F-30 durumu), (3) hızlı kazanımlar (1 günde yapılabilir), (4) yeniden tasarım gerektirenler.**

---

## 10. Faz 6 — Tespit Doğruluğu ve Benchmark

**Mod:** ÖLÇÜM · **Çıktı:** `06-detection-benchmark-report.md` + `benchmarks/` dizini
**Ön koşul:** Faz 1–2'deki P0/P1 bulgular düzeltilmiş olmalı.

### 10.1 İzole lab ortamı

- `docker-compose.lab.yml`: hedefler **yalnızca** iç Docker ağında; dışarıya çıkış kapalı (OOB için yerel kolektör).
- Her hedef için: sabit imaj sürümü (digest), **sıfırlanabilir durum** (volume reset script), sağlık kontrolü.
- Tarama başlamadan önce `scope = lab ağı` kuralı zorunlu; audit log kontrolü (ET-05) her koşu sonunda.

| Hedef | Odak | Not |
|---|---|---|
| **OWASP Juice Shop** | Modern SPA + REST: XSS, injection, kırık erişim kontrolü, JWT, güvensiz deserialization vb. | Çok sınıflı; SPA/headless yeteneğini ölçer |
| **DVWA** | Klasik PHP: SQLi, XSS, komut enjeksiyonu, dosya yükleme, CSRF, LFI | Güvenlik seviyeleri (low/med/high) ile filtre atlatma derinliği |
| **OWASP WebGoat / WebWolf** | Java: çok adımlı zafiyetler, JWT, XXE, deserialization | Eğitim akışları |
| **bWAPP / Mutillidae II** | Geniş klasik zafiyet yelpazesi | Kapsam genişliği |
| **OWASP Benchmark Project** | Java; binlerce test vakası, **otomatik TPR/FPR skorlaması** | Nesnel karşılaştırma |
| **WAVSEP** | Tarayıcı değerlendirme; **FP test vakaları** içerir | FP oranı ölçümü |
| **crAPI / VAmPI** | OWASP API Top 10 | BOLA, mass assignment, rate limit |
| **DVGA (Damn Vulnerable GraphQL)** | GraphQL özel zafiyetleri | E2 |
| **NodeGoat** | Node.js: NoSQLi, SSRF, deserialization | A2/A8 |
| **PortSwigger Web Security Academy** | Derin/ileri teknik laboratuvarlar | **Kullanım koşullarını kontrol et** (otomatik tarama izinleri); çoğu manuel doğrulama referansı olarak kullan |
| **Negatif/temiz hedefler** | Statik site, sıkı yapılandırılmış demo app, WAF arkasında hedef | **FP stres testi** |
| **Özel "scanner-trap" fixture uygulaması** | Aşağıda 10.3 | **FP/FN tuzakları** |

### 10.2 Ground truth şeması

Her hedef için `benchmarks/ground-truth/<hedef>.yaml` (örnek şema — Ek C):

```yaml
target: juice-shop
version: "<digest>"
vulnerabilities:
  - id: GT-001
    class: sqli
    cwe: CWE-89
    location: { method: GET, path: /rest/products/search, param: q, kind: query }
    auth_context: anonymous
    expected_status: confirmed
    notes: "error-based tespit edilebilir"
non_vulnerabilities:       # bilinçli negatifler (FP tuzakları)
  - id: GT-N-001
    class: xss
    location: { method: GET, path: /static/echo, param: msg }
    reason: "çıktı HTML-encode ediliyor"
```

### 10.3 "Scanner-trap" fixture uygulaması (öneri)

Kendi küçük uygulamanı yaz: **bilinen zafiyetler + bilinen tuzaklar**. Her tuzak bir dedektör mantık kusurunu ortaya çıkarır.

| Tuzak | Beklenen doğru davranış |
|---|---|
| Yansıyan ama **encode edilen** girdi | XSS **bulunmamalı** |
| Dokümantasyon sayfasında geçen DB hata metni | SQLi **bulunmamalı** |
| Rastgele dalgalanan yanıt süresi (jitter) | Zaman tabanlı SQLi **bulunmamalı** |
| WAF/engelleme sayfası (200 ve 403 varyantları) | Zafiyet sinyali **sayılmamalı** |
| Her yola 200 dönen **catch-all** / soft-404 | Dosya/dizin bilgi sızıntısı **bulunmamalı** |
| Oturum aniden sona erer (login'e redirect) | Yanlış bulgu **yok**, oturum yenilenir |
| İstek başına değişen CSRF token | Formlar doğru gönderilir |
| Çok sayfalı takvim / sonsuz parametre | Crawler **sonlanır** |
| Honeypot link | Tarayıcı **tuzağa düşmez/işaretler** |
| Stored giriş sayfası ≠ render sayfası | Stored XSS **bulunur** (korelasyon) |
| SPA'da yalnızca JS ile görünen API uçları | Keşfedilir |
| Hash tabanlı/History API rotaları | Keşfedilir |
| `HTTP 200` ile dönen hata gövdesi | Doğru sınıflandırma |
| Rate limit (429) | Uyarlanır, FP üretmez |

### 10.4 Metrikler

| Metrik | Tanım |
|---|---|
| **TPR / Recall** | Bulunan gerçek zafiyet / toplam gerçek zafiyet (sınıf bazında) |
| **Precision** | Gerçek bulgu / toplam bulgu |
| **FPR** | Yanlış bulgu / toplam negatif vaka |
| **F1** ve **Youden (TPR−FPR)** | Sınıf bazında karşılaştırma |
| **`Confirmed` precision** | Yalnızca `Confirmed` durumundakiler için (≥%95 hedef) |
| **Kararlılık** | Aynı taramanın 5 koşusunda bulgu kümesi varyansı |
| **Kanıt tamlığı %** | Bölüm 8.2 listesindeki zorunlu alanların doluluk oranı |
| **Replay başarısı %** | Bulguların tekrar oynatıldığında aynı sonucu verme oranı |
| **Coverage** | Keşfedilen/GT'deki URL, parametre, form, API uç oranı |
| **Verimlilik** | İstek/bulgu, süre, ilk bulguya kadar süre |
| **Kaynak** | Maks. RAM/CPU, headless sayfa sayısı |

### 10.5 Deney tasarımı

- Her hedef × her profil (Hızlı / Dengeli / Derin) için **5 tekrar**; sabit konfig; sonuçlar `benchmarks/results/<YYYY-MM-DD>/`.
- Sonuç sınıflandırma: **TP / FP / FN / TN**, "gt'de yok ama gerçek zafiyet" (**gt-gap**) ayrı işaretlenir ve ground-truth güncellenir.
- Her **FN** ve **FP** için kök neden analizi: `crawler kaçırdı | payload yetersiz | oracle hatalı | auth kaybı | WAF | timeout | parser | diğer` + ilgili kontrol ID'si.

### 10.6 Regresyon döngüsü

Her FP/FN → (1) fixture (scanner-trap'e ekle) → (2) başarısız test → (3) düzeltme → (4) CI'da **benchmark smoke** (küçük alt küme) → (5) haftalık tam benchmark.

### 10.7 Karşılaştırmalı referans ("ne buldular da biz bulamadık?")

Aynı lab hedeflerinde, yalnızca **referans** amaçlı çalıştır ve fark analizi yap:

| Araç | Karşılaştırma alanı |
|---|---|
| **OWASP ZAP** | Genel kapsam, pasif/aktif kurallar |
| **Nuclei** (topluluk şablonları) | Bilinen CVE/yanlış yapılandırma |
| **sqlmap** | SQLi derinliği (teknik çeşitliliği) |
| **dalfox** | XSS bağlam/derinlik |
| **ffuf / feroxbuster** | İçerik keşfi |
| **testssl.sh** | TLS yapılandırması |
| **jwt_tool** | JWT zafiyetleri |
| **Burp Suite** (lisanslıysa) | Genel referans |

Çıktı: `araç × sınıf` fark matrisi → **"Bizim motorun bulamadığı N bulgu"** listesi → kapsam yol haritası girdisi.

### 10.8 Tarayıcının kendisini fuzz'lama ve mutasyon testi

- **Property-based test** (Hypothesis/fast-check vb.): URL normalizasyonu, diff motoru, parser'lar, maskeleme.
- **Mutasyon testi:** dedektör karar mantığına bilinçli hata enjekte et → testler yakalıyor mu? (mutmut/Stryker/go-mutesting)
- **Parser fuzz:** bozuk HTML/XML/JSON/başlık/charset girdileri → çökme/takılma yok.

---

## 11. Faz 7 — Performans, Dayanıklılık, Ölçeklenebilirlik

**Mod:** ÖLÇÜM · **Çıktı:** `07-performance-resilience-report.md`

| ID | Kontrol | Yöntem |
|---|---|---|
| P-01 | **Asenkron/eşzamanlı mimari:** bağlantı havuzu, event loop bloklayan çağrılar, senkron I/O | Profil (py-spy/pprof/clinic.js) |
| P-02 | **Backpressure:** kuyruk büyümesi, sınırsız bellek tamponları | Yük testi |
| P-03 | **Bellek:** büyük yanıt, çok sayıda bulgu/istek, sızıntılar (24 saatlik tarama) | Bellek profili |
| P-04 | **Headless havuz yönetimi:** zombi süreçler, sayfa sızıntısı, çökme sonrası yeniden başlatma, kaynak limiti | Uzun koşu testi |
| P-05 | **Hedef dostu davranış:** host başına RPS, uyarlanabilir yavaşlama, hata artınca geri çekilme | Sahte yavaş/hatalı hedef |
| P-06 | **Dayanıklılık:** ağ kesintisi, DB kilidi, disk dolu, OOM, SIGTERM/SIGKILL → **resume** | Kaos testleri |
| P-07 | **Disk:** kanıt/log büyümesi, sıkıştırma, rotasyon, temizlik | Uzun koşu |
| P-08 | **DB:** indeksler, N+1 sorgu, büyük tablolarda sayfalama, migration geri dönüşü | `EXPLAIN`, yük |
| P-09 | **Ölçek:** çok sayıda eşzamanlı tarama; iş kuyruğu adaleti | Yük testi |
| P-10 | **Gözlemlenebilirlik:** metrikler (Prometheus/OpenTelemetry), `/health`, `/ready`, hata oranı panoları | İnceleme |
| P-11 | **Zaman aşımı hiyerarşisi:** istek < modül < tarama; sonsuz bekleme yok | Kod incelemesi |

---

## 12. Faz 8 — İçerik Denetimi

**Mod:** SALT-OKUNUR · **Çıktı:** `08-content-report.md`

### 12.1 Bilgi tabanı (zafiyet kartları)

Her kartın zorunlu alanları: **Ad · Kısa açıklama · Etki · Nasıl tespit edildi (bu araçta) · Nasıl doğrulanır · Düzeltme (genel + stack'e özel kod örneği) · Referanslar (CWE/OWASP/CAPEC) · CVSS notu · Yanlış pozitif notları.**

| ID | Kontrol |
|---|---|
| CT-01 | Tüm zafiyet kartlarının alan doluluk matrisi (hangi modülde eksik?) |
| CT-02 | **Teknik doğruluk:** yanlış/eskimiş öneriler, **CWE eşleme doğruluğu**, kullanımdan kalkmış tavsiyeler (örn. eski şifreleme/başlık önerileri) |
| CT-03 | **Önem tutarlılığı:** aynı sınıfın farklı yerlerde farklı önemle gösterilmesi |
| CT-04 | **Dil kalibrasyonu:** `Confirmed` için kesin, `Likely/Possible` için temkinli dil; abartı ve korkutma yok |
| CT-05 | Düzeltme önerileri **uygulanabilir** ve çerçeveye özgü (Spring, Django, Express, ASP.NET, Laravel…) |
| CT-06 | **Dil ve ton (TR/EN):** terminoloji sözlüğü, tutarlı çeviri, eylem odaklı hata mesajları, imla |
| CT-07 | Rapor içeriği: yönetici özeti, metodoloji, **kapsam beyanı ve sınırlamalar ("neler test edilmedi")**, imza/hash, tarih/sürüm |
| CT-08 | Payload/imza/wordlist veri setleri: **kaynak, lisans, güncelleme süreci, sürüm**; gereksiz tehlikeli payload var mı? |
| CT-09 | **Yasal/etik metinler:** yetki onayı, sorumluluk reddi, **KVKK/GDPR** (kanıtlarda kişisel veri), saklama süresi, maskeleme |
| CT-10 | Üçüncü taraf lisans uyumluluğu (SBOM'dan: GPL/AGPL çakışmaları, atıf gereksinimleri) |

---

## 13. Faz 9 — Test, CI/CD, Dokümantasyon

**Mod:** SALT-OKUNUR · **Çıktı:** `09-test-ci-docs-report.md`

| ID | Kontrol | Hedef |
|---|---|---|
| T-01 | Test piramidi: birim / entegrasyon / E2E / benchmark | Dengeli dağılım |
| T-02 | Çekirdek motor kod kapsamı | ≥ %80 (kritik yollar ≥ %90) |
| T-03 | **Her dedektör için ≥ 1 TP, ≥ 1 TN, ≥ 1 tuzak fixture'ı** | %100 |
| T-04 | CI hattı: lint → tip denetimi → birim → entegrasyon → SAST → SCA → sır taraması → container taraması → GUI E2E → benchmark smoke | Tümü zorunlu |
| T-05 | Flaky test oranı ve karantina süreci | < %1 |
| T-06 | Sürümleme, changelog, **imzalı sürüm**, SBOM yayını | Var |
| T-07 | Dokümantasyon: README (hızlı başlangıç), kurulum, mimari, **dedektör yazım kılavuzu**, API (OpenAPI), kullanıcı kılavuzu, sorun giderme, `SECURITY.md`, `CONTRIBUTING.md` | Tam |
| T-08 | Geliştirici deneyimi: tek komutla lab + tarama; pre-commit kancaları | Var |
| T-09 | Bağımlılık güncelleme süreci (Dependabot/Renovate) + güvenlik yaması SLA'sı | Var |
| T-10 | Güvenlik açığı bildirim politikası (kendi aracın için) | Var |

---

## 14. Cursor Prompt Kütüphanesi ve `.cursor/rules`

> **Kullanım:** Her prompt ayrı bir Agent oturumunda çalıştırılır. `[KÖŞELİ]` alanları doldur. Cursor'un bağlamı dolarsa yeni oturum aç ve `PROGRESS.md` okut.

### 14.1 `.cursor/rules/audit.mdc`

```markdown
---
description: Web güvenlik tarayıcısı denetim kuralları
globs: ["**/*"]
alwaysApply: false
---
# Denetim Kuralları
- Kaynak: docs/audit/AUDIT_PLAN.md. Kurallar R1–R14 bağlayıcıdır.
- Salt-okunur fazlarda hiçbir kaynak dosyayı değiştirme; sadece docs/audit/ altına yaz.
- Her bulguda: dosya:satır + kod alıntısı (≤10 satır) + etki + yeniden üretim + düzeltme + regresyon testi.
- Her iddiayı etiketle: [DOĞRULANDI] / [VARSAYIM] / [DOĞRULANAMADI].
- "Tüm kodu inceledim" deme; okunan/toplam dosya sayısını ver.
- Sırları (token, parola, anahtar) raporlarda maskele.
- Yalnızca localhost / Docker lab ağına istek at. Üçüncü taraf hedeflere ASLA.
- Oturum sonunda docs/audit/PROGRESS.md ve docs/audit/findings.json dosyalarını güncelle.
- Emin değilsen varsayım yapma; "Açık Sorular" bölümüne yaz.
```

### 14.2 Master prompt (her oturumun başı)

```text
Rolün: kıdemli uygulama güvenliği mühendisi + güvenlik tarama aracı mimarı + UX denetçisi.
Proje: [PROJE_ADI] ([DİL/STACK]) — gelişmiş bir web zafiyet tarayıcısı.
Kaynak plan: docs/audit/AUDIT_PLAN.md (tamamını oku; kurallar R1–R14 bağlayıcı).

Başlamadan önce:
1) docs/audit/PROGRESS.md dosyasını oku (yoksa oluştur).
2) Bu oturumda çalışacağın FAZ: [FAZ NO]. Yalnızca o fazın kontrol ID'lerini yürüt.
3) Önce plan çıkar: hangi dizin/dosya/kontrol ID'si, hangi araç/komut. Planı bana göster, sonra uygula.

Kurallar: kanıtsız iddia yok; çalıştırarak doğrula; okunan/okunmayan dosya sayısını bildir;
salt-okunur fazda kaynak değiştirme; sırları maskele; sadece lab ağına istek at.
Çıktı: ilgili docs/audit/*.md raporu + findings.json güncellemesi + PROGRESS.md.
```

### 14.3 Faz 0 — Keşif ve envanter

```text
FAZ 0'ı yürüt (AUDIT_PLAN.md Bölüm 4). Tüm repo'yu tara.
Üret: docs/audit/00-architecture-and-inventory.md
- Dizin haritası, dil/LOC, giriş noktaları
- Mermaid mimari diyagramı (her kutu → dosya yolu)
- Veri akışı + güven sınırları (hedef kaynaklı verinin GUI/rapor/log/DB'ye tüm yolu)
- Dedektör/modül envanter tablosu (ID, tür, CWE, payload kaynağı, doğrulama yöntemi, test var mı)
- Bağımlılık envanteri + SBOM (artifacts/sbom.json)
- Yapılandırma envanteri (varsayılanlar + risk)
- Mevcut testleri çalıştır, coverage ölç, gerçek çıktıyı ekle
- Projeyi derle/çalıştır + ilk smoke scan (yalnızca yerel lab)
- Okuma kapsamı beyanı (okunan/toplam) + Açık Sorular
```

### 14.4 Faz 1 — Tarayıcının kendi güvenliği

```text
FAZ 1'i yürüt (Bölüm 5, S-01…S-18). Bu araç saldırgan kontrollü veri (hedef yanıtları) işliyor.
Her S-kontrolü için: (a) kodu oku, (b) mümkünse izole lab'da PoC/test yaz ve çalıştır, (c) sonucu raporla.
Özellikle: S-01 scope bypass varyantları, S-02 "canary hedef" ile GUI'de hedef kaynaklı XSS testi,
S-03 CSV/HTML/PDF rapor enjeksiyonu, S-04 ReDoS (tüm regex'leri envanterle ve analiz et),
S-15 cookie jar hedefler arası sızıntı.
Araçlar (Bölüm 5.1): semgrep, [bandit/eslint-plugin-security/gosec], gitleaks, osv-scanner, trivy, hadolint.
Ham çıktıları docs/audit/artifacts/ altına kaydet; her aracın bulgusunu kod okuyarak DOĞRULA veya FP olarak ele.
Rapor: docs/audit/01-self-security-report.md (Bölüm 3.1 şablonu, P0–P3).
```

### 14.5 Faz 2 — Motor mantığı

```text
FAZ 2'yi yürüt (Bölüm 6: L, C, A, H, D, M, E, ST kontrolleri).
En çok D-01…D-16 (tespit motoru/oracle) üzerinde derinleş. Her dedektör için şunu çıkar:
  tetikleyici → gözlem → karar → doğrulama → downgrade kuralı → güven skoru hesabı
"Tek sinyalle onay" veren, baseline/negatif kontrolü olmayan, WAF/blok sayfasını ayırt etmeyen,
zaman tabanlı tespitte tekrar/doğrusallık doğrulaması yapmayan her yeri bul ve kanıtla.
Çalıştırarak doğrula: scanner-trap fixture'larını (Bölüm 10.3) yaz/çalıştır ve davranışı kaydet.
Rapor: docs/audit/02-engine-logic-report.md. Dedektör bazında "güvenilirlik notu" (A–D) ver ve gerekçelendir.
```

### 14.6 Faz 3 — Kapsam matrisi

```text
FAZ 3'ü yürüt (Bölüm 7). A1…E6 satırlarının HER BİRİ için:
durum (✅/🟡/❌/⚠️) + kod konumu + test/fixture yolu + eksik teknik + önerilen uygulama yöntemi.
"Var" demek için kodda gerçekten ilgili dedektörü göster. İsimden varsayma.
Sonunda: özet tablo, Top-10 boşluk, ⚠️ listesi, mimari engeller (ham soket yok, headless yok vb.).
Rapor: docs/audit/03-coverage-matrix.md
```

### 14.7 Faz 4 — Kanıt ve log

```text
FAZ 4'ü yürüt (Bölüm 8). Üç kayıt katmanını (audit/debug/evidence) kodda bul ve eksiklerini çıkar.
Bölüm 8.2'deki 17 alanlık kanıt listesini HER dedektör için kontrol et (matris üret).
Doğrulama hattının (aday → tekrar → bağımsız 2. yöntem → replay → Confirmed) gerçekten var olup olmadığını göster.
ET-01…ET-09 senaryolarını çalıştır. Loglarda sır taraması yap. Audit log hash zinciri var mı, doğrulanabiliyor mu?
Rapor: docs/audit/04-evidence-and-logging-report.md + önerilen JSON şeması (Ek B ile karşılaştır).
```

### 14.8 Faz 5 — GUI / UX

```text
FAZ 5'i yürüt (Bölüm 9). GUI kodunu oku, uygulamayı çalıştır, Playwright ile her ekranın ekran görüntüsünü al.
1) Ekran envanteri (Bölüm 9.3) ↔ gerçek ekranlar: eksik/fazla/kötü olanlar.
2) G-01…G-20 görevlerini Playwright ile yürüt; adım/tıklama/süre ve başarısızlıkları raporla.
3) Özellik kataloğu F-01…F-36 (F-31…F-36 = kapalı döngü, Bölüm 17.15): her biri için Var/Kısmi/Yok + dosya yolu.
4) Nielsen 10 sezgisel kural + WCAG 2.2 AA (axe-core çalıştır) + Lighthouse.
5) GUI güvenliği (S-02, 9.9): canary hedef E2E — hedef kaynaklı içerik hiçbir yerde çalışmamalı; "curl kopyala" kaçışı.
6) Performans: 100k bulgu / 1M log satırı fixture'ı ile ölç.
7) Aşamalı ifşa değerlendirmesi: bulgu listesinden ham isteğe kaç tıklama?
Her sorun için Bölüm 9.12 formatı + ASCII/Mermaid wireframe önerisi. Sonunda: bilgi mimarisi önerisi,
hızlı kazanımlar (≤1 gün), yeniden tasarım gerektirenler, insan testi betiği (9.11).
Rapor: docs/audit/05-gui-ux-report.md (+ docs/audit/screenshots/)
```

### 14.9 Faz 6 — Benchmark

```text
FAZ 6'yı yürüt (Bölüm 10). Yalnızca docker-compose.lab.yml içindeki hedeflere tara; scope = lab ağı.
1) Lab + ground-truth YAML'ları (Ek C) hazırla; scanner-trap fixture'ını yaz.
2) Her hedef × profil için 5 koşu; sonuçları benchmarks/results/<tarih>/ altına kaydet.
3) TP/FP/FN/TN, TPR, precision, FPR, F1, Youden, Confirmed-precision, kararlılık, kanıt tamlığı, replay başarısı hesapla.
4) Her FP/FN için kök neden sınıflandırması (crawler/payload/oracle/auth/WAF/timeout/parser) + kontrol ID'si.
5) Referans araçlarla (ZAP, nuclei, sqlmap, dalfox...) fark analizi → "bizim bulamadıklarımız" listesi.
6) Her koşu sonunda audit log'dan scope dışı istek sorgusu (ET-05).
Kod değiştirme yok (yalnızca benchmark/test kodu eklenebilir).
Rapor: docs/audit/06-detection-benchmark-report.md
```

### 14.10 Faz 7 — Performans ve dayanıklılık

```text
FAZ 7'yi yürüt (Bölüm 11, P-01…P-11). Profil çıkar (CPU/bellek), yük ve kaos testleri yaz/çalıştır
(ağ kesintisi, SIGKILL → resume, disk dolu, yavaş/hatalı hedef). Headless havuzu ve zombi süreçleri özellikle incele.
Rapor: docs/audit/07-performance-resilience-report.md (ölçüm tabloları + grafikler)
```

### 14.11 Faz 8 ve 9 — İçerik, test, CI, doküman

```text
FAZ 8 (Bölüm 12, CT-01…CT-10) ve FAZ 9 (Bölüm 13, T-01…T-10)'u yürüt.
Bilgi tabanı kartlarını tablo halinde denetle (alan doluluğu, teknik doğruluk, CWE eşleme, önem tutarlılığı, dil kalibrasyonu).
Rapor içeriğini ve yasal/etik metinleri incele. CI hattını ve test kapsamını gerçek çıktıyla raporla.
Raporlar: docs/audit/08-content-report.md ve docs/audit/09-test-ci-docs-report.md
```

### 14.12 Düzeltme oturumu

> Tam otomatik döngü (Orchestrator / Fixer / Verifier / Adversarial) için **Bölüm 17.14**'teki prompt'ları kullan. Aşağıdaki prompt tek seferlik, elle yönetilen düzeltmeler içindir.

```text
DÜZELTME MODU. Girdi: docs/audit/findings.json içinden [BULGU ID'leri veya "tüm P0"].
Kurallar:
- Bulgu başına ayrı, küçük, geri alınabilir değişiklik (ayrı commit/PR).
- Önce başarısız test (regresyon) yaz, sonra düzelt, sonra testi geçir.
- Davranış değişikliklerini CHANGELOG'a ve ilgili dokümana yaz.
- Düzeltmeden sonra ilgili kontrolü yeniden çalıştır; findings.json'da durumu güncelle (fixed + kanıt).
- Kapsam dışına çıkma; "fırsatçı refactor" yapma.
```

### 14.13 Konsolidasyon ve yeniden denetim

```text
Tüm docs/audit/*.md raporlarını oku. Üret: docs/audit/10-consolidated-roadmap.md
- Puan kartı (Bölüm 15.2) — her alan için 0–5 puan + gerekçe + kanıt bağlantısı
- Yayın kapıları (15.3) durumu
- P0/P1 listesi (bağımlılık sırasıyla), hızlı kazanımlar, orta/uzun vade
- 30/60/90 gün planı (Bölüm 16 şablonu)
- Çelişen bulgular ve açık sorular
Ardından: P0/P1 düzeltmeleri sonrası **yeniden denetim** için hangi kontrol ID'leri tekrar koşulmalı, listele.
```

---

## 15. Çıktılar, Puan Kartı, Kabul Kriterleri

### 15.1 Teslim edilecekler

| # | Çıktı | Sahip faz |
|---|---|---|
| 1 | `00`–`09` raporları (Bölüm 3.4) | Tüm fazlar |
| 2 | `findings.json` (+ opsiyonel `findings.sarif`) | Tüm fazlar |
| 3 | `artifacts/` (SAST/SCA/SBOM/Lighthouse/axe ham çıktıları) | 1, 5, 9 |
| 4 | `screenshots/` (GUI ekran görüntüleri) | 5 |
| 5 | `benchmarks/` (lab, ground-truth, sonuçlar, scanner-trap fixture) | 6 |
| 6 | Playwright E2E testleri, canary hedef, büyük veri fixture'ları | 1, 5 |
| 7 | `10-consolidated-roadmap.md` | Konsolidasyon |
| 8 | İnsan kullanılabilirlik test paketi (betik, görev kartları, SUS) | 5 |
| 9 | `11-remediation-ledger.md`, `remediation/<ID>/` kanıt paketleri, `scripts/audit/*` (kapı/doğrulama betikleri) | 17 |

### 15.2 Puan kartı

| Alan | Ağırlık | Puan (0–5) | Ağırlıklı | Kanıt (rapor bağlantısı) |
|---|---|---|---|---|
| Tarayıcının kendi güvenliği (Faz 1) | 12 | | | |
| Motor mantığı (Faz 2) | 14 | | | |
| Zafiyet kapsamı (Faz 3) | 14 | | | |
| Tespit doğruluğu (Faz 6) | 14 | | | |
| Kanıt/log güvenilirliği (Faz 4) | 14 | | | |
| **GUI/UX (Faz 5)** | **16** | | | |
| Performans/dayanıklılık (Faz 7) | 6 | | | |
| İçerik (Faz 8) | 6 | | | |
| Test/CI/Doküman (Faz 9) | 4 | | | |
| **Toplam** | **100** | | **/100** | |

**Puan tanımı:** 0 = yok · 1 = çok zayıf · 2 = zayıf · 3 = kabul edilebilir · 4 = iyi · 5 = referans kalitesi. Ağırlıklı = `ağırlık × puan / 5`.

### 15.3 Yayın kapıları (release gates)

| Kapı | Koşul |
|---|---|
| **G1 — Güvenlik** | Faz 1'de P0 = 0 ve P1 = 0 (özellikle S-01, S-02, S-15) |
| **G2 — Güvenilirlik** | `Confirmed` precision ≥ %95; kanıt tamlığı (Kritik/Yüksek) = %100; replay ≥ %98 |
| **G3 — Kapsam** | Faz 3'te hedef sınıfların ≥ %80'i ✅; hiçbir A/B/C sınıfı ⚠️ halinde yayınlanmaz |
| **G4 — Kullanılabilirlik** | G-01…G-20 başarı ≥ %90; WCAG 2.2 AA kritik = 0; GUI'de hedef kaynaklı XSS = 0 |
| **G5 — Şeffaflık** | Coverage ekranı + kısmi tarama uyarısı + audit log doğrulaması çalışıyor |
| **G6 — Toplam puan** | ≥ 80/100 ve hiçbir alan < 3 |
| **G7 — Kapalı döngü** | Açık P0 = P1 = 0 (kalanlar gerekçeli `wont_fix`); **kapalı her bulguda** RED→GREEN + `verification.md` (V1–V9) + koruma kuralı; test-gevşetme/GT-manipülasyonu/SAST-bastırma = 0; benchmark regresyonu tolerans içinde; **iki ardışık tam yeniden denetimde yeni P0/P1 yok** |

---

## 16. Yol Haritası

### 16.1 Önceliklendirme kuralı

`Öncelik = (Etki × Olasılık) / Çaba`. Sıralama: **(1)** Güvenlik/yanıltıcı-sonuç P0'ları → **(2)** Kanıt/doğrulama altyapısı (sonraki her şeyin temeli) → **(3)** Tespit mantığı düzeltmeleri + FP kesme → **(4)** GUI temel akış ve detay takibi → **(5)** Kapsam genişletme → **(6)** Performans/cila.

### 16.2 30 / 60 / 90 gün şablonu

| Dönem | Odak | Örnek çıktılar |
|---|---|---|
| **Hafta 0** | Kurulum, baseline | Faz 0 raporu, lab + ilk benchmark baseline (düzeltme yapmadan) |
| **0–30 gün** | P0/P1 güvenlik + kanıt altyapısı | GUI render güvenliği (sandbox/escape), scope merkezi kapısı, audit log hash zinciri, kanıt şeması, `Confirmed` doğrulama hattı, WAF/blok sayfası ayrımı |
| **31–60 gün** | Tespit doğruluğu + GUI çekirdeği | Baseline/negatif kontrol/zaman-doğrusallık, OOB korelasyonu, bulgu detay sekmeleri (İstek/Yanıt/Diff/Neden/Replay), Repeater, retest, durum iş akışı, kayıtlı görünümler, coverage ekranı |
| **61–90 gün** | Kapsam genişletme + cila | Headless DOM XSS/taint, çok bağlamlı BOLA, JWT/OAuth, GraphQL/WebSocket, SARIF/CI, karşılaştırma ekranı, erişilebilirlik, performans (100k bulgu), insan kullanılabilirlik testi |
| **Sürekli** | Regresyon | Her FP/FN → fixture; haftalık benchmark; bağımlılık güncellemeleri |

### 16.3 Hızlı kazanımlar (tipik, ≤ 1–3 gün)

- Ham yanıtı `sandbox` iframe/salt metinle göstermek; tüm hedef kaynaklı alanları escape etmek.
- WAF/blok sayfası ve soft-404 baseline parmak izi.
- Her bulguya **modül + payload sürümü + konfig anlık görüntüsü** yazmak.
- `curl olarak kopyala` + HAR dışa aktarma.
- Bulgu detayına "Neden bulundu?" sekmesi (zaten üretilen oracle verisini göstermek).
- Durum etiketleri: `Confirmed/Likely/Possible` ayrımı ve dilin buna göre kalibrasyonu.
- Kısmi taramalarda GUI/rapor uyarısı.

### 16.4 Tekrar denetim (re-audit) döngüsü

> Düzeltme ve yeniden denetim adımları **Bölüm 17**'deki kapalı döngü ile otomatik yürütülür; aşağıdaki liste o döngünün asgari tekrar kapsamıdır.

P0/P1 düzeltmeleri bittiğinde: **Faz 1, 4 ve 6'yı yeniden koş** → puan kartını güncelle → G1–G6 kapılarını değerlendir. Her büyük sürümde Faz 3 (kapsam) ve Faz 5 (GUI) yeniden koşulur.

---

## 17. Kapalı Döngü Düzeltme ve Doğrulama

> **Akış:** Tespit → Geliştirme/Düzeltme → Bağımsız Doğrulama → Yeniden Test → Kapatma

**Mod:** DÜZELTME + ÖLÇÜM · **Çıktı:** `11-remediation-ledger.md`, `remediation/<ID>/` kanıt paketleri, güncellenmiş `findings.json`
**Ön koşul:** Faz 0–5 raporları (mümkünse Faz 6 baseline) ve `findings.json` hazır.

> **Temel ilke: Bulgu yalnızca kanıtla kapanır.** "Düzelttim" demek kapanış değildir. Kapanış = (1) düzeltmeden önce **başarısız** olan test, (2) düzeltmeden sonra **geçen** aynı test, (3) **bağımsız** doğrulayıcının onayı, (4) yan etki/regresyon kapısının geçilmesi, (5) ilgili denetim kontrolünün **yeniden koşulup** geçmesi.

Bu bölüm iki iş akışını kapsar:
- **Düzeltme döngüsü:** denetimde bulunan kusurlar (güvenlik, mantık, kanıt/log, GUI, içerik…) için.
- **Geliştirme döngüsü:** denetimde bulunan **eksikler** (kapsam boşlukları ❌, eksik GUI özellikleri F-xx) için — yeni dedektör/özellik geliştirip kapatma.

### 17.1 Roller (her biri ayrı Cursor oturumu)

| Rol | Görev | Yapamaz |
|---|---|---|
| **Orchestrator** | Sıradaki bulguyu seçer (öncelik + bağımlılık), otomasyon seviyesini belirler, ledger'ı günceller, dalga/yakınsama kararı verir | Kod yazamaz, bulgu kapatamaz |
| **Fixer** | Kök neden analizi, **RED test**, düzeltme, PR | Kendi bulgusunu kapatamaz; testleri gevşetemez; ground-truth'u değiştiremez |
| **Verifier** (bağımsız) | Fixer'ın muhakemesini **görmeden** (yalnızca bulgu + repro + diff) yeniden üretir, bypass dener, karar verir | Kod düzeltemez (sadece raporlar) |
| **Adversarial Reviewer** | P0/P1 ve güvenlik düzeltmelerini **kırmaya** çalışır (bypass varyantları, kenar durumlar) | Kod düzeltemez |
| **İnsan kapısı** | Seviye C/D işler, korumalı yollar, test/ground-truth değişiklikleri | — |

> **Fixer ≠ Verifier.** Aynı oturum/bağlam kendi işini onaylayamaz. Verifier her zaman **yeni sohbette** başlar.

### 17.2 Bulgu yaşam döngüsü

```mermaid
stateDiagram-v2
    [*] --> open
    open --> triaged: Orchestrator önceliklendirir
    triaged --> fix_in_progress: Fixer talep eder (branch açılır)
    fix_in_progress --> fix_proposed: RED→GREEN + commit kapısı geçti
    fix_in_progress --> blocked: 3 başarısız deneme / bağımlılık
    fix_proposed --> verifying: Bağımsız Verifier
    verifying --> verified_closed: V1–V9 PASS
    verifying --> reopened: FAIL (neden + kanıt)
    reopened --> fix_in_progress
    blocked --> needs_human
    needs_human --> triaged: karar verildi
    triaged --> wont_fix: gerekçeli + onaylı
    verified_closed --> reopened: sonradan regresyon yakalanırsa
```

| Geçiş | Kim | Zorunlu kanıt |
|---|---|---|
| `open → triaged` | Orchestrator | Öncelik, otomasyon seviyesi, `depends_on`, kök neden grubu |
| `triaged → fix_in_progress` | Fixer | Branch adı `fix/AUD-0001-kisa-ad` |
| `→ fix_proposed` | Fixer | RED çıktısı + GREEN çıktısı + commit kapısı raporu + Fix Record |
| `→ verified_closed` | **Yalnızca Verifier** | `remediation/<ID>/verification.md` (V1–V9) |
| `→ reopened` | Verifier / CI / re-audit | Başarısız adım + ham çıktı |
| `→ wont_fix` | İnsan | Yazılı gerekçe + kabul edilen risk |

### 17.3 Otomasyon seviyeleri (risk bazlı)

| Seviye | Kapsam | Akış | Merge |
|---|---|---|---|
| **A — Tam otomatik** | P3, düşük riskli P2 (escape ekleme, header, mikro-metin, doküman, lint, eksik fixture, UI küçük düzeltme) | Fix → Verify → kapat | Kapılar yeşil + Verifier PASS ise **otomatik** |
| **B — Otomatik + insan onayı** | P1, davranış değiştiren P2 (dedektör mantığı, oracle, baseline, GUI akışı) | Fix → Verify | Verifier PASS **+ insan onayı** |
| **C — Plan onaylı** | P0, mimari değişiklik (scope kapısı, kanıt şeması, audit log, kimlik doğrulama, DB migration, GUI yeniden tasarımı) | Önce **tasarım planı** insana → onay → Fix → Verify + Adversarial | İnsan onayı **zorunlu** |
| **D — Otomatik yapılamaz** | Ürün kararı, dış bağımlılık, lisans/yasal | `needs_human` | — |

> Seviyeleri sıkılaştırmak/gevşetmek proje sahibinin kararıdır; ancak **korumalı yollar** (17.11) her zaman en az Seviye B'dir.

### 17.4 Sıralama, dalgalar ve bağımlılıklar

| Dalga | İçerik | Neden bu sırada |
|---|---|---|
| **0 — Altyapı** | Test/CI iskeleti, `scripts/audit/*` (17.13), **scanner-trap fixture**, **canary hedef**, 100k bulgu fixture'ı, **baseline benchmark** (düzeltme yapmadan) | Doğrulama araçları olmadan hiçbir bulgu güvenle kapanamaz |
| **1 — P0 güvenlik** | S-01 scope, S-02 GUI XSS, S-15 cookie jar sızıntısı, diğer P0'lar | Kullanıcıyı/ortamı korur |
| **2 — Kanıt/doğrulama altyapısı** | Faz 4: kanıt şeması, audit log hash zinciri, `Confirmed` hattı, replay | Sonraki tüm düzeltmelerin kanıt zemini |
| **3 — Tespit doğruluğu** | Faz 2/6: baseline, negatif kontrol, zaman doğrusallığı, WAF ayrımı, oturum kaybı, OOB | FP/FN'i keser |
| **4 — GUI çekirdeği** | Faz 5: Must özellikleri (F-01…F-14), görev başarısı, erişilebilirlik | Detay takibi |
| **5 — Kapsam genişletme** | Faz 3 boşlukları (17.9 geliştirme döngüsü) | Derinlik |
| **6 — Performans/içerik/doküman** | Faz 7–9 | Cila |

- Bulgular **kök nedene göre gruplanır**; bir kök neden = bir düzeltme (N bulgu birlikte kapanır, her biri için ayrı doğrulama).
- `findings.json` içinde `depends_on` alanı; döngü bağımlılık grafını izler.
- **Paralellik:** birbirinden bağımsız ve **farklı dosyalara** dokunan bulgular ayrı `git worktree`'lerde paralel Agent'larla; aynı dosyaya dokunanlar **sıralı**.
- Her dalga sonunda **Dalga Kapısı** + etkilenen kontrollerin **yeniden denetimi** (17.10).

### 17.5 Düzeltme protokolü — FIX-PROTOCOL (Fixer, her bulgu için)

| Adım | Eylem | Zorunlu çıktı |
|---|---|---|
| **F1 Talep** | Durumu `fix_in_progress` yap, `fix/AUD-xxxx-…` branch aç | Ledger satırı |
| **F2 Kök neden** | "5 neden" analizi; **belirtiyi değil kök nedeni** hedefle; aynı kök nedenli diğer bulguları bağla | `root_cause` paragrafı |
| **F3 RED** | Bulguyu yeniden üreten **otomatik test** yaz (17.6); mevcut kodda **başarısız** olduğunu çalıştırıp kaydet | Başarısız test çıktısı |
| **F4 Tasarım** | En az düzeltme; alternatifler; risk; **geri alma planı**; davranış değişikliği varsa **feature flag** | Fix Record'un tasarım bölümü |
| **F5 GREEN** | Düzeltmeyi uygula; aynı test geçsin | Geçen test çıktısı |
| **F6 Varyant taraması** | Aynı hata deseninin **repo genelinde** başka yerlerini ara (grep/semgrep); hepsini düzelt veya bağla | Tarama komutu + sonuç |
| **F7 Koruma kuralı** | Tekrarı önleyen **kalıcı kural**: özel semgrep/lint kuralı, tip kısıtı veya mimari test | Kural dosyası + CI'da çalıştığının kanıtı |
| **F8 Commit kapısı** | `gate.sh commit` (lint, tip, birim, SAST, sır, test-gevşetme denetimi) | Yeşil rapor |
| **F9 Yan etki** | Tam test seti + `gate.sh pr` (entegrasyon, GUI E2E, benchmark smoke Δ) | Δ tablosu |
| **F10 Teslim** | PR + **Fix Record**; durumu `fix_proposed` yap; Verifier'a devret | PR bağlantısı |

**Fix Record şablonu** (`remediation/<ID>/fix-record.md`):
```markdown
# AUD-0001 Fix Record
- Bulgu / kontrol ID: …                 - Otomasyon seviyesi: A | B | C
- Kök neden: …
- RED testi: <dosya::test adı> — başarısız çıktı: …
- Değişiklik özeti: <dosyalar, ≤ ~400 satır>
- Varyant taraması: <komut> → <N yer bulundu/düzeltildi>
- Koruma kuralı: <semgrep/lint/mimari test yolu>
- Yan etki: tam test <geçti>, benchmark Δ <tablo>, perf <tablo>
- Risk ve geri alma: <feature flag / revert planı>
- Commit SHA: …
```

### 17.6 RED testi türleri (kategoriye göre)

| Kategori | RED testi nasıl yazılır |
|---|---|
| **Güvenlik (S-xx)** | Zararsız **canary PoC** testi (örn. hedef kaynaklı işaretleyici GUI'de çalışmamalı; scope dışı URL istek atılmamalı; cookie başka host'a gitmemeli) |
| **Motor mantığı (D-xx, C-xx, A-xx)** | **Scanner-trap fixture** + dedektör birim testi (FP tuzağında bulgu üretilmemeli / gerçek zafiyette üretilmeli) |
| **Kapsam eksikliği (7.x ❌)** | **Ground-truth** girdisi + lab hedefinde şu an başarısız tespit testi |
| **Kanıt/log (E-xx, ET-xx)** | Şema doğrulama testi, ET senaryosu, hash zinciri bozma testi, sır tarama testi |
| **GUI/UX (G-xx, F-xx)** | **Playwright** görev senaryosu + axe kuralları + ekran görüntüsü; performans bütçesi testi |
| **Performans (P-xx, UP-xx)** | Eşik testi (p95, bellek, süre) büyük veri fixture'ıyla |
| **İçerik (CT-xx)** | İçerik doğrulama betiği (alan doluluğu, CWE eşleme tablosu, terminoloji sözlüğü, TR/EN eşdeğerliği) |
| **Test/CI/Doc (T-xx)** | CI kontrolü, link/doküman testi, örnek komutların çalıştırılması |

### 17.7 Bağımsız doğrulama protokolü — VERIFY (Verifier, yeni sohbette)

**Girdi (yalnızca bunlar):** bulgu kaydı + yeniden üretim adımları + PR diff'i + kapanış kriteri. **Fixer'ın gerekçesini/Fix Record'u ancak V1–V5 bittikten sonra** oku.

| Adım | Eylem | PASS koşulu |
|---|---|---|
| **V1 Yeniden üret (öncesi)** | **Düzeltmesiz** commit'te orijinal sorunu yeniden üret | Sorun gerçekten üretiliyor (değilse bulgu/test geçersiz) |
| **V2 Düzeltme sonrası** | Düzeltmeli commit'te aynı repro'yu çalıştır | Sorun **üretilmiyor** |
| **V3 Test geçerliliği ("testin testi")** | Düzeltmeyi geçici olarak geri al → RED test **tekrar başarısız** olmalı | Başarısız oluyor (test gerçekten bir şey ölçüyor) |
| **V4 Varyant taraması** | F6/F7'deki özel kuralı repo genelinde yeniden çalıştır | 0 kalan örnek |
| **V5 Bypass denemesi** | **≥ 3 farklı varyant** dene: kodlama/büyük-küçük harf/alternatif parametre-yol-method/farklı bağlam (örn. S-01 için IP biçimleri, S-02 için farklı render noktaları) | Hiçbiri başarılı olmuyor |
| **V6 Yan etki** | Tam test seti + benchmark Δ + perf + GUI a11y | Tolerans içinde (17.10) |
| **V7 Kontrolün yeniden denetimi** | İlgili denetim kontrol ID'sini (ör. S-02) **baştan** yeniden koş | Kontrol geçiyor |
| **V8 "Yokluk kanıt değildir"** | Bulgunun kaybolması *düzeltmeden* mi, yoksa *testin çalışamamasından* mı (oturum düştü, WAF engelledi, hedef erişilemedi)? **Pozitif kontrol** (benzer zafiyetli kayıt hâlâ yakalanıyor mu?) | Test çalışabiliyor + pozitif kontrol hâlâ tespit ediyor |
| **V9 Karar** | Kanıt paketini yaz (`remediation/<ID>/verification.md`) | `PASS` → `verified_closed` · `FAIL` → `reopened` · `INCONCLUSIVE` → `needs_human` |

**Adversarial Reviewer (P0/P1 + güvenlik):** V5'in genişletilmiş hali — düzeltmeyi **kırmak** hedefiyle serbest keşif; bulduğu her bypass yeni bulgu (`AUD-xxxx-bypass`) olarak açılır.

### 17.8 Kategoriye göre "kapandı" tanımı

| Kategori | Kapanış kriteri (hepsi gerekli) |
|---|---|
| **Güvenlik** | RED→GREEN · V5 bypass yok · koruma kuralı CI'da · SAST/SCA temiz · ilgili S-kontrolü yeniden geçti |
| **Motor mantığı / FP-FN** | Trap fixture geçiyor · benchmark'ta ilgili sınıfta **FPR ↑ yok, TPR ↓ yok** · `Confirmed` precision düşmedi · dedektör Ek F "Definition of Done" |
| **Kapsam eksikliği** | Yeni dedektör Ek F'i karşılıyor · ground-truth + trap fixture eklendi · lab'da TPR **iyileşti**, FPR **artmadı** · referans araç farkı kapandı/açıklandı |
| **Kanıt/log** | Şema doğrulama + ET senaryoları geçiyor · replay çalışıyor · hash zinciri doğrulanıyor · log sır taraması temiz |
| **GUI/UX** | İlgili G-xx Playwright senaryosu geçiyor · axe kritik = 0 · önce/sonra ekran görüntüsü · performans bütçesi · GUI güvenlik E2E (canary) geçiyor |
| **Performans** | Eşik testi geçiyor · bellek/zaman profili önce/sonra · kaos testi (resume) geçiyor |
| **İçerik** | İçerik doğrulama betiği geçiyor · TR/EN eşdeğer · CWE/önem tutarlılığı tablosu güncel |
| **Test/CI/Doc** | CI'da çalışıyor · dokümandaki komutlar fiilen çalıştırıldı |

### 17.9 Geliştirme döngüsü — kapsam boşlukları ve eksik özellikler (otomatik geliştir → doğrula → kapat)

**A) Yeni dedektör / yetenek (Bölüm 7'deki ❌ ve ⚠️ satırlar)** — *benchmark önce* yaklaşımı:

| Adım | Eylem | Çıktı |
|---|---|---|
| G1 Spesifikasyon | Sınıf, tetikleyici→gözlem→karar, zorunlu kanıt, FP tuzakları (Bölüm 7 satırından) | `specs/<id>.md` |
| G2 Ölçüt önce | Ground-truth girdileri (TP) + **scanner-trap** (TN/tuzak) fixture'ları | GT YAML + fixture |
| G3 RED | Lab/fixture'da tespitin **şu an başarısız** olduğunu kaydet | Başarısız çıktı |
| G4 Uygula | Dedektör + **Ek F "Definition of Done"** maddeleri (baseline, negatif kontrol, OOB/yürütme kanıtı, WAF ayrımı, doğrulama hattı, cleanup, scope kapısı, audit log) | PR |
| G5 Lab doğrulama | İlgili sınıfta TPR ↑, **FPR ↑ yok**, kanıt tamlığı %100, replay başarılı | Benchmark Δ |
| G6 Referans farkı | ZAP/nuclei/sqlmap/dalfox vb. ile fark analizi: kapandı mı? | Fark matrisi |
| G7 Entegrasyon | Bilgi tabanı kartı (TR/EN), GUI'de gerekçe/kanıt/retest, rapor eşlemesi | Ekran görüntüsü + test |
| G8 Bağımsız doğrulama | VERIFY (V1–V9) | `verification.md` |
| G9 Kapat | Kapsam matrisinde ❌ → ✅ (kanıtlı); ledger | Güncel matris |

**B) Eksik GUI özellikleri (F-01…F-30 içinde Yok/Kısmi olanlar):** kullanıcı hikâyesi + kabul kriterleri → **Playwright RED** → uygula (aşamalı ifşa, klavye, a11y) → performans bütçesi → önce/sonra ekran görüntüsü → VERIFY → kapat.

### 17.10 Regresyon kapıları ve yakınsama

| Kapı | Ne zaman | İçerik |
|---|---|---|
| **Commit** | Her commit | lint, tip denetimi, birim, SAST, sır taraması, **test-gevşetme denetimi** |
| **PR** | Her PR | + entegrasyon, GUI E2E (G-xx), a11y, **benchmark smoke Δ** |
| **Dalga** | Her dalga sonu | + **tam benchmark (5 koşu)**, perf/kaos testleri, **audit log doğrulaması (scope dışı = 0)**, etkilenen kontrollerin **yeniden denetimi** |
| **Final** | Döngü sonu | **Faz 1–9'un tam yeniden denetimi** (taze oturum) |

**Regresyon toleransları** (başlangıç değerleri; baseline sonrası kalibre et):

| Metrik | İzin verilen sapma |
|---|---|
| TPR (sınıf bazında) | ≤ −1 puan |
| FPR (sınıf bazında) | ≤ +0,5 puan |
| `Confirmed` precision | 0 düşüş |
| Kanıt tamlığı / replay başarısı | 0 düşüş |
| Kapsam (URL/parametre keşfi) | ≤ −2 % |
| GUI p95 etkileşim / bellek | Bütçe içinde |
| Scope dışı istek | 0 |

**Yakınsama kriteri (döngüyü ne zaman bitiririz):**
1. Açık **P0 = 0** ve **P1 = 0** (kalanlar yalnızca gerekçeli `wont_fix`).
2. **Arka arkaya iki** tam yeniden denetimde (taze oturum) **yeni P0/P1 çıkmıyor**.
3. Benchmark hedefte **veya** iki ardışık dalgada iyileşme < 0,5 puan (plato).
4. Yükseltme: **en fazla 5 döngü yinelemesi**; sonunda açık kalanlar `needs_human` olarak insana devredilir (sonsuz döngü yok).

### 17.11 Korkuluklar (otomatik döngünün "kendini kandırmasını" önleme)

| Kural | Nasıl zorlanır |
|---|---|
| **Test gevşetme yasağı** | `test_weakening_check`: silinen `assert`, yeni `skip/xfail/only`, gevşetilen eşik, toplu snapshot güncellemesi → **otomatik FAIL** (insan onayı olmadan geçmez) |
| **Ground-truth manipülasyonu yasağı** | GT dosyaları `CODEOWNERS` altında; "benchmark'ı geçmek için GT'yi değiştirme" yasak. GT düzeltmesi ayrı PR + kanıt (gt-gap) + insan onayı |
| **SAST bastırma yasağı** | Yeni `nosec`, `# noqa`, `eslint-disable`, `nosemgrep` → gerekçe + insan onayı |
| **Fixer ≠ Verifier** | Ayrı oturum; Verifier Fix Record'u V1–V5'ten sonra okur |
| **Deneme sınırı** | Bulgu başına en fazla **3** düzeltme denemesi → `blocked → needs_human` |
| **Küçük diff** | Düzeltme başına ≲ 400 satır ve tek kök neden; aşarsa bölünür |
| **Korumalı yollar** | Scope kapısı, audit log, kimlik doğrulama/oturum, şifreleme/sır yönetimi, DB migration, plugin yükleme → her zaman **insan onayı** (en az Seviye B; mimari değişiklikte C) |
| **Davranış değişikliği** | Feature flag + geri alma planı; dedektör davranışı değişirse **benchmark Δ** zorunlu |
| **Dal koruması** | `main`'e doğrudan push yok; **CI yeşil + Verifier PASS** olmadan merge yok |
| **Yokluk kanıt değildir** | "Bulgu artık görünmüyor" **yeterli değil**: V8 (test çalışabildi + pozitif kontrol hâlâ tespit ediyor) |
| **Lab-only ağ** | Tüm doğrulama izole lab'da; audit log'dan scope dışı istek = 0 |
| **Sır hijyeni** | Kanıt paketlerinde token/parola maskeli; commit öncesi gitleaks |
| **Fırsatçı refactor yasağı** | Bulgu kapsamı dışı değişiklik → PR reddi |

### 17.12 Remediation ledger ve `findings.json` uzantısı

`docs/audit/11-remediation-ledger.md` (Orchestrator günceller):

| ID | Öncelik | Seviye | Durum | Branch/PR | Kök neden | RED→GREEN testi | Verifier | Benchmark Δ | Kapanış | SHA |
|---|---|---|---|---|---|---|---|---|---|---|
| AUD-0001 | P0 | C | verified_closed | fix/AUD-0001-… | … | `tests/…::test_…` | PASS (V1–V9) | TPR 0 · FPR 0 | YYYY-MM-DD | abc123 |

`findings.json` bulgusuna eklenen alanlar:

```json
{
  "lifecycle": {
    "status": "verified_closed",
    "automation_level": "B",
    "depends_on": ["AUD-0000"],
    "root_cause_group": "RC-scope-gate",
    "attempts": 1,
    "history": [ { "at": "…", "from": "open", "to": "triaged", "by": "orchestrator" } ]
  },
  "fix": {
    "branch": "fix/AUD-0001-…", "pr": "…", "commit": "…",
    "red_test": "tests/…::test_…", "red_output_ref": "remediation/AUD-0001/red.txt",
    "green_output_ref": "remediation/AUD-0001/green.txt",
    "guard_rule": "semgrep/rules/no-unscoped-request.yml",
    "variant_sweep": { "command": "…", "remaining": 0 }
  },
  "verification": {
    "verifier_session": "…", "verdict": "PASS",
    "steps": { "V1": "pass", "V2": "pass", "V3": "pass", "V4": "pass", "V5": "pass", "V6": "pass", "V7": "pass", "V8": "pass" },
    "bypass_variants_tried": 3, "benchmark_delta_ref": "remediation/AUD-0001/bench-delta.json",
    "package_ref": "remediation/AUD-0001/verification.md", "verified_at": "…"
  }
}
```

### 17.13 Orkestrasyon iskeleti (Dalga 0'da Cursor yazar)

```text
scripts/audit/
├── next_finding.py            # öncelik + depends_on + kök neden grubuna göre sıradaki iş
├── gate.sh                    # commit | pr | wave | final kapıları
├── test_weakening_check.py    # test gevşetme tespiti (git diff analizi)
├── bench_delta.py             # benchmark baseline ile karşılaştırma, tolerans aşımında FAIL
├── audit_log_verify.py        # hash zinciri + scope dışı istek sorgusu
├── variant_sweep.sh           # F6/F7 özel kuralları repo genelinde çalıştırır
├── ledger_update.py           # ledger + findings.json durum geçişleri (geçersiz geçişi reddeder)
└── reaudit.py                 # seçili kontrol ID'lerini/fazları yeniden koşturur
```

```bash
#!/usr/bin/env bash
# scripts/audit/gate.sh <commit|pr|wave|final>
set -euo pipefail
LEVEL="${1:?commit|pr|wave|final}"
run() { echo "▶ $*"; "$@"; }

# --- commit kapısı ---
run [LINT_KOMUTU]; run [TIP_KONTROL_KOMUTU]; run [BIRIM_TEST_KOMUTU]
run semgrep --config auto --error --quiet .
run gitleaks detect --no-banner
run python scripts/audit/test_weakening_check.py --base origin/main
[[ "$LEVEL" == commit ]] && exit 0

# --- PR kapısı ---
run [ENTEGRASYON_TEST_KOMUTU]
run npx playwright test
run python scripts/audit/bench_delta.py --suite smoke --baseline benchmarks/baseline.json \
     --max-tpr-drop 1.0 --max-fpr-rise 0.5 --max-confirmed-precision-drop 0
[[ "$LEVEL" == pr ]] && exit 0

# --- dalga kapısı ---
run python scripts/audit/bench_delta.py --suite full --runs 5 --baseline benchmarks/baseline.json
run python scripts/audit/audit_log_verify.py          # hash zinciri + scope dışı istek = 0
run [PERF_VE_KAOS_TEST_KOMUTU]
[[ "$LEVEL" == wave ]] && exit 0

# --- final kapısı ---
run python scripts/audit/reaudit.py --phases 1,2,3,4,5,6,7,8,9
```

**CI:** `audit-gate.yml` — PR'larda `gate.sh pr`, gecelik `gate.sh wave`, sürüm öncesi `gate.sh final`. Branch protection: `gate` + Verifier PASS (etiket/status check) zorunlu.

### 17.14 Cursor prompt'ları (kapalı döngü)

> **Cursor ipuçları:** Fixer için Agent modu, **her bulgu ayrı `git worktree`/branch** (bağımsız bulgularda paralel Agent'lar). **Verifier her zaman YENİ sohbet** (bağlam paylaşma). Korumalı yollar için `CODEOWNERS`. Her oturum başında `PROGRESS.md` + ledger okutulur.

**`.cursor/rules/remediation.mdc`**
```markdown
---
description: Kapalı döngü düzeltme/doğrulama kuralları
globs: ["**/*"]
alwaysApply: false
---
- Kaynak: docs/audit/AUDIT_PLAN.md Bölüm 17. Önce RED test, sonra düzeltme.
- Testleri gevşetme, ground-truth'u değiştirme, SAST bastırma ekleme: YASAK (insan onayı gerekir).
- Kendi bulgunu kapatma. Kapanışı yalnızca bağımsız Verifier (V1–V9) yapar.
- Korumalı yollarda (scope, audit log, auth, şifreleme, DB migration) insan onayı olmadan merge yok.
- Bulgu başına ≤3 deneme, ≲400 satır diff; aşarsan dur ve needs_human olarak işaretle.
- "Bulgu görünmüyor" yeterli değildir: testin çalışabildiğini ve pozitif kontrolü göster.
```

#### 17.14.1 Orchestrator
```text
ROL: Orchestrator. Kod yazmazsın, bulguyu kapatmazsın.
Girdi: docs/audit/findings.json, docs/audit/11-remediation-ledger.md, AUDIT_PLAN.md Bölüm 17.
Döngü:
1) Durum özeti: duruma göre bulgu sayısı, açık P0/P1, blocked/needs_human.
2) Sıradaki işi seç: Dalga 0 altyapı → öncelik (P0→P3) → depends_on → kök neden grubu.
3) Her iş için otomasyon seviyesini (A/B/C/D) belirle, gerekçelendir; korumalı yol varsa en az B.
4) Fixer görev kartı üret: bulgu, kontrol ID'si, repro, RED test türü (17.6), kapanış kriteri (17.8), korumalı yol uyarısı.
5) Fixer PR'ı gelince Verifier görev kartı üret: SADECE bulgu + repro + diff + kapanış kriteri (Fixer muhakemesini ekleme).
6) Verifier sonucuna göre ledger + findings.json güncelle (ledger_update.py; geçersiz durum geçişi yapma).
7) Dalga bitince gate.sh wave çalıştırt, yeniden denetim gereken kontrol ID'lerini listele.
8) Yakınsama kriterini (17.10) değerlendir. Sağlanmadıysa 1'e dön; 5 yinelemeden sonra kalanları insana devret.
```

#### 17.14.2 Fixer
```text
ROL: Fixer. Görev kartı: [BULGU ID]. FIX-PROTOCOL F1–F10'u (Bölüm 17.5) eksiksiz uygula.
- Önce kök neden (5 neden); belirtiyi yamama.
- RED testi yaz, MEVCUT kodda başarısız olduğunu çalıştırıp çıktıyı remediation/[ID]/red.txt'e kaydet.
- Minimum düzeltme; davranış değişikliği varsa feature flag + geri alma planı.
- Aynı hata desenini repo genelinde ara (variant sweep) ve kalıcı koruma kuralı ekle (semgrep/lint/mimari test).
- gate.sh commit ve gate.sh pr yeşil olmadan teslim etme.
- Testleri gevşetme, GT değiştirme, SAST bastırma YOK. 3 denemede çözemezsen blocked yap ve nedenini yaz.
- Kendi bulgunu KAPATMA. Çıktı: PR + remediation/[ID]/fix-record.md; durum = fix_proposed.
```

#### 17.14.3 Verifier (yeni sohbet)
```text
ROL: Bağımsız Verifier. Girdi: bulgu kaydı, repro adımları, PR diff'i, kapanış kriteri. (Fix Record'u V1–V5 bitene kadar OKUMA.)
VERIFY V1–V9'u (Bölüm 17.7) sırayla uygula ve her adımın HAM çıktısını remediation/[ID]/verification.md'ye ekle:
V1 düzeltmesiz commit'te sorunu yeniden üret · V2 düzeltmeli commit'te üretilemediğini göster ·
V3 düzeltmeyi geçici geri al → RED test başarısız olmalı · V4 varyant taraması 0 · V5 ≥3 bypass varyantı dene ·
V6 tam test + benchmark Δ + perf + a11y · V7 ilgili denetim kontrol ID'sini baştan yeniden koş ·
V8 "yokluk kanıt değildir": test çalışabildi mi, pozitif kontrol hâlâ tespit ediyor mu ·
V9 karar: PASS / FAIL / INCONCLUSIVE.
Kod DÜZELTME. Şüphede PASS verme; INCONCLUSIVE de ve nedenini yaz.
```

#### 17.14.4 Adversarial Reviewer (P0/P1 ve güvenlik)
```text
ROL: Düzeltmeyi KIRMAYA çalışan inceleyici. Bulgu: [ID], diff: [PR].
Amaç: düzeltmenin atlatılabildiği yolları bul (kodlama/format varyantları, alternatif giriş noktaları, yarış durumları,
eşzamanlı kullanım, yetki bağlamı farkları, kenar durumlar). Yalnızca izole lab'da, zararsız canary ile dene.
Her bypass için ayrı bulgu aç (AUD-[ID]-bypass-N): repro + RED test önerisi. Kod düzeltme.
```

#### 17.14.5 Feature/Dedektör geliştirici
```text
ROL: Geliştirici. Görev: [KAPSAM SATIRI örn. 7.C6 JWT] veya [GUI özelliği F-xx]. Bölüm 17.9'u uygula.
Dedektör: G1 spec → G2 ground-truth + scanner-trap fixture → G3 RED → G4 uygula (Ek F DoD tam) → G5 lab Δ (TPR↑, FPR↑ yok) →
G6 referans araç farkı → G7 bilgi tabanı + GUI entegrasyonu → G8 Verifier'a devret.
GUI özelliği: kullanıcı hikâyesi + kabul kriterleri → Playwright RED → uygula → a11y/perf → önce/sonra ekran görüntüsü → Verifier'a devret.
Kendi işini kapatma.
```

#### 17.14.6 Final yeniden denetim (taze oturum)
```text
Önceki raporları ve ledger'ı OKUMADAN başla (taze bakış). AUDIT_PLAN.md Faz 1–9'u koşul altında yeniden yürüt (salt-okunur).
Çıktı: yeni docs/audit/reaudit-N/ raporları + findings. Sonra eski ledger ile karşılaştır:
(a) kapandığı iddia edilip yeniden bulunanlar (regresyon), (b) yeni P0/P1, (c) puan kartı farkı.
Yakınsama kriterini (17.10) değerlendir.
```

### 17.15 Ürün özelliği: hedef bulgular için kapalı döngü (Düzelt → Yeniden test → Doğrulandı)

Aynı ilke **tarayıcının kendi bulgularına** da uygulanmalıdır: tespit edilen zafiyet, kullanıcı tarafından düzeltildiğinde araç bunu **kanıtla** kapatabilmeli.

| # | Özellik | Gereksinim |
|---|---|---|
| **F-31** | Stack'e özel **düzeltme önerisi + yama taslağı** | Her bulguda çerçeveye özgü kod örneği/diff taslağı. **Araç, hedef uygulamanın kodunu kullanıcı onayı olmadan değiştirmez**; otomatik uygulama yalnızca açıkça bağlanmış repo + onayla (PR olarak) |
| **F-32** | "Düzeltildi" → **otomatik hedefli retest** | Yalnızca ilgili istek(ler); sonuç `Fixed (verified)` / `Still vulnerable` / `Inconclusive` |
| **F-33** | **Üçlü retest sonucu** | `Inconclusive` (oturum düştü, WAF engelledi, hedef erişilemedi) **asla Fixed sayılmaz** |
| **F-34** | **Pozitif kontrol + bypass varyantları** | Retest, aynı tekniğin hâlâ çalıştığı kontrol ucunu ve kodlama/alternatif parametre-yol varyantlarını dener (yüzeysel düzeltmeyi yakalar) |
| **F-35** | **Önce/sonra kanıt karşılaştırması** + zaman çizelgesi | İlk görülme → düzeltme → doğrulama; iki kanıt yan yana |
| **F-36** | **Regresyon izleme** | `Fixed` bulgu sonraki taramada yeniden çıkarsa otomatik `Reopened (regression)` + bildirim; CI'da `--fail-on-regression` |

**Denetim kontrolleri (Faz 4/5 kapsamında):**

| ID | Kontrol |
|---|---|
| ER-01 | `Fixed` durumuna geçişte **zorunlu retest**; manuel "Fixed" işaretleme retest olmadan `Fixed (unverified)` olarak ayrı etiketleniyor mu? |
| ER-02 | Retest "bulunamadı" sonucunu **neden** bulunamadığına ayırıyor mu (düzeltildi vs. test çalışamadı)? |
| ER-03 | Pozitif kontrol ve bypass varyantları uygulanıyor mu? |
| ER-04 | Önce/sonra kanıt paketi saklanıyor ve dışa aktarılabiliyor mu? |
| ER-05 | Regresyon (yeniden çıkma) otomatik algılanıyor ve GUI/CI'a yansıyor mu? |
| ER-06 | Retest, scope kapısı ve audit log üzerinden geçiyor mu (scope dışı istek = 0)? |

---

## 18. Ekler

### Ek A — `findings.json` şeması (denetim bulguları)

```json
{
  "schema_version": "1.0",
  "project": "[PROJE_ADI]",
  "audit_date": "YYYY-MM-DD",
  "coverage_statement": { "files_total": 0, "files_read": 0, "unread_reason": "" },
  "findings": [
    {
      "id": "AUD-0001",
      "phase": 1,
      "control_ids": ["S-02"],
      "title": "",
      "priority": "P0",
      "confidence": "DOĞRULANDI",
      "location": { "file": "", "line_start": 0, "line_end": 0 },
      "evidence": { "snippet": "", "command_output_ref": "artifacts/...", "screenshot": "screenshots/..." },
      "description": "",
      "impact": "",
      "reproduction": [""],
      "recommendation": "",
      "regression_test": "",
      "effort": "S",
      "status": "open"
    }
  ]
}
```

### Ek B — Tarayıcının ürettiği bulgu için kanıt şeması (hedef durum)

```json
{
  "finding_id": "F-20260101-000123",
  "scan_id": "S-…", "module": { "id": "sqli.boolean", "version": "x.y.z" },
  "payload_set_version": "…", "scanner_version": "…", "config_snapshot_ref": "…",
  "target": { "url": "…", "method": "GET", "parameter": "q", "location": "query", "auth_context": "user_a" },
  "status": "Confirmed",
  "confidence": { "score": 0.0, "signals": [ { "name": "boolean_diff", "weight": 0.0, "observed": true } ] },
  "severity": { "cvss_vector": "…", "score": 0.0, "rationale": "…", "cwe": ["CWE-89"], "owasp": ["A03:2021"] },
  "evidence": {
    "baseline": [ { "request_ref": "…", "response_ref": "…" } ],
    "controls": [ { "kind": "negative", "request_ref": "…", "response_ref": "…" } ],
    "trigger": { "request_ref": "…", "response_ref": "…", "truncated": false },
    "timing_series_ms": [],
    "oob": { "correlation_id": "…", "callbacks": [] },
    "execution_proof": { "screenshot_ref": "…", "dom_snapshot_ref": "…" },
    "diff_ref": "…"
  },
  "why_found": "İnsan okunur gerekçe zinciri",
  "verification": { "methods": ["boolean_diff", "error_signature"], "replay": { "ok": true, "at": "…" } },
  "reproduce": { "curl": "…", "raw_http_ref": "…", "steps": [] },
  "integrity": { "sha256_manifest": "…", "audit_log_range": ["…", "…"] },
  "timestamps": { "first_seen": "…", "verified_at": "…" },
  "workflow": { "state": "open", "assignee": null, "tags": [], "notes": [] }
}
```

### Ek C — Ground truth şeması

Bkz. Bölüm 10.2. Ek alanlar: `difficulty` (easy/med/hard), `requires_auth`, `requires_js`, `requires_oob`, `multi_step`, `fp_trap` (bool), `references`.

### Ek D — Komut kütüphanesi (stack'e uyarla)

```bash
# SAST / SCA / Sır / Container / SBOM
semgrep --config auto --json -o docs/audit/artifacts/semgrep.json .
bandit -r . -f json -o docs/audit/artifacts/bandit.json            # Python
npm audit --json > docs/audit/artifacts/npm-audit.json              # Node
gosec -fmt json -out docs/audit/artifacts/gosec.json ./...          # Go
osv-scanner --format json -r . > docs/audit/artifacts/osv.json
gitleaks detect --report-format json --report-path docs/audit/artifacts/gitleaks.json
trufflehog filesystem . --json > docs/audit/artifacts/trufflehog.json
hadolint Dockerfile > docs/audit/artifacts/hadolint.txt
trivy fs --format json -o docs/audit/artifacts/trivy-fs.json .
trivy image --format json -o docs/audit/artifacts/trivy-image.json [IMAJ]
syft . -o cyclonedx-json > docs/audit/artifacts/sbom.json

# GUI kalite
npx playwright test                                   # E2E (G-01…G-20)
npx @axe-core/cli http://localhost:[PORT] --save docs/audit/artifacts/axe.json
npx lighthouse http://localhost:[PORT] --output json --output-path docs/audit/artifacts/lighthouse.json

# Lab
docker compose -f docker-compose.lab.yml up -d
```

### Ek E — Bulgu detay ekranı wireframe önerisi (aşamalı ifşa)

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ ◀ Bulgular   SQL Enjeksiyonu — GET /rest/products/search?q=            │
│ [YÜKSEK]  [Güven: ONAYLANDI ●●●●○ 0.93]  [Durum: Açık ▾]  [Yeniden test]│
├─────────────────────────────────────────────────────────────────────────┤
│ ÖZET │ Neden bulundu │ İstek │ Yanıt │ Baseline/Diff │ Kanıt │ Çözüm │…│
├─────────────────────────────────────────────────────────────────────────┤
│ KATMAN 1 (varsayılan): 2–3 cümle özet + etki + önerilen düzeltme        │
│ KATMAN 2: "Neden bulundu?"  ✔ Hata imzası (+0.40)  ✔ Boolean fark (+0.35)│
│           ✔ Negatif kontrol temiz (+0.18)  ✔ Replay başarılı           │
│ KATMAN 3: Ham istek/yanıt · Diff · Zaman serisi · OOB · Audit log aralığı│
├─────────────────────────────────────────────────────────────────────────┤
│ [curl kopyala] [HAR indir] [Repeater'da aç] [FP işaretle…] [Not/Etiket] │
└─────────────────────────────────────────────────────────────────────────┘
```

### Ek F — Dedektör "Definition of Done"

- [ ] Tetikleyici → gözlem → karar ayrık ve belgelenmiş
- [ ] Baseline + negatif kontrol + (gerekiyorsa) OOB/yürütme kanıtı
- [ ] WAF/blok sayfası/soft-404/oturum kaybı ayrımı
- [ ] Doğrulama aşaması + `Confirmed` koşulları + downgrade kuralları
- [ ] Güven skoru bileşenleri açık ve kalibre
- [ ] Zararsız canary payload'lar; yazma uçlarında cleanup
- [ ] ≥ 1 TP, 1 TN, 1 tuzak fixture + birim test + benchmark girdisi
- [ ] Kanıt şeması (Ek B) tam doluyor; replay çalışıyor
- [ ] Bilgi tabanı kartı tam (TR/EN), CWE/OWASP eşlemesi doğru
- [ ] ReDoS analizi geçti; zaman aşımı/kaynak limiti var
- [ ] Scope kapısı üzerinden geçiyor; audit log'a yazıyor
- [ ] GUI'de gerekçe, kanıt ve retest akışı çalışıyor

### Ek G — Referanslar

OWASP Top 10 · OWASP API Security Top 10 (2023) · OWASP Web Security Testing Guide (WSTG) · OWASP ASVS · OWASP Benchmark Project · WAVSEP · CWE / CWE Top 25 · CAPEC · CVSS v3.1 / v4.0 (FIRST) · EPSS · CISA KEV · SARIF 2.1.0 (OASIS) · CycloneDX / SPDX · WCAG 2.2 (W3C) · Nielsen Norman Group 10 Usability Heuristics · System Usability Scale (SUS) · PortSwigger Web Security Academy (araştırma ve teknik referans).

---

*Son: Bu plan stack-bağımsız yazılmıştır. Cursor, Faz 0'da gerçek stack'i belirleyip araç/komutları ona göre uyarlamalı ve uyarlamaları `00-architecture-and-inventory.md` içinde belgelemelidir.*
