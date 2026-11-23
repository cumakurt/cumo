# AUD-0019 — Six auxiliary curl fetches honour an ambient proxy environment variable

- **Faz / Kategori:** Faz 1 / Ağ sınırı ve egress (S-16, L-01, H-02) + Faz 4 (kanıt yolu)
- **Önem:** P2
- **Güven:** [DOĞRULANDI]
- **Konum:** `src/epss.rs:23`, `src/vuln_intel.rs:42`, `src/osv.rs:334`, `src/integrations.rs:51`,
  `src/nvd_mirror.rs:658`, `src/operations_worker.rs:43`
- **İlgili kontrol ID'leri:** S-16, L-01, H-02, E-05

## Kanıt

`--disable` yalnız **curl yapılandırma dosyasını** (`.curlrc`) bastırır; ortam değişkeni
proxy'lerini (`http_proxy`, `HTTPS_PROXY`, `ALL_PROXY`) **bastırmaz**. Tarama probları
bunu zaten ele alıyor, yardımcı çağrılar almıyor:

```text
src/web.rs        noproxy=1  apply_curl_proxy=2   <- scan probes: safe
src/epss.rs       noproxy=0  apply_curl_proxy=0
src/vuln_intel.rs noproxy=0  apply_curl_proxy=0
src/osv.rs        noproxy=0  apply_curl_proxy=0
src/integrations.rs noproxy=0 apply_curl_proxy=0
src/nvd_mirror.rs noproxy=0  apply_curl_proxy=0
src/operations_worker.rs noproxy=0 apply_curl_proxy=0
```

Kontrollü deney (sahipli 127.0.0.1 dinleyicisi, ambient `http_proxy` işaret ediyor;
`AUD-0019-envproxy-proof.log`):

```text
A) --disable only      -> PROXIED -> ['http://target.invalid/x']
B) --disable --noproxy * -> no proxy contact
```

## Etki

Operatörün kabuğunda bir `http_proxy` tanımlıysa, Cumo'nun **altı** yardımcı isteği
(EPSS, NVD/KEV, OSV, FOFA entegrasyonu, NVD mirror, operations/webhook worker)
doğrudan değil, o proxy üzerinden gider:

- İstek içeriği (OSV paket sorguları, FOFA sorgu parametreleri, webhook payload'ları)
  operatörün bilmediği bir aracıya görünür.
- Proxy trafiği yeniden yönlendirebilir; "hangi adrese gitti" iddiası zayıflar.
- Bu bir **kapsam ihlali değildir**: hedefler sabittir ve `-L` (redirect takibi)
  hiçbir yerde kullanılmıyor, yani "seçilmemiş ek istek" üretilmiyor. Bu yüzden
  AUD-0007'nin iddiası ayakta kalır; ayrı bir **egress gizliliği** kusurudur.

## Yeniden üretim

`docs/audit/remediation/AUD-0019-envproxy-proof.log` betiği: sahipli dinleyici +
`http_proxy=127.0.0.1:<port>` + iki curl varyantı. A girdisi proxy'e ulaşır, B ulaşmaz.

## Kök neden

Beş neden:

1. `--disable` "tüm ortam etkisini kapatır" diye varsayıldı; oysa yalnız config dosyasını kapatır.
2. Tarama probları için `net_policy::apply_curl_proxy` yazıldı ama yardımcı çağrılara uygulanmadı.
3. Yardımcı çağrılar farklı zamanlarda, farklı sahiplerce eklendi; ortak bir "curl başlat" yardımcısı yok.
4. `curl_config_tests` yalnız **ilk argümanın** `--disable` olduğunu doğruluyor, proxy bayraklarını değil.
5. Hiçbir test ambient proxy altında çalışmıyordu.

## Önerilen düzeltme

1. Ortak bir yardımcı: `net_policy::curl_command(proxy_policy)` — `--disable` **ve**
   operatör proxy'si yoksa `--noproxy *` ekler; varsa `--proxy <operator>` ekler.
2. Altı çağrıyı bu yardımcıya geçir.
3. `curl_config_tests`'e tam argv iddiası ekle (ilk argüman + proxy bayrağı).
4. Regresyon: ambient `http_proxy` altında sahipli dinleyicinin **0 bağlantı** aldığını doğrula.

Bu, AUD-0007'nin F7 koruma kuralının doğal uzantısıdır: `variant_sweep.py`'deki
"her curl `--disable` ile başlar" kuralı "…ve proxy politikası açıkça verilir" olmalı.

## Regresyon testi önerisi

`curl_config_tests::auxiliary_fetches_ignore_ambient_proxy_environment`
— ambient proxy sahipli dinleyiciye işaret eder, istek yapılır, dinleyici **0** bağlantı görür;
aynı test operatör proxy'si verildiğinde **1** bağlantı görür (pozitif kontrol).

## Neden bu turda düzeltilmedi

Altı çağrının her biri farklı bir proxy politikası gerektirebilir: NVD mirror ve
OSV gibi **feed** çağrıları operatör proxy'sine *uymak* isteyebilir (kurumsal ağda
dışarı çıkmanın tek yolu olabilir), FOFA gibi **üçüncü taraf** çağrıları ise
muhtemelen uymamalı. Tek tip `--noproxy *` eklemek kurumsal kurulumları bozar.
Doğru davranış ürün kararıdır → `needs_human`.

## Çaba / kalan risk

Çaba: **S** (ortak yardımcı + 6 çağrı + 1 test) ama karar **M**.
Kalan risk: bugün ambient proxy sessizce kullanılıyor ve bu ne loglanıyor ne de
GUI'de gösteriliyor; operatör isteklerinin nereden çıktığını bilmiyor.
