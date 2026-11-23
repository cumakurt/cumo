# AUD-0015 — Host-only screenshot mode permits page-initiated TCP to any port on the captured host

- **Faz / Kategori:** Faz 1 / Tarayıcı izolasyonu (threat model)
- **Önem:** P2
- **Güven:** [DOĞRULANDI] (ölçüldü) · etkinin kabul edilebilirliği [VARSAYIM]
- **Konum:** `src/chromium.rs:512-517` (`strict_origin` seçimi), `src/chromium/capture_network.rs:32,58`
- **İlgili kontrol ID'leri:** S-01, S-05, L-02, A-05

## Kanıt

AUD-0001 bağımsız doğrulayıcısı, 20 saldırı vektörünü denedi ve hiçbirinin kapsam
dışına çıkamadığını ölçtü. Ölçülen tek istisna **tasarım gereği**:

> Not blocked, **by design**: same-host *other port* in host-only mode
> (`strict_origin=false`) — measured `side_hits=1`; `strict=true` gives `side_hits=0`.

Kanıt: `remediation/AUD-0001/independent-verifier.md`.

## Etki

Host-only modda (açık URL değil, yalnız host:port verildiğinde) broker, sayfanın
istediği **aynı host üzerindeki herhangi bir porta** TCP bağlantısı açar. Hostname
ve IP pinlenmiştir, istek şekli kısıtlıdır (yalnız GET, 64 istek, 8 MiB, 15 s), ama
saldırgan kontrollü sayfa yine de:

- tarayıcı kullanıcısının makinesinden hedef host'a **port taraması** yaptırabilir
  (yanıt durumu/kodu gözlemlenebilir olduğu için),
- iç servislerin varlığını sızdırabilir (ör. `127.0.0.1:6379`, `:9200` gibi aynı
  host'ta dinleyen başka süreçler),
- 64 istek / 8 MiB sınırı içinde bunu tekrarlayabilir.

Bu bir **kapsam ihlali değildir** (hedef host seçilen host'tur), ama "hedefe
yalnız yetkili port aralığında istek at" beklentisiyle çelişebilir.

## Yeniden üretim

AUD-0001 doğrulayıcı raporundaki `strict=false` / `strict=true` karşılaştırması:

- `strict_origin=false` (host-only): `side_hits=1` — sayfa aynı host'un başka
  portuna ulaştı.
- `strict_origin=true` (explicit URL): `side_hits=0`.

## Kök neden

Host-only capture modu "aynı host, çoklu port" sözleşmesini bilinçli olarak
koruyor (tek bir URL yerine host:port verildiğinde sayfanın kendi kaynakları
farklı portlarda olabilir). Bu sözleşme ile "sayfa istediği porta gidebilir"
arasındaki fark hiçbir yerde açıkça onaylanmadı.

## Neden düzeltilmedi — needs_human

Bu bir **ürün/threat-model kararıdır**, hata değil:

1. Sözleşmeyi daraltmak (host-only modda da tek porta kilitlemek) gerçek
   uygulamaları bozabilir — birçok uygulama varlıklarını farklı portlardan sunar.
2. Genişletmek (mevcut davranışı korumak) kabul edilebilir, ama yazılı onay ve
   GUI'de görünür bir uyarı gerektirir.
3. Doğru çözüm muhtemelen **port allow-list**'idir: host-only modda hangi
   portlara izin verildiğini operatör seçer; liste boşsa yalnız gözlenen port.

Bu üç seçenek farklı ürün davranışları üretir; tek oturumda seçilmemeli.

## Önerilen düzeltme (insan onayı sonrası)

```text
1. Config: capture_allowed_ports: Vec<u16> (host-only modda; boş = yalnız gözlenen port)
2. Broker: istenen port allow-list'te değilse fail-closed (Fetch.failRequest)
3. GUI: host-only seçildiğinde "sayfa aynı host'un şu portlarına erişebilir" uyarısı
4. Test: sayfa farklı porta gidemez (RED), gözlenen port çalışır (pozitif kontrol)
```

## Regresyon testi önerisi

`chromium::capture_tests::host_only_capture_cannot_reach_an_unlisted_port`
— sayfa `127.0.0.1:<unlisted>` ister, broker reddeder; aynı host'un izinli portu
hâlâ yüklenir (pozitif kontrol).

## Çaba / kalan risk

Çaba: **S** (allow-list + bir test) veya **M** (GUI + dokümantasyon).
Kalan risk: bugünkü davranış yazılı olarak onaylanmadı; 64 istek sınırı kötüye
kullanımı sınırlar ama ortadan kaldırmaz.
