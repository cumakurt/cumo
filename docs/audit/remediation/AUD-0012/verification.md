# AUD-0012 verification record

**Durum: PENDING — bağımsız Verifier bekliyor.** Bu dosya Fixer oturumunda üretildi;
V1–V9'un tamamı bağımsız bir oturumda yeniden üretilmelidir. Aynı oturumdaki
inceleme bağımsız dış doğrulama sayılmaz.

## Bulgu özeti

Workspace API projeksiyonları (`/api/state`, `/api/state?view=workspace`,
`/api/tasks/{id}/workspace`) yapılandırılmış `external_service_api_key` değerini
düz metin döndürüyordu. Bu uçlar mutation token'ı istemez (token yalnızca POST'ta
zorunludur).

## Adım durumları

| Adım | Durum | Kanıt |
|---|---|---|
| V1 — düzeltmesiz yeniden üretim | **pass (aynı oturum)** | `red.txt`: `/api/state disclosed the configured provider credential`, 0 passed / 1 failed |
| V2 — düzeltme sonrası üretilmiyor | **pass (aynı oturum)** | `green.txt`: 1 passed / 0 failed |
| V3 — düzeltmeyi geri al → RED tekrar | **pass (aynı oturum, geçici geri alma)** | Düzeltme bloğu (359 bayt) çıkarıldı → `v3-revert-red.txt`: aynı test `FAILED 0/1`, aynı mesaj; blok geri konunca `1 passed`. Bu, testin gerçekten düzeltmeyi ölçtüğünü kanıtlar. |
| V4 — varyant taraması | **pass (aynı oturum)** | `grep -rn "serde_json::to_value(task\|to_value(&task" src/api.rs src/task_commands.rs` → 2 kullanım, biri zaten redakte; kalan 0. Ek: `to_value(&settings)` sır içermez; `operations::public()` webhook URL'sini boşaltır; `ScanComparison` `Task` gömmaz. |
| V5 — ≥3 bypass varyantı | **pass (aynı oturum, kalıcı test)** | 4 yol + özet görünümü: `/api/state`, `?view=workspace`, `/api/tasks/{id}/workspace`, `/api/tasks/{id}/workspace?offset=0&limit=1`, `/api/state?view=summary`. Hiçbirinde canary yok; özet görünümü `advanced` alanı **üretmiyor**. |
| V6 — yan etki | **pass (aynı oturum)** | 3127 passed / 0 failed / 87 ignored; clippy `-D warnings`; fmt; `tools/validate.sh` `VALIDATE_OK`; `benchmarks/oracle-delta.json` delta 0 |
| V7 — S-07/S-08/E-08 yeniden denetimi | **kısmi** | `01-self-security-report.md` Round10 bölümünde yeniden değerlendirildi; tam S-07 matrisi açık |
| V8 — "yokluk kanıt değildir" | **pass (test içi pozitif kontrol)** | aynı test `external_service_queries`/`external_service_endpoint` alanlarının korunduğunu ve canlı `workspace` değerinin sırrı taşıdığını doğrular |
| V9 — karar | **taze bağlamlı alt ajan doğrulamasına devredildi** | bağımsız PASS/FAIL/INCONCLUSIVE kararı `independent-verifier.md` dosyasında |

> **Önemli:** V1–V6 aynı oturumda yapıldı ve **bağımsız dış doğrulama sayılmaz**.
> V9 kararı yalnızca taze bağlamlı doğrulayıcı ajan tarafından verilebilir.

## Bağımsız Verifier için kapanış kriteri

1. Düzeltmesiz commit'te üç okuma yolundan en az birinde canary anahtarının döndüğünü göster.
2. Düzeltmeli commit'te üç yolun hiçbirinde dönmediğini göster.
3. Düzeltmeyi geçici geri al → test tekrar kırmızı olmalı.
4. En az üç varyant dene: `view=summary`, başka workspace başlığı, `?page=`/`limit` parametreli
   `/api/tasks/{id}/workspace`.
5. Tam paket + clippy + fmt + `tools/validate.sh` yeşil kalmalı.
6. Pozitif kontrol: `external_service_queries=true` ve `external_service_endpoint` projeksiyonda
   görünmeli; canlı `workspace` sırrı taşımalı.

## Kalan risk

- Daha önce üretilmiş export/state yanıtları geriye dönük temizlenmedi.
- `Advanced::Options`'a yeni bir sır alanı eklenirse koruma yine çağrı noktasına bağlı.
- Korumalı yol (sır yönetimi) olduğu için insan onayı olmadan merge edilmemeli.
