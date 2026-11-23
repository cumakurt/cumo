# AUD-0012 — Workspace API projections disclose the configured provider API key

- **Faz / Kategori:** Faz 1 / Tarayıcının kendi güvenliği — sır yönetimi (S-07) + kanıt/maskeleme (E-08)
- **Önem:** P1
- **Güven:** [DOĞRULANDI]
- **Konum:** `src/api.rs:2602` (`workspace_task_value_page`, tüm `/api/state` yansımalarının kaynağı)
- **İlgili kontrol ID'leri:** S-07, S-08, E-08, E-12

## Kanıt

`Advanced::Options::external_service_api_key` alanının kendi dokümantasyonu
"Provider API key; never retained in evidence or exports." diyor
(`src/advanced.rs:165-167`). AUD-0010 düzeltmesi bu alanı **HTML/PDF raporu** ve
**`/api/export`** sınırlarında temizledi:

```rust
// src/api.rs:1985-1988 — /api/export
let mut value = serde_json::to_value(task).map_err(|e| e.to_string())?;
if let Some(advanced) = value.get_mut("advanced") {
    crate::advanced::redact_export_secrets(advanced);
}
```

Ancak GUI'nin veri kaynağı olan workspace projeksiyonu tüm `Task` değerini
serileştiriyor ve yalnızca `http_proxy` alanını maskeliyordu:

```rust
// src/api.rs (düzeltme öncesi, workspace_task_value_page sonu)
let mut value =
    crate::web_scanner::browser::with_event_preview(preview, || serde_json::to_value(task))?;
...
if let Some(proxy) = value.get("http_proxy").and_then(|v| v.as_str()) {
    value["http_proxy"] = json!(crate::net_policy::redact_http_proxy(proxy));
}
```

`GET /api/state`, `GET /api/state?view=workspace` ve
`GET /api/tasks/{id}/workspace` mutation token'ı istemeyen okuma uçlarıdır
(`src/main.rs:900-960`, token yalnızca POST için zorunlu). Yani yapılandırılmış
sağlayıcı anahtarı, maskelenmiş export/rapor sınırını atlatarak her durum
anketinde düz metin dönüyordu.

## Etki

- Sır, "asla dışa aktarılmaz" sözleşmesine rağmen okuyabilen her yerel istemciye
  (GUI durum anketi, yerel yardımcı araçlar, tarayıcı eklentileri) açığa çıkar.
- Aynı kök nedenin (genel serileştirmenin operatör-görünür projeksiyon olarak
  kullanılması) AUD-0010'da kapatılmayan ikinci kanalıdır; düzeltme yalnızca iki
  sınırı kapsıyordu.
- Loopback bağlama, Host/Origin kontrolü ve GET-only erişim nedeniyle uzak
  kimliksiz okuma değildir; bu yüzden P0 değil P1.

## Yeniden üretim

`cargo test --bin cumo workspace_state_omits_provider_credentials -- --nocapture`
(düzeltme öncesi `docs/audit/remediation/AUD-0012/red.txt`):

```text
thread 'api::tests::workspace_state_omits_provider_credentials_but_keeps_other_advanced_options'
panicked at src/api.rs:3311:13:
/api/state disclosed the configured provider credential
test result: FAILED. 0 passed; 1 failed
```

## Kök neden

Beş neden zinciri:

1. `Advanced::Options` tek bir `Serialize` türeviyle hem kalıcı durum hem
   operatör-görünür projeksiyon olarak kullanılıyor.
2. Sır alanı tip düzeyinde (`Secret<String>` gibi) ayrıştırılmamış; korunma
   çağrı bazlı `redact_export_secrets` yardımcısına bağlı.
3. Yeni bir okuma yolu (`workspace_task_value_page`) eklendiğinde redaksiyon
   listesi güncellenmedi; koruma kuralı (guard) yoktu.
4. `http_proxy` için satır bazlı redaksiyon yapıldığı için "burada maskeleme var"
   görünümü oluştu, alan listesi yerine tek alan korunuyordu.
5. Test yalnızca export ve rapor sınırlarını doğruluyordu; workspace projeksiyonu
   için negatif test yoktu.

## Uygulanan düzeltme

`workspace_task_value_page` içinde, `http_proxy` redaksiyonunun hemen yanında
mevcut `advanced::redact_export_secrets` yardımcısı çağrılıyor. Böylece:

- alan şekli (`external_service_api_key: ""`) ve diğer tüm gelişmiş seçenekler korunur,
- canlı çalışma zamanı yapılandırması ve şifreli yedekleme değişmez,
- tek bir redaksiyon noktası tüm workspace okuma yollarını kapsar.

## Regresyon testi

`api::tests::workspace_state_omits_provider_credentials_but_keeps_other_advanced_options`

- Üç okuma yolunda (`/api/state`, `?view=workspace`, `/api/tasks/{id}/workspace`)
  canary anahtarının bulunmadığını doğrular.
- **Pozitif kontrol:** `external_service_queries` ve `external_service_endpoint`
  alanlarının projeksiyonda hâlâ dolu olduğunu doğrular (aşırı redaksiyon yok).
- Depodaki canlı `workspace.tasks[0].advanced.external_service_api_key` değerinin
  korunduğunu doğrular (tarama için kimlik bilgisi kaybolmuyor).

## Varyant taraması

```text
grep -rn "serde_json::to_value(task\|to_value(&task" src/api.rs src/task_commands.rs
```

- `src/api.rs:1985` → `/api/export` (zaten redakte).
- `src/api.rs:2602` → workspace projeksiyonu (bu bulgu, düzeltildi).
- `src/api.rs:1065` → `/api/scan/preview` yanıtı; **POST + token zorunlu** ve
  yalnızca istemcinin az önce gönderdiği gövdeyi yansıtır (yeni sır ifşası yok).
- `src/report.rs:1036` → HTML/PDF (zaten redakte).
- `src/backup.rs:create` → şifreli yedek; sır kasıtlı olarak korunur
  (`audit.passwords` temizlenir, sağlayıcı anahtarı AES-256-GCM gövdesinde kalır).
- `/api/state?view=summary` → `workspace_summary_task_value`; `advanced` içermez.

Kalan örnek: 0.

## Düzeltme sonrası doğrulama

- RED → GREEN: `docs/audit/remediation/AUD-0012/{red.txt,green.txt}`.
- İlgili API testleri: 72 passed / 0 failed
  (`docs/audit/remediation/AUD-0012/related-api-tests.log`).
- Tam paket: `docs/audit/remediation/AUD-0012/full-suite.log`.
- `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`:
  `docs/audit/artifacts/round10-20261114/quality.log`.

## Kalan risk / karar

- Karar: **başarılı (yerel RED/GREEN + tam paket)**; bağımsız dış doğrulama yok,
  bu nedenle `fix_proposed` (V1–V9 bağımsız Verifier kapanışı bekliyor).
- Daha önce üretilmiş export dosyaları geriye dönük temizlenmedi.
- `Advanced::Options` içinde gelecekte eklenecek her yeni sır alanı yine çağrı
  bazlı redaksiyona bağlı; tip düzeyinde `Secret<String>` ayrımı önerilir
  (`10-consolidated-roadmap.md`).
- Çaba: S
