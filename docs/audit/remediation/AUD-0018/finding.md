# AUD-0018 — No hash-chained audit log exists, so "zero out-of-scope requests" is unprovable

- **Faz / Kategori:** Faz 4 / Kanıt ve log güvenilirliği
- **Önem:** P2
- **Güven:** [DOĞRULANDI]
- **Konum:** yok — yetenek eksik; `scripts/audit/audit_log_verify.py` `UNAVAILABLE` döner
- **İlgili kontrol ID'leri:** E-07, ET-05, ET-06, E-06, G5

## Kanıt

```text
$ python3 scripts/audit/audit_log_verify.py
audit-log-verify: UNAVAILABLE  (exit 2)
```

`grep -rn "audit_log\|hash_chain\|prev_hash" src/` → bu turdan önce **0 eşleşme**.
Plan Bölüm 8.1, giden **her** isteğin append-only, hash-zincirli kaydını zorunlu
tutuyor; ET-05 ("audit log'dan scope dışı istek sorgusu → sıfır sonuç **ve** zincir
doğrulaması geçer") ve ET-06 ("kayıt elle değiştirilir → doğrulama aracı yakalar")
bu olmadan çalıştırılamaz. Bugün kapsam iddiası yalnız **çalıştırma başına fixture
dinleyicileriyle** gösteriliyor; kalıcı ve değiştirilemez kanıt yok.

## Etki

- G5 (şeffaflık) ve G2'nin "replay/kanıt" ayağı bu eksiklik yüzünden açılamaz.
- "Scope dışı istek = 0" iddiası, istek atan her yeni kod yolu eklendiğinde
  yeniden kanıtlanmak zorunda; merkezi kayıt olmadan bu sürdürülemez.
- Değiştirilemezlik kanıtı olmadığı için bir hata sonradan fark edilse bile
  "o koşuda ne gönderildi" sorusu güvenilir biçimde yanıtlanamıyor.

## Kök neden

Beş neden:

1. İstek yolları (native HTTP, curl, tarayıcı broker, OOB) ayrı ayrı gelişti;
   hiçbirinde ortak bir kayıt borusu yok.
2. Kapsam kararı `policy::allows` içinde üretiliyor ama **döndürülmüyor**;
   yalnız `bool`. Kararın gerekçesi kaydedilemiyor.
3. Kanıt deposu bulgu bazlı (`http_evidence`), istek bazlı değil.
4. Log altyapısı görev başına 1000 satırlık metin halkası (`task_log`), zincir yok.
5. Hiçbir test "log kurcalanırsa yakalanır" senaryosunu ölçmüyordu.

## Bu turda yapılan (kısmi, dürüst)

[DOĞRULANDI] **Zincir ilkeli (hash-chain primitive) eklendi:** `src/audit_chain.rs`,
**9 test**, clippy temiz.

| Yetenek | Davranış |
|---|---|
| `RequestRecord` | sabit alan sırası: `at, scan_id, module_id, method, origin, path, scope_decision, status, bytes` |
| Kanonik kodlama | uzunluk-önekli `name=len:value;` — alan sınırı karışması imkânsız |
| `append(previous, record)` | `hash = sha256(previous ‖ canonical(record))`, 64 hex |
| `verify(&[ChainedRecord])` | bağ ve hash zinciri; bozulma indeksi ile raporlanır |
| `out_of_scope` | `scope_decision != "allowed"` kayıtlarının konumları |
| `to_jsonl` / `from_jsonl` | doğrulayıcı betiğin okuduğu format |
| Doğrulama | alan uzunluğu/kontrol karakteri, `scope_decision` beyaz listesi, büyük harf HTTP metodu, ≤1M kayıt |

Kurcalama testleri: **payload düzenleme**, **tek hash'i yeniden hesaplama**,
**orta kayıt silme**, **sıra değiştirme** — dördü de yakalanıyor.

[DOĞRULANDI] **Python doğrulayıcı aynı formata bağlandı ve gerçek fixture'larla test edildi:**

```text
temiz zincir        -> PASS — 2 records verified; out-of-scope requests: 0        (exit 0)
bir "denied" kayıt  -> PASS — 3 records verified; out-of-scope requests: 1        (exit 1)
kurcalanmış kayıt   -> FAIL — record 0 hash mismatch (chain broken)               (exit 1)
log yok             -> UNAVAILABLE                                                (exit 2)
```

Kanıt: `artifacts/round10-20261114/audit-chain-tool.log`.

## Neden kapatılmadı — needs_human

Zinciri **istek yollarına bağlamak** her giden isteğe I/O ve paylaşılan bir sink
ekler. Plan Bölüm 17.11 bunu korumalı yol sayıyor (audit log = mimari değişiklik,
Seviye C). Ayrıca iki tasarım kararı gerekiyor:

1. **Sink nerede?** Süreç-içi `Mutex<Vec<ChainedRecord>>` (bellek şişer) mi,
   append-only dosya mı, yoksa ikisi (bellek + periyodik flush)?
2. **Dış çapa (anchor).** Tam yeniden yazma saldırısını yakalamak için zincirin
   son hash'i dışarıya (ör. imzalı bir dosya, ayrı bir makine) yazılmalı. Bu
   primitive bunu **iddia etmiyor**; belgelenmiş sınırıdır.

Bu iki karar verilmeden bağlama yapılırsa, yanlış yere yazılan bir zincir
"kanıt var" izlenimi üretir — boşluktan daha kötü.

## Önerilen düzeltme (onay sonrası)

```text
1. Karar noktası: policy::allows -> Decision { allowed: bool, reason: &'static str }
2. Sink: workspace başına append-only NDJSON + in-memory son N kayıt
3. Her istek: append() başarısızsa istek GÖNDERİLMEZ (fail-closed)
4. Kapanışta: son hash imzalanıp ayrı dosyaya yazılır (dış çapa)
5. ET-05/ET-06 testleri: sorgu + kurcalama + silme + yazma hatası
6. `gate.sh wave` bu betiği zorunlu adım yapar (bugün UNAVAILABLE -> FAIL)
```

## Regresyon testi

Zincir için 9 test mevcut. Bağlama sonrası eklenecekler:
`et05_no_out_of_scope_request_in_a_real_scan`,
`et06_edited_log_is_detected_end_to_end`,
`request_is_not_sent_when_the_audit_append_fails`.

## Çaba / kalan risk

Çaba: **M** (bağlama + sink + çapa). Kalan risk: bugün kapsam kanıtı yalnız
koşu-bazlı fixture'lara dayanıyor ve bu, yeni bir istek yolu eklendiğinde
sessizce eskimiş olabilir.
