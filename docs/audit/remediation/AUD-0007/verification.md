# AUD-0007 Round10 addendum — 2026-11-14

[DOĞRULANDI] **F6/V4 varyant taraması tüm repoya genişletildi.** Düzeltme yalnız `src/web.rs` içindeki iki yolu kapsamıyor; depodaki **tüm** curl çağrıları kontrol edildi:

| Dosya | Satır | `--disable` ilk argüman mı |
|---|---|---|
| `src/web.rs` | 182, 841, 1388 | ✅ |
| `src/epss.rs` | 23 | ✅ |
| `src/integrations.rs` | 51 | ✅ |
| `src/nvd_mirror.rs` | 658 | ✅ |
| `src/osv.rs` | 334 | ✅ |
| `src/vuln_intel.rs` | 42 | ✅ |
| `src/operations_worker.rs` | 43 | ✅ |

Sonuç: **9 çağrı / 7 dosya, 9'u da `--disable` ile başlıyor. Kalan örnek: 0.** Kanıt: `variant-sweep-round10.txt`.

[DOĞRULANDI] **F7 kalıcı koruma kuralı eklendi:** `scripts/audit/variant_sweep.py::sweep_curl_disable()`. `/tmp` üzerinde mutasyon testi yapıldı: `--disable` olmadan yazılmış sentetik bir çağrı **1 hit** olarak raporlandı, yani kural gerçekten ölçüyor. `bash scripts/audit/variant_sweep.sh` → `curl invocations prefixed with --disable  9 reviewed, clean`.

[DOĞRULANAMADI] Bu, kör nokta taramasını kapatır (V4/F6/F7 kısmen) ama **V1–V3/V5/V9 yeniden koşusunun yerine geçmez**. Önceki `INCONCLUSIVE` kararı ve `fix_proposed` durumu değişmiyor; tam kapanış için davranışsal RED→GREEN yeniden üretimi ve taze doğrulayıcı gerekir.

# AUD-0007 Round8 current verification — 2026-11-13

[DOĞRULANDI] Supplemental current evidence: Additional fresh-context same-parent verifier replays saved original/current/original real-curl/mock-feed groups with active allowed-target controls; eight variant contexts collected, not eight independent vulnerabilities. Original HOME/rustup build setup failure retained and excluded. Current source/guards remain unchanged; no global CI/independent external closure.

[DOĞRULANDI] Fresh full suite includes real-curl/mock-command regressions and positive selected target controls; earlier separate limited verifier retained. No fresh whole-protocol claim.

[DOĞRULANAMADI] Complete V1–V9 verdict remains INCONCLUSIVE; no verified_closed. Current per-step evidence: ../../artifacts/round8-20261113/verification-matrix.json. Same-parent delegated review is not independent external verification. Earlier decisions below are historical, including any obsolete “no fix” statements.

## Historical package retained

# AUD-0007 — current verification limits

[DOĞRULANDI] Separate limited verifier evidence in verifier/. This is a same-parent context, not an external fresh full audit; consult its actual report for tested variants. Real-curl and mock-command controls are explicitly distinguished. Parent does not upgrade its result to full V1–V9 PASS. 

[DOĞRULANAMADI] V6 full acceptance a11y/benchmark/CI and complete V7 control re-audit/V9 verdict not met. Verdict INCONCLUSIVE; fix_proposed, not verified_closed. Actual local outputs in fix-record.md and ../../artifacts/followup-20261113/checks.json.

[DOĞRULANDI] Independently authored package: verifier/verification.md and result.json — original6 failures, fixed6 passes,8 additional live context/method cases; V9 remains INCONCLUSIVE. Verifier raw source binding predates one formatting-only argument-array collapse; parent proof and subsequent targeted tests/Clippy: ../../artifacts/followup-20261113/verifier-source-format-note.md and format-only-proof.json. This does not relabel a previous snapshot as a fresh final-byte review.
