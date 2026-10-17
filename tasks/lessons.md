# Lessons

## Host liveness false positives (2026-10-17)

- Never treat TCP connection refused/reset or kernel ARP neighbor rows as proof that a host is alive. On a LAN those signals appear for empty addresses and invent inventory (e.g. ~43 “assets” mid-/24 liveness).
- Confirmation must be ICMP echo with a correlated nonce, or a completed TCP handshake to an open port only.
- Unconfirmed addresses must skip the port sweep and must not be added to the asset list.
- Keep the gate fast with short timeouts and bounded parallel workers; do not trade confirmation strictness for speed.
