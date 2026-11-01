# HTTP/2 transport capability

This increment adds a bounded, read-only ALPN capability probe for HTTP/2
transport selection. It is intentionally narrower than HTTP/2 support.

## Scope

Implemented:

- one TLS handshake per probe against a pinned endpoint, using the existing
  `net_policy` interface binding, TLS stack, absolute deadline and cooperative
  cancellation;
- ALPN offer `["h2", "http/1.1"]` and recording of the negotiated label
  (`h2`, `http/1.1`, `none`);
- closing the socket immediately after the handshake, without sending any
  application bytes;
- an explicit transport classification and a bounded `ResultRow` observation
  with rule id `native-http2-alpn`, severity `info`.

Not implemented:

- HTTP/2 request framing (connection preface, SETTINGS, streams, HPACK,
  flow control, response parsing);
- HTTP/3 or QUIC;
- cleartext HTTP/2 (`h2c`) upgrades or prior-knowledge HTTP/2.

Plaintext endpoints are reported as `not_applicable`; no `h2c` behavior is
guessed.

## Classification

| Classification | Meaning |
| --- | --- |
| `http2_capable_unassessed` | ALPN selected `h2`. Request framing was not exercised, so the service is not proven to answer HTTP/2 requests. |
| `http1` | ALPN selected `http/1.1` or selected no protocol. `h2` was not chosen. This probe does not send an HTTP/1.1 request. |
| `unassessed` | The probe failed, timed out or was cancelled. No capability is claimed. |
| `not_applicable` | The endpoint is plaintext, so ALPN does not apply. |

`http2_capable_unassessed` is not a support statement and no response is
reported for it. A failed or cancelled probe is never converted into a
negative capability result.

## No silent downgrade

HTTP/1.1 framing must never be written over a connection that negotiated
`h2`. The module exposes `http1_framing_permitted`, which permits HTTP/1.1
framing only for `http1` and `not_applicable` transports. A selection of `h2`
or an unassessed transport blocks HTTP/1.1 framing. The current probe does not
send application bytes on any transport.

## Evidence bounds

The observation contains only the negotiated protocol label and counters
(`connection attempts`, `completed TLS handshakes`, `transport
classification`). It contains no headers, bodies, certificates or host names.
Details and evidence follow the existing `protocol_checks::ResultRow` limits.

## Future work

A later increment would add HTTP/2 request framing as a distinct transport:
a fresh connection per request, bounded preface/SETTINGS exchange, bounded
HPACK decoding, a single request stream, bounded response accumulation and
explicit typed outcomes. That increment must keep `http2_capable_unassessed`
until an HTTP/2 response is actually validated, and must not reuse this
capability probe's connection for HTTP/1.1 bytes.

The scanner wiring for this probe is also a follow-up; the module currently
exposes the primitive and its classification contract.
