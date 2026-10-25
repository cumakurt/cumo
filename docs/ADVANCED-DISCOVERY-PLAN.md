# Advanced discovery implementation plan

All implementations are native Rust and use CUMO's selected targets, ports,
interface, bounded concurrency, cancellation and persisted evidence model.

1. **Preflight and timing:** expose a read-only capability preview; measure per-host
   RTT and variance, use bounded timeouts/retries and keep the configured rate as
   a ceiling. Report the effective transport and unavailable capabilities.
2. **Port outcomes:** retain correlated positive, reset and ICMP rejection reasons;
   distinguish closed, filtered, silent and operational errors without interpreting
   silence as closed. Preserve legacy coverage consumers.
3. **Service discovery:** recognize passive greetings on arbitrary ports and apply
   bounded, non-authenticating protocol negotiation when initial evidence narrows
   the protocol. Preserve existing web and service adapters.
4. **OS evidence:** combine independent TCP-stack, service and authorized inventory
   signals, expose candidates and conflicts, and avoid treating repeated packets as
   independent confirmation of an installed OS/version.
5. **UDP:** add correlated, bounded SNMP engine discovery, IKE and QUIC version
   negotiation; retain explicit unknown/error states and peer correlation.
6. **Local/IPv6 discovery:** actively resolve only explicit on-link IPv4/IPv6 targets
   through kernel neighbor solicitation; require a fresh usable neighbor state and
   expose MAC/interface evidence. Never expand an IPv6 subnet automatically.
7. **Network paths:** optional bounded IPv4/IPv6 UDP path probing with exact quote
   correlation, per-hop RTT and explicit gaps; scope authorizes only the destination,
   intermediate routers are observed and are never recursively scanned.
8. **Product integration:** scan controls and preflight preview in Scan tasks,
   evidence/candidates/path visualization in existing asset/analysis views, additive
   serialization with import validation and export/report support.
9. **Validation:** deterministic parsers/state-machine tests, loopback integration
   fixtures, policy/cancellation tests, UI contracts, formatter, full Rust tests,
   Clippy and release build. Live packet tests require available raw-socket rights;
   unavailable rights must produce explicit coverage rather than invented results.

Completion is recorded below after implementation and validation.


## Implementation status

The first native delivery implements the bounded discovery/check behavior described
in [NATIVE-PROTOCOL-CHECKS.md](NATIVE-PROTOCOL-CHECKS.md): preflight, adaptive socket
cadence/RTT, raw retry and response reasons, greeting/negotiation reuse, OS candidates,
three additional UDP protocols, kernel neighbor resolution, optional network paths,
extended TLS/HTTP checks, Redis/Memcached metadata checks, UI/evidence integration
and regression tests.

Remaining depth is explicit: packet-transport per-host RTT adaptation, broader
protocol/OS reference coverage and the full requested 619-behavior library are not
complete. Its migration stages and validation prerequisites are recorded in the
linked document. No unsupported entry is presented as a working check.
