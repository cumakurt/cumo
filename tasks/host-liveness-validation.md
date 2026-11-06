# Normal scan host-liveness validation

## Verified behavior

With `advanced.host_liveness` enabled (the default), `run_task` resolves the scope, calls `confirm_alive_hosts`, then passes only that returned host list to `discover_open`. Neighbor/traceroute follow the confirmed scope. Separate optional advanced discovery, including UDP-only responders, can still assess the resolved scope; it is not the main TCP port sweep. Disabling the gate makes every resolved target eligible for the TCP sweep.

## Changes

- Correlated ICMP and up to four selected TCP ports now race concurrently. A positive echo or completed TCP handshake cancels silent peer waits, including probes queued behind rate/concurrency permits. Linux socket waits check cancellation in 20 ms slices; existing rate, concurrency and central-policy enforcement remain in place.
- Removed serial ICMP waits and the in-host sleep/retry before TCP could begin. Retries now belong to the bounded host scheduler: 32 host workers initially, 16 on retries. Existing conservative per-attempt timeouts remain unchanged.
- Every unconfirmed host receives the first retry. Previously, the presence of any ARP hints caused other uncached hosts to be excluded from retries. Further retries can use neighbor hints but never treat them as positive confirmation.
- Explicit URL ports are used directly during liveness checks instead of being lost in a shared four-port sample.
- ICMP validation requires the actual peer address, echo reply type/code, the kernel-selected ping-socket identifier, sequence number and exact 8-byte random payload. IPv4 checksum validation rejects malformed data. The nonce comes from OS randomness, without a predictable fallback. IPv6 checksum/source handling still benefits from the kernel ICMP socket.
- Unspecified, multicast and global broadcast addresses cannot become live unicast assets. Refused/reset TCP outcomes and cached ARP hints remain unconfirmed. Silence never means proven offline.
- Progress bookkeeping batches a host's completed probe work in one store update, preserving persistence-boundary handling. Retry phases are explicitly labeled.
- Updated the scan-form explanation and README to reflect concurrent discovery.

## Validation

64 tests passed across `advanced::tests` (16), `scanner::tests` filter (38, including 16 existing Web Scan integration tests), `net_policy::tests` (3), and `scan_runtime::live::tests` (7). The timing benchmark is normally ignored and was also executed explicitly.

Coverage includes genuine IPv4/IPv6 echo replies on loopback, open/closed TCP endpoints, mismatched peers/identifiers/nonces, bad checksums and extra bytes, rejected non-unicast targets, cancellation, live pacing, retry coverage and an end-to-end gate-to-port-sweep scenario. That scenario confirms one real listening URL target, rejects a reset-only address, and checks that only the confirmed target is inventoried/scanned using its explicit URL port.

The 154-view UI contract passed; offline build, changed-module formatting and `git diff --check` passed. There remains a pre-existing unused test-field warning in Web Scan redirect tests. No external target or production network was scanned.

## Controlled timing measurement

The benchmark models silent ICMP, three silent TCP probes and one TCP success after 5 ms. The sequential baseline follows the old scheduling pattern (two echo waits, 150 ms spacing and waiting for TCP peers); the concurrent measurement executes the new production racing helper with simulated probe callbacks. This measures scheduling and cancellation behavior, not an actual LAN scan or a universal network speedup.

Five runs in milliseconds (sequential / concurrent): 510.51 / 7.84; 510.63 / 7.63; 510.54 / 7.61; 510.50 / 7.17; 510.73 / 8.47. Median: 510.54 ms / 7.63 ms. Real timing depends on RTT, packet loss, neighbor resolution, scope and configured pacing.

## Accuracy limits

A valid echo or handshake proves that a network endpoint answered for the address. It does not authenticate a physical device or rule out a transparent proxy, firewall or SYN proxy. Absolute zero false positives cannot be guaranteed over arbitrary networks. Likewise, a four-port precheck can miss a live host when ICMP is filtered and its only service lies outside the sample; the result remains unconfirmed and the full-coverage option is to disable the gate.

Protocol references: [RFC 792 echo semantics](https://www.rfc-editor.org/rfc/rfc792.html), [RFC 4443 ICMPv6](https://www.rfc-editor.org/rfc/rfc4443.html), and [Nmap's discussion of proxy ARP and host discovery](https://nmap.org/book/man-host-discovery.html).
