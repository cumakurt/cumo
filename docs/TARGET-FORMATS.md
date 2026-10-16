# Target formats

Tasks accept IPv4/IPv6 addresses, ASCII domains, HTTP(S) URLs, CIDRs, dotted IPv4 netmasks, IP ranges and IPv4 wildcards/octet ranges. Separate expressions with whitespace or commas; commas inside a URL remain part of that URL. URL scheme, explicit/default port, path and query remain scoped to that target.

Examples:

```text
192.168.1.0/23
192.168.1.0/255.255.254.0
192.168.0.1-192.168.1.254
192.168.1.10-80
192.168.0-1.*
192.168.*.*
2001:db8::/112
2001:db8::1-2001:db8::ff
internal.example.com
https://[2001:db8::1]:8443/app?q=a,b
```

`192.168.1.0/23` normalizes to `192.168.0.0/23` and yields 510 usable addresses, from `192.168.0.1` through `192.168.1.254`. It does not start a /23 at the supplied host address. IPv4 CIDRs through /30 omit network/broadcast addresses; /31 and /32 include every address. IPv6, ranges and wildcard patterns include every explicit address.

IPv4 accepts prefixes /0–/32 and IPv6 /0–/128, but a task has a maximum of 65,536 expanded identities after exclusions. Thus a full IPv4 /16 or IPv6 /112 fits, while an unexcluded /8 or /64 returns a capacity error. Large scopes are counted as intervals before enumeration, preventing huge allocations. Up to 65,536 input expressions and 1 MiB of target text are accepted. Sparse wildcard patterns are additionally bounded to 65,536 generated intervals.

Exclusions support the same syntax. Exclusion CIDRs cover all addresses, including network/broadcast boundaries, and are subtracted before capacity checks. A broad excluded subnet need not be enumerated. Domain exclusions also exclude URLs with that exact host; URL exclusions remove only their canonical scheme/port/path identity. Domain exclusions do not resolve DNS aliases. Link-local IPv6 zone identifiers remain unsupported and return an explicit error; interface selection uses the existing task settings.

Port lists are shared during discovery instead of copied for every target. Each target uses a deterministic permutation of the shared list, visiting every chosen port exactly once. URL port overrides remain separate. Task queueing/export/import tests use the API directly without starting network workers.
