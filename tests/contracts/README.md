# Stdio API regression contracts

These JSON files are inert requests and expected responses consumed by the Rust `cumo-dev smoke` runner. They preserve the passing pre-migration CLI checks for native evidence, previews, option validation, task logs, derived web-finding context and restart persistence. They never execute Python or start scan workers.

A `start` step restarts the product against the same temporary workspace. `$bind` captures a generated identifier, `{{idN}}` references the same value later, `$subset` selects explicitly reviewed state fields, `$type` permits declared timestamp/capability variation, and `$one_of` permits Socket/Pcap availability. Other fields, order, array length, error text and persisted data are compared exactly, with the failing JSON path reported.

Update a contract only for an intentional API change. Retain negative cases and relationships across restarts. Do not relax an unexpected mismatch to an unconstrained type. `web-config.json` is configuration input for separately implemented Rust web-scanner checks. Askpass, current web limits, live identity/CSRF/cookies, secret non-retention and installer update behavior have explicit Rust assertions in `tools/dev/`.
