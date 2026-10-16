# Connected services

## FOFA

The Connected services page can query the FOFA Search API and perform domain searches such as `domain="example.com"`. Cumo requests at most 100 rows and only asks for host, IP, port and title. FOFA credentials are submitted to the local Cumo API, passed to the `curl` process through standard input, and are not saved in the workspace or logs. The request is HTTPS-only, has a 20-second timeout and a 1 MiB response cap.

Results are escaped and shown for review. Selecting rows stages their host/IP values in a new scan form; it does not create or start a scan. Confirm that each target is in scope before submitting the scan. FOFA access, account permissions and quota are controlled by FOFA. Cumo does not validate ownership of returned assets.

## Other services

Remote Cumo server management, product account/licensing flows, marketplace operations and AI providers/task-center calls are not implemented. The supplied workspace contains no documented service endpoints, authentication contract or test credentials for those systems. Cumo reports this limitation instead of simulating successful connections or persisting credentials without a supported secret store.
