# Safe attack-surface implementation plan

Extend Cumo's native scanner, service inventory, evidence-based CVE matcher and existing Analysis/Attack surface view. The safe profile bypasses web screenshots, body collection, exposure-file requests, credential auditing, external templates and remote commands. Explicit per-task profiles retain their scope, protocol hints and limits.

1. Preview and validate target/port scope, then queue one native socket scan. Pin each subsequent protocol exchange to the IP resolved by that scan. Enforce bounded serial protocol work with no redirects, referrals or unapproved dynamic-port connections.
2. Store minimal typed observations from FTP, SSH, LDAP/LDAPS, RPC/WMI, NFS, SMB, RDP, VNC, WinRM and MSSQL negotiation. Treat a conventional port as a possible service until protocol evidence arrives. Unsupported authenticated checks remain explicitly not assessed.
3. Add AD batching to IP/subnet discovery and associate DC/domain relationships only when RootDSE supplies AD capability evidence. Keep every batch in one durable report.
4. Extend the existing Analysis attack-surface tab with filtered, selectable relationships and an explainable issue-based score. Open ports and unknown controls contribute no invented risk points. Keep exposure to the public internet unknown unless explicitly measured.
5. Export the filtered model as JSON; retain existing CSV/HTML/PDF task reporting. Verify protocol fixtures, scope rejection, malformed responses, limits, redaction and UI behavior without a real target network.
