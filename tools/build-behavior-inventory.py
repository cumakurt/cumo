# SPDX-License-Identifier: AGPL-3.0-only
"""Inventory reference behavior metadata without copying or executing script code."""
import argparse
import hashlib
import json
from pathlib import Path
import re

# A mapping means related functionality exists; it never establishes full parity.
PARTIAL = {
    'ftp-anon': ('native_ftp/native_inventory', 'Single anonymous-only control fallback after SYST 503/530, TLS negotiation and typed USER/PASS/QUIT outcomes without supplied secrets or retries; actual directory/file listing, writable-marker interpretation and data-channel authorization remain pending; no PORT/PASV/EPSV, data connection, transfer, write or returned endpoint'),
    'nrpe-enum': ('native_nrpe/native_inventory/service_probe', 'Only fixed built-in _NRPE_CHECK daemon version query, complete wire v4 or explicit v2 frames and CRC32; default candidate TLS preserved with no downgrade/plaintext/anonymous-cipher fallback. Configured plugin/command enumeration and execution, system/load/process/user checks and effective command authorization remain pending; no plugin name, argument, shell expression, credential or returned target'),
    'iscsi-info': ('native_iscsi/native_inventory/service_probe', 'Pinned fresh discovery-only two-stage explicit None/no-digest login, correlated single final SendTargets response and best-effort logout, bounded ASCII target names/portals and partial profile preservation; no normal target login, CHAP/password, SCSI/LUN/data operation or returned target, multi-PDU negotiation/text and effective target authentication remain unassessed'),
    'smb-os-discovery': ('native_smb/native_smb_ntlm/native_spnego/native_ntlm', 'At most one same-socket credential-free Type-1/Type-2 metadata attempt after accepted SMB2/3 negotiation explicitly advertises NTLM; correlated complete setup/SPNEGO framing and challenge redaction, names/version/time remain unverified advertisements; SMB1 NativeOS/NativeLANManager, authenticated inventory and installed-OS proof remain pending, no Type-3/share/file/returned endpoint'),
    'rmi-dumpregistry': ('native_rmi/native_inventory', 'Pinned JRMP SingleOp Registry.list and strict bounded String-array response only, modified UTF-8, class/handle allowlist, no Java class loading or execution; bindings are advertised metadata, object lookup/interface/classpath/reference enumeration remains pending, no arbitrary call, mutation, DGC, callback or returned endpoint'),
    'xdmcp-discover': ('native_xdmcp/native_udp', 'Pinned unicast Query only with complete expected Willing/Unwilling framing and no offered authentication names; session creation, authentication/authorization mechanism enumeration and authorization material remain unassessed; no Request/Manage/session allocation or cookie acquisition'),
    'dicom-info': ('native_dicom/native_inventory', 'Bounded selected Verification association implementation/max-length metadata; full SOP-class and transfer-syntax enumeration remains pending; association metadata does not prove permission for image or patient operations'),
    'http-title': ('web', 'Exact scoped URL title; reference redirect behavior is intentionally not reproduced'),
    'http-methods': ('native_http', 'Advertised methods only; method execution is not attempted'),
    'http-cookie-flags': ('native_http', 'Flags from bounded scoped responses; cookie values are never retained'),
    'http-security-headers': ('native_http', 'Header presence inventory; policy semantics require separate assessment'),
    'http-cors': ('native_http', 'One fixed diagnostic origin; authenticated content is not requested'),
    'http-git': ('native_http', 'One bounded GET of /.git/HEAD and symbolic-ref indicator only; repository object, pack and configuration inventory remains pending; no repository download'),
    'http-cross-domain-policy': ('native_http', 'Bounded wildcard metadata indicator'),
    'ssl-cert': ('tls', 'Observed certificate SHA-256, subject, issuer, validity and name-match metadata; public-key algorithm/size, serial, signature algorithm and complete extension presentation remain pending'),
    'ssl-enum-ciphers': ('protocol_checks', 'Selected cipher profiles; exhaustive enumeration remains pending'),
    'smb-protocols': ('safe_scan/native_smb', 'Five direct-TCP SMB2/3 dialect attempts plus one NetBIOS-session SMB1 negotiation on TCP/139 with a fixed four-dialect offer, positive session confirmation and bounded NT LM 0.12 reply; selected dialect and security-mode advertisements only, no session setup, credential, tree/file access or enforcement inference. NetBIOS name resolution/called-name, down-level reply layouts and authenticated session policy remain pending'),
    'rdp-enum-encryption': ('safe_scan', 'NLA/TLS negotiation; exhaustive security-layer coverage remains pending'),
    'nfs-showmount': ('safe_scan', 'Selected TCP/20048 mount EXPORT response counts only; TCP/111 queries NFS GETPORT without following returned ports. Export path/client-policy presentation and mountd discovery remain pending; no mount or file access'),
    'ms-sql-info': ('safe_scan', 'Selected TDS pre-login version/encryption advertisements; release/service-pack mapping and consolidated instance/named-pipe discovery remain pending; authenticated SQL inventory is a separate workflow'),
    'redis-info': ('native_datastore', 'One bounded INFO server response retaining redis_version only; other Server fields and INFO sections remain pending; no keys or configuration read'),
    'ike-version': ('datagram_discovery', 'Correlated IKEv1 Main Mode SA (3DES-CBC/AES-128-CBC, SHA-1, PSK, group 2) and IKEv2 SA-init responses on one connected selected-peer socket, exact cookie/exchange/length/SA-attribute parsing; version and numeric protocol/encryption advertisements only. Aggressive mode, other encryption/hash/auth/group combinations, policy strength, PSK/certificate validity, peer identity, NAT-T negotiation, fragmentation, phase 2 and key derivation remain pending'),
}

# Completed bounded CUMO workflows, each with a real native request/result path.
# This does not assert compatibility with the reference command-line interface.
IMPLEMENTED = {
    'banner': ('native_banner/observe', 'native-banner', 'Existing unauthenticated selected TCP greeting fragment, bounded length/text framing measurements only; arbitrary text/binary challenges discarded, no new connection/request or identity/availability/CVE proof'),
    'fingerprint-strings': ('native_banner/observe', 'native-fingerprint-strings', 'Same existing pre-authentication read, bounded printable-run measurements and exact allowlisted literals only; no arbitrary strings, version/path/secret retention, extra probe or installed-product/protocol/OS inference'),
    'ssl-date': ('native_tls_clock/tls/observe', 'native-tls-random-time', 'Existing legacy TLS public ServerRandom prefix candidate within fixed one-day local window, TLS1.3/missing/implausible prefixes unassessed; no trusted server clock/skew, saved-offset correlation, raw random/master secret, extra handshake or application request'),
    'ajp-auth': ('native_ajp_context/native_ajp/native_inventory', 'native-ajp-auth', 'Origin/proxy schemes from existing fully framed root AJP HEAD, strict shared challenge grammar; realm/nonce/token values discarded, no extra request, credential, connector-secret guessing, access-enforcement/bypass or vulnerability claim'),
    'ajp-request': ('native_ajp_context/native_ajp/native_inventory', 'native-ajp-request', 'Current successful supported-media root HEAD gates one root-only AJP GET, complete frames/end-response with bounded type/size/JSON-XML shape measurements; content discarded, no attributes/include/file/query/credentials/write/followup or access/CVE proof'),
    'http-affiliate-id': ('native_web_inventory/observe', 'native-http-affiliate-identifiers', 'Existing complete selected HTML typed Analytics/AdSense identifier-shaped literals, bounded occurrences/first16 ads; no script execution, runtime tracking/ownership/equivalence proof, Amazon/shortened-link fetch, third-party or new target'),
    'hartip-info': ('native_hartip/native_inventory/service_probe', 'native-hartip-info', 'Pinned bounded legacy v1 short session, correlated universal Command0 with typed IP/PDU lengths/IDs/checksum and explicit close; numeric type/revision ads only, no uniqueID/tag/process value/control/write/credential/target follow or installed-OS/CVE proof'),
    'http-grep': ('native_web_inventory/observe', 'native-http-grep', 'Existing complete selected HTML visible-text built-in email-shape/IP-literal candidate counts only; values/snippets discarded, comments/attributes/raw-text excluded, no arbitrary regex, crawl, recipient/host lookup or global absence/security conclusion'),
    'knx-gateway-discover': ('native_knx_gateway/native_knx/native_udp', 'native-knx-gateway-search', 'Current selected Description reply gates directed same-socket Search, strict HPAI and shared mandatory-DIB parser; bounded device/family ads only, failure preserves Description, no multicast/broadcast/tunnel/bus/control/advertised-endpoint follow or identity/CVE proof'),
    'http-wordpress-enum': ('native_web_inventory/observe', 'native-http-wordpress-components', 'Existing complete selected HTML real same-origin resource/link plugin/theme slug advertisements, first16 each; inert/raw-text/foreign/base/template/encoded/dot contexts excluded, no wordlist, fetch, installed/enabled component, version/patch/CVE proof'),
    'ncp-serverinfo': ('native_ncp/native_inventory/service_probe', 'native-ncp-server-info', 'Pinned unauthenticated owned NCP slot, fixed GetFileServerInfo23/17 and explicit own-slot destruction; strict TCP signature/length/sequence/task/full16bit connection correlation, bounded names/numeric ads, no NDS/user/tree/volume/file/login/control or OS/CVE proof'),
    'afp-showmount': ('native_afp_volumes/native_afp/scanner/advanced', 'native-afp-volumes', 'Explicit afp_guest_inventory opt-in plus current supported status/NoUserAuthent ad gates bounded guest session/GetSrvrParms names/flags/logout/close; first16 of max64 ads, no supplied/stored credentials, volume mount/open, permission/file/directory access or effective-authorization proof'),
    'http-waf-fingerprint': ('native_waf_advertisements/native_http_context/native_http/observe', 'native-http-waf-advertisements', 'Passive exact attributed selected edge-security vendor/header advertisements, duplicate/ambiguous sources excluded and IDs discarded; generic CDN not WAF proof, no attack request/challenge/credential replay, active blocking/enforcement/bypass or installed-product/CVE claim'),
    'servicetags': ('native_service_tags/native_udp', 'native-service-tags-discovery', 'One pinned bounded UDP PROBE discoverer reply with URN shape and numeric listener-port validation, uniqueURN discarded; no listener/TCP/HTTP or target follow, broadcast, OS/hardware/system/product tag inventory, identity or vulnerability proof'),
    'http-mobileversion-checker': ('native_mobile/native_http', 'native-http-mobile-context', 'Current VaryUserAgent and valid selected HEAD gates one exact-URI same-peer fixed-mobile HEAD with identical Origin context; status/Location relation only, raw destinations/query discarded, no redirect/body/newtarget or mobile-site/rendering/causal-policy/bypass proof'),
    'http-wordpress-users': ('native_cms_users/native_http', 'native-http-wordpress-users', 'Only explicitly selected wp-json/wp/v2/users GET, strict complete typed duplicate-free JSON and unique author slugs, max128/first16; IDs/profiles/mail/links/credentials discarded, no guessing/pagination/login/followup or verified login/account/access/CVE claim'),
    'iec-identify': ('native_iec104/native_inventory/service_probe', 'native-iec104-link-test', 'Pinned six-byte TESTFR ACT/complete U-format CON compatibility only, original deadline/cancel, no STARTDT/STOPDT/interrogation/ASDU/process value/clock/control or device-identity/OS/trust/vulnerability inference'),
    'http-drupal-enum-users': ('native_cms_users/native_http', 'native-http-drupal-users', 'Only explicitly selected jsonapi/user/user GET with strict typed user--user resources, unique IDs/names and bounded ads; IDs/mail/hash/links/relationships discarded, no guessing/pagination/login/mutation/returnedtarget or account/privilege/access/vulnerability proof'),
    'openwebnet-discovery': ('native_openwebnet/native_inventory/service_probe', 'native-openwebnet-info', 'Bounded pinned admitted command session and only fixed WHO13 gateway identity dimensions15/16/23 with matching numeric response plus ACK; challenge stops, NACK/partial explicit, no monitor/password/object/state/scenario/control/write/broadcast or speculative model/OS/CVE mapping'),
    'mcafee-epo-agent': ('native_epo/native_http', 'native-epo-agent-info', 'Applicable selected-root fixed legacy-useragent GET and complete unique numeric naLog XML release; GUIDs/names/logs/secrets discarded, strong current agent ad suppresses unrelated generic root XMLRPC probe, no management/policy/command/target/credential or installed/protection/patch/CVE proof'),
    'mysql-databases': ('native_mysql_session/auth_attempt/auth/scanner', 'native-mysql-databases', 'Fresh accepted configured audit connection, one fixed bounded schema-name query; classic text framing/sequence/aliases, NULL and EOF checked; no arbitrary SQL, data rows, credentials, stored replay or completeness claim'),
    'mysql-users': ('native_mysql_session/auth_attempt/auth/scanner', 'native-mysql-users', 'Fresh-session fixed SELECT User,Host LIMIT16 only; no password/hash columns or privilege change; permission denial remains not assessed and accepted authentication survives metadata failure'),
    'mysql-variables': ('native_mysql_session/auth_attempt/auth/scanner', 'native-mysql-variables', 'Fresh-session fixed ten-variable allowlist with duplicate/unexpected key rejection, secure_file_priv path classified then discarded; shared32KiB/two-second original budget, no effective-configuration or compliance proof'),
    'mysql-audit': ('native_mysql_session/auth_attempt/auth/scanner', 'native-mysql-audit', 'Fresh-session fixed audit-plugin name/status query, maximum16 advertisements, zero returned plugins not a global logging/compliance conclusion; no arbitrary compliance SQL, secrets, write or credential replay'),
    'mysql-query': ('native_mysql_session/auth_attempt/auth/scanner', 'native-mysql-query', 'Only fixed VERSION/DATABASE/session-autocommit query after fresh accepted configured audit; strict correlated bounded classic results, no configurable/arbitrary query, data, file request, LOCAL INFILE or additional results'),
    'snmp-win32-services': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-lanman-services', 'Fresh accepted SNMPv2c connected peer, fixed LAN Manager service-name/install/oper-state GETBULK, eight repetitions; typed length-prefixed string index/name matching; no SET, action, OS identity or current-state proof'),
    'snmp-win32-shares': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-lanman-shares', 'Fixed LAN Manager share-name-only post-success same-peer GETBULK, bounded partial advertisements with index/name matching; no share paths/comments, file/UNC access, SET, returned targets or stored community replay'),
    'snmp-win32-users': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-lanman-users', 'Fixed LAN Manager account-name-only fresh-audit GETBULK, bounded typed partial names and original shared deadline; no password/hash columns, credential replay, SET, Windows identity or effective-account proof'),
    'dns-srv-enum': ('native_dns_zone/scanner/advanced', 'native-dns-srv-enum', 'Explicit validated dns_zone plus extended TCP checks only, four fixed LDAP/Kerberos/GC/kpasswd SRV prefixes at same pinned peer; strict names/IDs/questions, partial coverage explicit, no returned-target scan or service absence proof'),
    'dns-check-zone': ('native_dns_zone/scanner/advanced', 'native-dns-zone-check', 'Explicit-zone selected peer authoritative exact-owner SOA/NS metadata and primary-name membership comparison only; no external resolution, transfer-based completeness, DNSSEC, cross-server/global consistency or vulnerability proof'),
    'dns-zone-transfer': ('native_dns_zone/scanner/advanced', 'native-dns-zone-transfer', 'Explicit-zone pinned TCP AXFR, four frames/128 records/32KiB and matching apex opening/closing SOA; denial/truncation/budget explicit, bounded owner/type ads only, no returned-target connection or automatic zone guessing'),
    'dns-client-subnet-scan': ('native_dns_zone/scanner/advanced', 'native-dns-ecs', 'One explicit-zone pinned nonrecursive A diagnostic with documentation-prefix192.0.2.0/24 ECS only, strict correlated echo/scope validation; no real client subnet, prefix enumeration, geography or support/absence inference from missing option'),
    'fcrdns': ('native_dns_zone/scanner/advanced', 'native-dns-fcrdns', 'Explicit DNS zone checks gate selected server-address PTR then at most two exact-name A/AAAA confirmations through that same pinned peer; no system resolver, alias follow, returned-address connection or identity/trust proof'),
    'resolveall': ('native_dns_zone/scanner/advanced', 'native-dns-resolveall', 'Explicit selected-zone exact-owner A/AAAA advertisements over same pinned nonrecursive TCP DNS peer; no CNAME follow, new-target generation, effective reachability, DNSSEC/trust or global address completeness claim'),
    'http-svn-enum': ('native_svn/native_webdav/native_http', 'native-http-svn-enum', 'Current supported selected SVN property response gates one Depth1 resourcetype PROPFIND; shared namespace/URI/identity checks, first16 selected/immediate-child metadata ads, partial explicit; no checkout, recursion, file or returned resource fetch'),
    'http-comments-displayer': ('native_comments/native_html/observe', 'native-http-comments', 'Existing complete selected HTML comment count/byte/conditional measurements only; contents, source, tokens, paths and secrets discarded, raw-text/attribute lookalikes excluded, unsupported contexts unassessed; no crawl or sensitive-disclosure verdict'),
    'daap-get-library': ('native_selected_media/native_http', 'native-daap-library', 'Explicit selected server-info/databases URI only, complete typed DMAP server/library-name ads, first16 of at most128 entries; no sessions, login, tracks, playback, persistent IDs, media/files, returned URI or complete reference-script parity'),
    'citrix-enum-apps-xml': ('native_citrix_xml/native_http', 'native-citrix-apps-xml', 'Explicit selected broker URI gates fixed onelevel metadata POST with no credentials; bounded unique FName advertisements, details discarded, exact inert NFuse.dtd removed without entity/resource access; no launch/address/ticket/session or effective-access proof'),
    'citrix-enum-servers-xml': ('native_citrix_xml/native_http', 'native-citrix-servers-xml', 'Explicit selected broker URI gates fixed read-only server metadata POST, bounded unique ServerName advertisements and strict XML; no credential, address/ticket/session request, returned-server scan, trust or access proof'),
    'http-vlcstreamer-ls': ('native_selected_media/native_http', 'native-http-vlc-browse', 'Only explicitly selected secure command=browse plus nonempty dir URL, strict bounded JSON files metadata; final entry-name/optional boolean type ads only, full paths/query/errors discarded, no directory guess, file/recursion or product/access inference'),
    'snmp-sysdescr': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-sysdescr', 'Typed initial sysDescr from a fresh successful configured audit, no repeated query or stored community replay; bounded correlated BER and secret-reflection rejection, advertisements only, no SET/OS/CVE proof'),
    'snmp-interfaces': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-interfaces', 'One same-peer post-success SNMPv2c GETBULK over fixed interface description/type/admin/oper columns, eight repetitions under original deadline, typed bounded partial rows with community/OID-index redaction and no SET/target expansion'),
    'snmp-processes': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-processes', 'One same-peer fresh-audit GETBULK for host-resources process names/status only, bounded partial rows; command lines/paths/raw indexes discarded, no process action, credential replay, OS/current-state/CVE proof'),
    'snmp-win32-software': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-software', 'Fresh-audit bounded HOST-RESOURCES software-name/type advertisements only, not Windows identity or installed patch/version proof; one fixed GETBULK and no credential replay, file, SET or returned-target access'),
    'snmp-netstat': ('native_snmp_inventory/auth_attempt/auth/scanner', 'native-snmp-tcp', 'Fresh-audit bounded TCP-MIB state/local-port advertisements only, raw local/remote-address indexes discarded; one fixed GETBULK and no connection to advertised ports/addresses or current reachability/CVE inference'),
    'http-devframework': ('native_http_context/native_http/observe', 'native-http-framework-ads', 'Offline exact allowlisted current selected framework header advertisements with ambiguous/repeated source exclusion, no guessing from generic cookies/assets, extra requests, installed runtime/OS/patch or CVE inference'),
    'http-auth-finder': ('native_http_metadata/native_http_context/observe', 'native-http-auth-scope', 'Offline selected response origin/proxy authentication challenge scheme inventory, parameters/tokens/realms discarded and malformed challenges explicit; no enforcement/protected-site completeness proof, credential, crawl or extra request'),
    'http-gitweb-projects-enum': ('native_http_context/native_html/observe', 'native-http-gitweb-projects', 'Existing selected project_list table and local p/a-summary link advertisements only, bounded conservative names and privacy limits, no project/repository existence proof, file/content retrieval, remote link or crawl'),
    'http-sitemap-generator': ('native_http_context/native_html/observe', 'native-http-selected-link-map', 'Offline immediate selected-document same-origin anchor path map with URI/query/fragment/dot/delimiter and display bounds; no link following, DNS, crawler, new scan target, actual route/access/vulnerability or site-wide completeness claim'),
    'http-jsonp-detection': ('native_http_context/native_http/observe', 'native-http-jsonp-wrapper', 'Complete selected JavaScript response must match one explicit simple callback parameter and strict duplicate-free JSON object/array; counts/type only, values/callback/query discarded, no execution, extra request or cross-origin/sensitive-data/vulnerability proof'),
    'http-referer-checker': ('native_http_context/native_http', 'native-http-referrer-context', 'Successful initial HEAD plus explicit Vary Referer gates one fixed same-resource diagnostic HEAD, status-only relation with exact scope/query retained on wire and redacted evidence; no causal enforcement/bypass proof, credentials, redirect or body access'),
    'http-useragent-tester': ('native_http_context/native_http', 'native-http-agent-context', 'Successful initial HEAD plus explicit Vary User-Agent gates one fixed alternate-agent same-resource HEAD, bounded status-only relation, no browser/mobile/content compatibility, product, access-bypass or vulnerability proof'),
    'http-cakephp-version': ('native_http_context/native_html/observe', 'native-http-cakephp-release', 'Exact attributed selected CakePHP numeric release header/generator advertisements only; no cookie/image/hash/debug-page/magic-query inference, extra request, installed runtime/OS/patch/CVE proof'),
    'mqtt-subscribe': ('native_mqtt/native_inventory', 'native-mqtt-system-version', 'Pinned MQTT 3.1.1 clean ephemeral connection and one exact system-version QoS0 subscription, bounded correlated frames and unsubscribe/disconnect cleanup, fixed-topic advertisement only; no application wildcard, persistent session, publish, credentials, returned targets or OS/CVE proof'),
    'tftp-version': ('native_tftp/native_udp', 'native-tftp-error-profile', 'One connected selected-peer filename-free opcode65535 diagnostic; only complete bounded ERROR4-compatible response framing retained, error text discarded, no RRQ/WRQ, file read/write, transfer-ID/new-peer follow-up, software-version or vulnerability guess'),
    'bitcoinrpc-info': ('native_bitcoin_rpc/native_http', 'native-bitcoin-rpc-info', 'Applicable selected pinned fixed getnetworkinfo RPC with fresh ID and typed duplicate-free JSON, network/version ads only; denied HEAD prevents RPC, address/proxy/fee/warning/error contents discarded, no wallet/key/transaction/mining/admin mutation, credential or returned-target operation'),
    'port-states': ('native_saved_states/native_saved_analysis/api/analysis', 'native-saved-port-states', 'Explicit saved service/probe selectors including optional state-only UDP unknown/closed/error, newest logical records and ambiguity/source/cap limits, distinct from responding reverse index; no unselected expansion, present-day reachability, or unknown/error reclassification'),
    'clock-skew': ('native_saved_analysis/api/analysis', 'native-saved-clock-offsets', 'Offline unique supported saved HTTP Date request-start offset advertisements, bounded signed values with descriptive median/min/max and linked selected sources; no independent/trusted clock, freshness, synchronization, alias identity or vulnerability proof; other time sources unassessed'),

    'ssl-dh-params': ('native_tls_params/tls/observe', 'native-tls-dh-params', 'Offline already-negotiated peer temporary key, bounded public DH/DHX modulus bits/hash and generator metadata with a below-2048-bit size risk indicator only; other algorithms/resumption/missing keys explicitly unassessed for finite-field DH, no extra handshake, weak-group forcing, primality/subgroup/order tests, key/secret retention, exhaustive offers, discrete-log or CVE proof'),
    'http-csrf': ('native_forms/native_html/observe', 'native-http-form-token-metadata', 'Offline existing complete selected HTML response: at most 32 closed static GET/POST forms and bounded candidate hidden-field/nonempty-value counts, first 16 displayed; field values/names/actions/IDs discarded, detached/override/foreign/incomplete profiles unassessed, no submission, token replay, script, crawl or additional request; presence/absence never proves CSRF protection or vulnerability and authenticated/server-side testing remains unassessed'),
    'jdwp-info': ('native_jdwp/native_inventory', 'native-jdwp-capabilities', 'Same pinned JDWP connection/deadline after Version, correlated CapabilitiesNew and exactly 32 booleans, 21 named flags with future flags uninterpreted and numeric denial/partial preservation; no object/thread/classpath/bytecode access, advertised operation execution, VM state commands, authorization or CVE proof; debugger attach lifecycle limitations apply'),
    'ndmp-fs-info': ('native_ndmp/native_inventory', 'native-ndmp-filesystems', 'One correlated NDMPv4 CONFIG_GET_FS_INFO on existing selected connection/deadline, bounded complete fragmented XDR with at most 64 records and first 16 displayed, per-field unsupported masks and 64-bit capacity advertisements; physical paths/environment secrets discarded, prior metadata preserved on failure, no authentication, filesystem content, mount, tape, mover, backup/recovery, write or returned target'),
    'smtp-strangeport': ('native_inventory', 'native-smtp-port-context', 'Offline current successful SMTP greeting/EHLO result compared with limited 25/465/587 profile; explicit selected port and initial connection transport, no additional request, port-only identity, exhaustive registry/policy, malware/backdoor/relay/authorization or vulnerability claim'),
    'http-errors': ('native_http_metadata/native_http/observe', 'native-http-errors', 'Offline existing selected GET complete response-head 4xx/5xx status and bounded query-redacted selected path; no body/header/reason disclosure, extra request, retry, error-page crawl, returned-target or vulnerability/identity/availability inference; body completeness not claimed and errors outside selected response unassessed'),
    'http-feed': ('native_feed/native_xml/native_http/observe', 'native-http-feed', 'Offline existing complete selected XML response: RSS 2.0 and Atom namespace marker profiles, unique bounded title/generator and direct entry counts; no feed/schema/date/signature/identity or vulnerability proof, no retained entry contents/identifiers/URLs/authors/emails, extra request, link following, crawl, subscription, pagination or returned-target resolution; customized/other versions and discovery outside selected resource unassessed'),
    'http-ls': ('native_directory/native_html/observe', 'native-http-directory-listing', 'Offline existing complete selected HTTP 200 HTML response, exact equal Index of selected title/heading and balanced pre/table/ul listing, at most 128 link advertisements and 16 immediate encoded segments per kind; strict cross-scope/delimiter/inert/ambiguous/truncated rejection, no extra request, recursive listing, returned link, file download, timestamps/sizes/owner inference, authorization/OS/product or vulnerability claim; customized and other index formats unassessed'),
    'reverse-index': ('native_saved_analysis/api/analysis', 'native-saved-reverse-index', 'Offline explicitly selected saved TCP/responding-UDP endpoint index by transport and port, newest logical record selection with unmatched/history counts and bounded groups/references; no UDP/TCP conflation, alias merge, new probes or open-port/security inference, API and existing Analysis evidence view plus redacted JSON export'),
    'duplicates': ('native_saved_analysis/api/analysis', 'native-saved-duplicates', 'Offline equality groups for complete recorded TLS SHA-256 certificate and supported observed SSH SHA-256 host-key fingerprints, newest explicitly selected endpoints, bounded groups/references and source records; no identity/cloning/trust/CVE claim, malformed hashes ignored and no new target, handshake or private certificate fields'),
    'unusual-port': ('native_saved_analysis/api/analysis', 'native-saved-nondefault-ports', 'Offline comparison of explicitly selected recorded confirmed native protocols with a limited built-in default-port profile; informational source-linked nondefault observations with explicit scope/limits, not exhaustive service assignments, policy violations or CVE proof; no port-only or unsupported identity guess and no new request'),
    'creds-summary': ('native_saved_analysis/api/analysis', 'native-saved-credential-summary', 'Offline explicitly selected newest saved audit attempt/acceptance/error counts by allowlisted protocol and endpoint references; no username/password/index, dictionary/factory/cookie/error-content output, no credential replay, unique/current-access or secure-negative inference; source-linked existing Analysis panel and redacted JSON export'),
    'ftp-syst': ('native_ftp/native_inventory', 'native-ftp-system', 'Pinned bounded SYST/STAT metadata with complete replies, typed status history and prior-stage preservation; only initial SYST 503/530 permits one public anonymous-only control fallback, AUTH TLS first with no plaintext continuation after accepted TLS fails or policy denial, fixed reserved email only after 331, one SYST retry and QUIT; no supplied secret, account guess, ACCT, retry, data/directory/file or returned target, anonymous acceptance and effective data authorization remain separate'),
    'finger': ('native_finger/native_inventory/service_probe', 'native-finger-users', 'Pinned CRLF-only null query and complete bounded EOF reply, supported English table profile with at most 128 rows and 16 safe login-name advertisements, display limits and non-account/non-session count semantics; full names, office/phone/address/times and unknown columns discarded, denied/empty/unsupported text unassessed; no named-user guess, /W, @host forwarding, credential, plan/project/file or returned target, secure aliases preserve TLS'),
    'http-vuln-cve2014-2126': ('native_asa_advisory/native_vpn_init/native_http', 'native-http-asa-cve2014-2126', 'Offline individual historical vendor first-fixed release relation from an attributed initial server version plus current selected TLS ASA-family marker; exact maintenance/interim comparison, unknown branches and ASDM/privilege-zero prerequisites unassessed, no new request, authenticated escalation, installed-product/CVE or secure-patch claim; metadata only, never a version-only vulnerability finding'),
    'http-vuln-cve2014-2127': ('native_asa_advisory/native_vpn_init/native_http', 'native-http-asa-cve2014-2127', 'Offline individual historical vendor first-fixed or migration release relation after attributed initial version and current selected TLS ASA-family marker; unknown branches and VPN/authenticated-user/mode prerequisites unassessed, no additional request, privilege escalation, installed-product/CVE or current-support inference; metadata only, never a version-only vulnerability finding'),
    'http-vuln-cve2014-2128': ('native_asa_advisory/native_vpn_init/native_http', 'native-http-asa-cve2014-2128', 'Offline individual historical vendor first-fixed relation after attributed initial version and current selected TLS ASA-family marker, integer maintenance/interim comparison with unknown branches and VPN/tunnel-authorization/certificate/HostScan prerequisites unassessed; no additional request, forged cookie, authentication bypass, tunnel or installed-CVE proof; metadata only'),
    'http-vuln-cve2014-2129': ('native_asa_advisory/native_vpn_init/native_http', 'native-http-asa-cve2014-2129', 'Offline individual historical vendor first-fixed release relation after attributed initial version and current selected TLS ASA-family marker; unknown branches and actual SIP-inspection/transit/mode prerequisites unassessed, no additional request, SIP/disruption/DoS probe, installed-CVE or secure/current-support claim; metadata only, never a version-only vulnerability finding'),
    'realvnc-auth-bypass': ('native_vnc_enforcement/native_vnc/native_inventory/protocol_checks', 'native-vnc-unoffered-none', 'Prior supported password-only RFB 3.8 inventory gates one fresh pinned exchange sharing the deadline; exact current password-only profile required before one unoffered None selector, complete successful SecurityResult and bounded quiet/EOF check yield a CVE-2006-2369-associated negotiation risk indicator only; rejection, changed profiles, malformed/extra data, cancellation and silence stay separate, no challenge response, credential, ClientInit, desktop/framebuffer/clipboard/input or exploitation and no installed-product/CVE proof'),
    'http-php-version': ('native_php/native_http', 'native-http-php-version', 'Offline existing selected HEAD Server/X-Powered-By release advertisements only, exact PHP tokens and bounded numeric/prerelease profiles with duplicate/conflict rejection and distribution-suffix redaction; no additional request, logo/credits/hash mapping, phpinfo, runtime execution or installed build/patch/OS/CVE inference; legacy magic-query profiles remain unassessed'),
    'dns-service-discovery': ('native_dnssd/native_udp', 'native-dnssd-info', 'Connected selected-peer legacy-unicast local PTR meta-query and up to eight advertised type PTR follow-ups under one deadline, complete correlated bounded label-preserving DNS framing and scoped PTR/SRV/TXT metadata counts; printer-type exclusions, partial preservation and private instance/host/address/TXT redaction, no multicast, recursion, domain/target expansion, instance lookup, advertised service connection or inferred open-port/product/OS/auth/CVE proof'),
    'iax2-version': ('native_iax2/native_udp', 'native-iax2-poke', 'Connected unicast out-of-call destination-zero POKE with fresh source/timestamp, complete bounded full-frame PONG/sequence/IE correlation and one same-peer ACK; no ACK-only identity inference, software version claim, NEW call, registration, credential, token replay, media, extension lookup, retry or returned target'),
    'giop-info': ('native_giop/native_inventory/service_probe', 'native-giop-naming-list', 'Pinned GIOP 1.0 NameService list(32), correlated bounded endian-correct CDR single-component names/types with inert display limits; optional explicitly typed same-peer IIOP 1.0 transient iterator cleanup on the same connection and completed-list preservation; no binding resolve, recursive/page traversal, application call, context/binding mutation, credentials, callback, code loading, returned target or OS/CVE proof; other ORB profiles remain unassessed'),
    'ip-https-discover': ('native_iphttps/native_http/scanner', 'native-iphttps-discover', 'Pinned TLS-only header stage at exact selected IPHTTPS/IPTLS URI or two bounded fixed bare-host candidates with 404/410-only fallback; strict HTTPAPI/persistent stream framing and separate unassessed tunnel identity, no IPv6/entity body, neighbor discovery, proxy/CONNECT, credentials, redirect, certificate-name/DNS expansion or plaintext fallback; no DirectAccess/OS/CVE proof'),
    'cups-queue-info': ('native_ipp_jobs/native_ipp/native_http', 'native-cups-job-states', 'Supported selected-root printer inventory gates one fresh correlated Get-Jobs for state and printer-URI only, limit=32/not-completed/no user identity, bounded shared IPP framing and aggregate local-queue state counts with partial state preservation; printer exclusion/scope retained, private job identities and foreign/query URIs discarded, no document/device, credentials, print/job mutation, subscription, administration or returned target'),
    'http-cisco-anyconnect': ('native_vpn_init/native_http/native_xml', 'native-http-vpn-init', 'Current successful selected TLS HEAD gateway/cookie advertisement gates one CUMO-version initial config-auth POST; complete bounded attributed server/form XML metadata, selected groups and field counts only, one fixed literal legacy DTD discarded inertly without entity/default loading; no credentials, device/MAC spoofing, group guess, cookie/token replay, auth reply, redirect/SSO/host scan, CONNECT, tunnel or returned target'),
    'membase-http-info': ('native_couchbase/native_json/native_http', 'native-couchbase-http-info', 'Pinned fixed cluster/node GET metadata with strict bounded duplicate-free JSON, typed schema/version/node profiles and earlier-stage preservation; only bare-host validated default-pool advertisement permits fixed node stage, explicit URI scope retained, private identifiers/auth flags/returned URIs discarded; no buckets, data, stream, credentials, controller, target expansion or installed-OS/CVE proof'),
    'http-webdav-scan': ('native_webdav/native_http', 'native-http-webdav-info', 'Current successful selected OPTIONS DAV class-1 advertisement gates one pinned Depth-1 resourcetype-only PROPFIND, bounded namespace-correct 207 and typed statuses, selected same-origin resource and immediate-child scope, partial preservation and query/out-of-scope redaction; no recursive/returned-resource fetch, content, author/lock inventory, credential or write request and no effective permission claim'),
    'ms-sql-ntlm-info': ('native_mssql_ntlm/native_ntlm/native_inventory/service_probe', 'native-mssql-ntlm-info', 'Pinned validated TDS pre-login then one TDS 7.4 integrated-security LOGIN7 carrying a neutral credential-free Type-1 only after explicit supported no-inner-TLS response; bounded packet/option/SSPI/Type-2 validation and pre-login preservation, no client OS/domain/workstation, Type-3, credential, completed login, SQL, object inventory, browser/named-pipe or returned-target request; TLS-required and other profiles remain unassessed'),
    'http-svn-info': ('native_svn/native_http/native_http_metadata', 'native-http-svn-info', 'Current successful selected HEAD/OPTIONS advertisement gates one pinned exact-path Depth-0 PROPFIND for four explicit properties; single same-resource namespace-correct 207 and per-property status/typed validation, repository identifier and unrequested fields discarded, no traversal, root/version-resource lookup, author/content/history, credential or write request'),
    'wsdd-discover': ('native_wsdd/native_xml/native_udp', 'native-wsdd-discover', 'Two pinned directed SOAP/UDP 2005 device and 2009 generic profiles with separate fresh UUIDs and sockets, correlated namespace-correct ProbeMatches, element-scoped expanded type names and bounded partial preservation; endpoint/scope/transport URI contents discarded, no multicast/broadcast, Resolve, proxy switch, metadata fetch, returned target or OS/DC/CVE inference'),
    'isns-info': ('native_isns/native_inventory/service_probe', 'native-isns-info', 'Two pinned read-only Device Attribute Queries with one fresh reserved-domain diagnostic source, correlated bounded segmented response/TLV framing, independent typed portal and node advertisements and explicit partial query preservation; no node registration, control identity, discovery-domain changes, callbacks, storage operations, returned targets or inferred portal-group relationship'),
    'allseeingeye-info': ('native_ase/native_udp', 'native-ase-info', 'One directed connected unicast status query with complete EYE1 base metadata, inclusive one-byte string lengths, typed port/count/password flags and bounded unique settings framing; roster failures preserve base metadata explicitly, all setting contents and player identities/statistics discarded, no broadcast/master/game/credential/rcon or returned-port request'),
    'upnp-info': ('native_upnp/native_http', 'native-upnp-info', 'Pinned selected HTTP device-description XML with namespace/version/UUID/required-field framing, bounded embedded device/service associations, partial preservation and privacy redaction; current UPnP header gates fixed bare-host paths, explicit URI scope retained, no SSDP broadcast, returned URL, SOAP/event/port mapping or credential operation'),
    'rpcap-info': ('native_rpcap/native_inventory', 'native-rpcap-info', 'Pinned protocol-0 explicit null profile then FINDALLIF only, bounded complete header/interface/address framing with typed IPv4/IPv6 masks and identifier/error redaction, selected display and explicit denials; no credential fallback, device open/capture, packet/statistics/filter/data channel, callback, active-mode listener or returned target'),
    'bitcoin-getaddr': ('native_bitcoin_peers/native_bitcoin/native_inventory', 'native-bitcoin-getaddr', 'One same-socket verack/getaddr stage after validated selected-network version, canonical bounded v1 ADDR records and checksums, up to eight version-gated controls/pong and 32 displayed peers, partial version preservation; no returned-target expansion, encrypted-v2, chain/transaction, wallet, RPC or authentication operation'),
    'http-mcmp': ('native_mcmp/native_http', 'native-http-mcmp', 'Selected-root current server advertisement gates no-parameter proxy PING then one read-only DUMP, requiring complete typed HTTP/PING and bounded configuration-row framing; private identities discarded, counts only, partial preservation and URL/TLS/scope/budget retained, no backend parameters, returned targets, credential or management mutation'),
    'openlookup-info': ('native_openlookup/native_passive/native_inventory', 'native-openlookup-info', 'Passive pinned complete canonical netstring/NSON hello with bounded depth/items, unique dictionaries and required method/version/typed-port identity shape, selected metadata and private client-address/unknown-body redaction; no application bytes, key/value query, synchronization, HTTP, credential, write or returned-port connection'),
    'bitcoin-info': ('native_bitcoin/native_inventory', 'native-bitcoin-info', 'Pinned selected-network v1 version exchange with fresh nonce, relay disabled, complete matching magic/command/length and double-SHA256 checksum, canonical bounded user agent and typed metadata; version phase only, separately reported same-socket peer-address discovery may follow; no encrypted-v2 claim, blockchain/transaction, RPC, wallet or returned-target operation'),
    'xmpp-info': ('native_xmpp/native_inventory', 'native-xmpp-info', 'Pinned selected-host XMPP 1.0 client/server stream with bounded namespace-aware feature/error framing and same-socket STARTTLS restart, separate before/after mechanism advertisements and privacy redaction; no SASL, stanzas, alternate-domain/routing probe, DNS/SRV, authentication or returned target'),
    'sslv2': ('native_sslv2/native_certificate/scanner', 'native-sslv2', 'Pinned direct version-2 ClientHello and complete clear ServerHello framing with seven selected cipher IDs, fresh challenge, valid RSA certificate shape and unique offered cipher subset; obsolete-protocol exposure indicator, no master key, weak-cipher encryption, trust/CVE proof, STARTTLS or proxy probing'),
    's7-info': ('native_s7/native_inventory', 'native-s7-info', 'Pinned ISO-on-TCP setup and two fixed SZL identity lists 0011/001C at index 0, bounded slot-2/slot-1 association fallback, correlated references, COTP segmentation and SZL continuation, exact typed record tables and privacy redaction; no process memory, program, credential, controller-state or configuration operation'),
    'cups-info': ('native_ipp/native_http', 'native-cups-info', 'Pinned selected-root CUPS-Get-Printers with fresh echoed ID, requested limit 32 and six typed selected attributes, complete binary IPP/HTTP framing, bounded display and privacy redaction; scope and printer exclusion preserved, no jobs/documents/device connections, administration, returned targets or credential fallback'),
    'sshv1': ('native_ssh1/scanner/native_inventory', 'native-sshv1', 'Pinned bounded SSH identification and selected legacy 1.5/1.99 public-key advertisement with complete packet padding/CRC and canonical public RSA fields; obsolete-protocol risk indicator only, SSH2 advertisement is not global policy proof, no session key, weak cipher, username, credentials, authentication or application data'),
    'bjnp-discover': ('native_bjnp/native_udp/net_policy', 'native-bjnp-identity', 'Pinned selected printer/scanner identity query with fresh 16-bit sequence, complete BJNP header and nested identity lengths, selected bounded IEEE 1284 advertisements and private-field redaction; printer exclusion enforced before scheduling and transport, no print/scan job, session, status polling, broadcast or returned target'),
    'oracle-tns-version': ('native_tns/native_inventory', 'native-oracle-tns-version', 'Pinned fixed listener VERSION CONNECT with complete bounded TNS and descriptor framing, one explicit RESEND retry, direct DATA only with EOF/end-of-response, selected VSNNUM and numeric error advertisements; redirects and application negotiation stopped, no database CPE/login/SQL/admin or installed-OS inference'),
    'voldemort-info': ('native_voldemort/native_inventory', 'native-voldemort-info', 'Pinned native v3 normal local-routing GETs for only fixed metadata/cluster.xml and metadata/stores.xml, complete bounded status/value/vector-clock/XML framing, selected node/store advertisements with limited display and partial preservation; no application data, arbitrary key, credential, write, repair, admin or returned-target operation'),
    'address-info': ('native_address/scanner', 'native-address-info', 'Offline pinned IPv6 format interpretation: compatible/mapped/translated/6to4/Teredo/ISATAP, well-known translation /96 and modified EUI-64 candidates; no OUI/vendor/hardware/OS/tunnel-state claim, unknown network-specific prefixes not guessed and no embedded-target expansion'),
    'ubiquiti-discovery': ('native_ubiquiti/native_udp', 'native-ubiquiti-discovery', 'Directed connected UDP v1 discovery and one bounded v2 fallback with complete opcode/length/TLV validation and required firmware/model/hardware advertisements, limited displayed addresses and explicit coverage; secrets/SSID/serial/unknown bodies discarded, no broadcast, returned targets, adoption, authentication or configuration change'),
    'sstp-discover': ('native_sstp/native_http/scanner', 'native-sstp-discover', 'One pinned TLS-only fixed standard SSTP HTTPS-stage request with fresh correlation UUID; acceptance requires complete HTTP/1.1 200 and unique protocol stream length without transfer encoding, no body allocation, redirect, SSTP control, PPP or authentication; bare-host HTTPS extended checks only, full tunnel and certificate policy unassessed'),
    'rsa-vuln-roca': ('native_roca/native_certificate/observe/protocol_checks', 'native-rsa-roca', 'Offline selected already-observed TLS leaf RSA-encryption SPKI, complete bounded key DER and exact generator-65537 subgroup fingerprint with cross-prime exponent consistency over 39 primes; key risk indicator/CVE association only, no factorization, key recovery, trust/vendor inference or additional request; other RSA transports/key profiles pending'),
    'ssh-hostkey': ('native_ssh_hostkey/native_ssh_crypto/native_ssh/scanner', 'native-ssh-hostkey', 'Pinned selected X25519/SHA-256 plus Ed25519 key exchange with complete transcript signature verification, standard OpenSSL crypto and cleansed ephemeral secrets; verified public key/fingerprint retained, other key/certificate profiles unassessed, no client NEWKEYS, user authentication, credentials or session operation'),
    'afp-serverinfo': ('native_afp/native_inventory', 'native-afp-server-info', 'One pinned correlated DSI GetStatus/AFP GetSrvrInfo with bounded modern nonoverlapping offsets, typed MacRoman/UTF-8 names, AFP/UAM lists and selected endpoint ads; signatures/icons discarded, older layouts unassessed, no session, login, volume/file access or returned targets'),
    'ipmi-version': ('native_ipmi/native_udp', 'native-ipmi-info', 'Pinned sessionless current-channel authentication capabilities with fresh six-bit sequence, RMCP/session/address/netfn/command/length/checksum checks, one legacy retry only after C1/CC, then optional device ID; ads and partial errors explicit, read-only bounded Get Channel Cipher Suites after v2 capability advertisement; no login/RAKP, user listing, session cipher negotiation, power/configuration operation or returned target'),
    'omron-info': ('native_fins/native_inventory', 'native-fins-controller-info', 'Pinned bounded FINS/TCP auto-node negotiation and fixed CPU UNIT DATA READ selector 00 with fresh SID, route/command/length checks, typed model/version/raw area capacities and explicit errors; system bytes discarded, TCP profile only, no memory/program/control/write access or returned targets'),
    'ganglia-info': ('native_ganglia/native_xml/native_inventory', 'native-ganglia-info', 'One pinned passive EOF-framed bounded XML snapshot, UTF-8/declared Latin-1, inert internal ELEMENT/ATTLIST declarations discarded without application, entity/external declarations rejected; selected typed host/metric ads with explicit display omissions, no requests, owner/extra metadata or returned-target access'),
    'dns-recursion': ('native_dns_recursion/native_udp', 'native-dns-recursion', 'Two correlated A/IN queries for reserved example.com, RD unset/set with distinct fresh transactions and one pinned UDP peer/deadline, complete bounded headers/questions/RR framing; RA/rcode/AA/count advertisements are separate from upstream recursion proof, no returned targets, cache snooping, transfer or update'),
    'http-apache-negotiation': ('native_http_negotiation/native_http', 'native-http-content-negotiation', 'Bounded selected extensionless GET with up to three fixed 404 fallbacks on bare-host scope, typed unambiguous Vary/TCN/same-origin Content-Location signals; product-agnostic advertisements, raw URLs/Alternates discarded, no returned variants, crawling or writes'),
    'dicom-ping': ('native_dicom/native_inventory', 'native-dicom-ping', 'One pinned bounded Verification-only DICOM UL association with fixed selected AE titles, complete typed accept/rejection and implementation metadata, explicit release cleanup; no universal AE/auth/data-policy inference, DIMSE, medical data, credential or write'),
    'irc-info': ('native_irc/native_inventory', 'native-irc-info', 'One pinned bounded temporary IRC registration, correlated welcome and fixed LUSERS/VERSION/STATS-u replies with selected typed counters/uptime, bounded PING and explicit partial/denied coverage plus QUIT; no login, channels, user enumeration, messages or returned targets'),
    'https-redirect': ('native_https_redirect/native_http', 'native-https-redirect', 'Validated same-host/pinned-IP same-port HTTPS redirect from an existing plaintext HEAD, separate bounded cancellable TLS handshake on the original pinned endpoint; explicit failed TLS, returned URL discarded, no redirect following, resolution, identity rewrite or certificate-trust claim'),
    'quake1-info': ('native_quake1/native_udp', 'native-quake1-info', 'Pinned complete server control metadata and up to 16 ordinal-correlated player statistics under one deadline, exact lengths/opcodes/typed fields and explicit partial coverage; player identities discarded, no game session, rcon or returned targets'),
    'xmlrpc-methods': ('native_xmlrpc/native_xml/native_http', 'native-xmlrpc-methods', 'One fixed system.listMethods POST on bare-host RPC2 or explicitly selected supported URL, complete bounded unique method-array schema and typed numeric faults; method names are advertisements only, no returned method invocation, help fan-out, multicall, credentials or writes'),
    'openflow-info': ('native_openflow/native_inventory', 'native-openflow-info', 'One pinned hello advertising wire versions 1 through 6 and complete bounded peer hello with padded TLV/bitmap validation, explicit legacy incompleteness; no role inference, feature/flow/packet/configuration requests or returned targets'),
    'jdwp-version': ('native_jdwp/native_inventory', 'native-jdwp-version', 'One pinned exact JDWP handshake and correlated bounded VirtualMachine.Version reply, selected UTF-8 VM/version fields with explicit numeric errors; asynchronous event bodies/descriptions discarded, no injection, invocation or explicit VM state commands, attach lifecycle impact documented'),
    'uptime-agent-info': ('native_uptime/native_inventory', 'native-uptime-agent-info', 'Two fixed ver/sysinfo requests on independent pinned EOF-framed connections sharing one deadline, required typed version and bounded unique selected system fields with explicit partial errors; plaintext Unix/OpenVMS profile, identifiers discarded, no generic command, rexec, credentials or returned targets'),
    'gkrellm-info': ('native_gkrellm/native_inventory', 'native-gkrellm-info', 'One pinned greeting and complete bounded setup/initial-update markers with unique sections, selected typed memory/process/network/mount/uptime advertisements and checked units/overflow; unknown plugins and device paths discarded, no periodic polling, command or returned targets'),
    'gpsd-info': ('native_gpsd/native_inventory', 'native-gpsd-info', 'One pinned bounded JSON WATCH subscription requiring explicit acknowledgement and a complete typed TPV fix, validated UTC calendar/coordinate/speed ranges, disable request and disconnect; advertisements only, no receiver control, maps or returned targets'),
    'weblogic-t3-info': ('native_t3/native_inventory/scanner', 'native-weblogic-t3-info', 'At most two pinned text-only T3 handshakes with complete bounded status/header validation and alternate-offer reflection check, including selected shared HTTP ports; TLS preserved, no Java serialized objects, RMI, credentials or configuration changes'),
    'vmware-version': ('native_vim/native_xml/native_http', 'native-vmware-version', 'One pinned anonymous public vim25 RetrieveServiceContent SOAP POST using API 6.5 wire profile, complete bounded namespace-correct about metadata with required API identity fields; UUIDs/references discarded, no login, VM/datastore/user traversal or object changes'),
    'hnap-info': ('native_xml/native_http_devices/native_http', 'native-hnap-info', 'Pinned selected HNAP XML GET with complete bounded namespace-correct SOAP/GetDeviceSettings schema, model and action/URL advertisements; no SOAP invocation, authentication, returned URLs or device control'),
    'http-qnap-nas-info': ('native_xml/native_http_devices/native_http', 'native-http-qnap-info', 'Pinned credential-free authLogin metadata GET, complete bounded QDocRoot/firmware/model schema with typed selected booleans/ports; session tokens, serials and unknown fields discarded, no login parameters or configuration changes'),
    'http-hp-ilo-info': ('native_xml/native_http_devices/native_http', 'native-http-ilo-info', 'Pinned read-only xmldata GET with complete bounded RIMP/HSI/MP schema, server/processor/firmware and selected typed NIC advertisements; serials/UUIDs discarded, no management invocation, credentials or returned-address connection'),

    'nbstat': ('native_netbios/advanced/native_udp', 'native-netbios-status', 'Pinned IPv4 NBSTAT with fresh transaction, canonical wildcard, exact question/owner/type/class/length and complete 46-byte statistics checks, bounded unique names and MAC advertisements; no broadcast, inferred user/vendor/AD identity or returned target'),
    'nbns-interfaces': ('native_netbios/native_udp', 'native-netbios-addresses', 'One pinned NBSTAT followed by a correlated NB name query for an advertised active unique host name on the same UDP peer; bounded address advertisements and explicit second-stage errors, no broadcast, returned-address query, target creation or complete-interface inference'),

    'fox-info': ('native_fox/native_inventory', 'native-fox-info', 'One pinned bounded typed Fox hello requiring complete header/delimiter and unique version/metadata fields; host IDs/VM UUIDs and unknown fields discarded, confirmed TLS preserved; no authentication, automation control or returned endpoints'),
    'drda-info': ('native_drda/native_inventory', 'native-drda-info', 'One unchained EXCSAT with AGENT/SQLAM manager offers, exact correlated DSS/EXCSATRD framing, unique attribute codepoints and CP037 metadata; class/release required and unmodified, no ACCSEC/SECCHK, credentials, database or SQL'),

    'cassandra-info': ('native_cassandra/native_inventory', 'native-cassandra-info', 'Four pinned framed strict-binary Thrift describe calls for cluster/API version/partitioner/snitch with exact method/sequence/field validation; explicit per-call exceptions and stopped framing failures, no login, CQL, keyspaces, rows or configuration writes'),
    'modbus-discover': ('native_modbus/native_inventory', 'native-modbus-device-info', 'Unit 1 only, function 43/MEI 14 regular read-device identification with MBAP transaction/unit correlation, increasing bounded pages and mandatory basic objects; no unit sweep, register/coil access, control write or returned URL following'),
    'nbd-info': ('native_nbd/native_inventory', 'native-nbd-info', 'Pinned passive oldstyle or bounded fixed-newstyle LIST/INFO and ABORT, up to 16 listed exports plus default metadata with explicit unsupported/denied/partial outcomes; no EXPORT_NAME, GO, transmission, block access or device attachment'),
    'ndmp-version': ('native_ndmp/native_inventory', 'native-ndmp-version', 'Validated NDMPv4 notification/CONNECT_OPEN and correlated bounded fragmented XDR host/server metadata with explicit denials; host IDs and reason/error text discarded, filesystem capacity assessed separately; no authentication, file access, tape, mover, backup or data requests'),
    'nntp-ntlm-info': ('native_nntp/native_ntlm/native_inventory/native_wire', 'native-nntp-ntlm-info', 'NNTP greeting/capabilities, advertised SASL/GENERIC or legacy GENERIC only after 500/501 unsupported capabilities, optional advertised same-socket STARTTLS with capability refresh; Type-1/strict Type-2 metadata only, no Type-3, credentials, articles, groups or posts'),

    'hadoop-namenode-info': ('native_hadoop/native_html/native_http', 'native-hadoop-namenode-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),
    'hadoop-datanode-info': ('native_hadoop/native_html/native_http', 'native-hadoop-datanode-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),
    'hadoop-secondary-namenode-info': ('native_hadoop/native_html/native_http', 'native-hadoop-secondary-namenode-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),
    'hadoop-jobtracker-info': ('native_hadoop/native_html/native_http', 'native-hadoop-jobtracker-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),
    'hadoop-tasktracker-info': ('native_hadoop/native_html/native_http', 'native-hadoop-tasktracker-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),
    'hbase-master-info': ('native_hadoop/native_html/native_http', 'native-hbase-master-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),
    'hbase-region-info': ('native_hadoop/native_html/native_http', 'native-hbase-region-info', 'Pinned allowlisted JMX object/typed role metadata with bounded unique attributes and fixed legacy HTML fallback on bare-host scope; exact role headings and selected visible fields, denied/malformed/cancelled outcomes explicit; no jobs, configuration, data/log contents, returned links, nodes or target creation'),

    'smb2-capabilities': ('native_smb/native_inventory', 'native-smb2-capabilities', 'Five independent pinned direct-TCP dialect negotiations including 3.1.1 with fresh preauthentication/encryption contexts, bounded correlated responses, selected per-dialect capability bits and limits, explicit failures; separately reported same-socket NTLM metadata may follow once when advertised, no completed authenticated session, share or file access'),
    'smb2-security-mode': ('native_smb/native_inventory', 'native-smb2-security-mode', 'Five independent direct-TCP SMB2/3 dialect negotiations and typed securityMode per accepted dialect; correlated complete responses and explicit failures, no completed session authentication, access or enforcement inference'),
    'smb2-time': ('native_smb/native_inventory/time_format', 'native-smb2-time', 'Validated per-dialect negotiation FILETIME system/start advertisements with range/zero/inversion handling; uptime only when ordered, no clock trust, OS, patch-state or CVE inference'),
    'http-bigip-cookie': ('native_http/native_http_extra', 'native-http-bigip-cookie', 'Exact legacy IPv4 decimal persistence-cookie decoding with address/port byte-order validation and unsupported-encoding counts; pool names and all cookie values discarded, no returned address following or vendor inference'),
    'http-favicon': ('native_http/native_http_extra', 'native-http-favicon', 'Pinned selected favicon GET, complete bounded matching image MIME/signature and ICO directory bounds with MD5/SHA-256 content identifiers; no rendering, HTML icon crawling, redirects or product database inference'),
    'http-apache-server-status': ('native_http/native_http_extra', 'native-http-apache-status', 'One pinned auto-format status GET, complete bounded UTF-8 schema with required typed access/uptime counters and selected numeric/version/MPM advertisements; client/request/URL and unknown fields discarded, no administrative actions'),
    'http-trace': ('native_http/native_http_extra', 'native-http-trace', 'One credential-free pinned TRACE on bare-host scan scope with a fresh diagnostic marker, complete message/http and exact request/header reflection checks; marker/body discarded, no cookie/authentication or browser exploit'),
    'http-traceroute': ('native_http', 'native-http-trace-hop', 'At most five bounded TRACE requests on the fixed root path, one per Max-Forwards budget 0-4 with a fresh inert marker and a closed connection; smallest echoing budget bounds the forwarding distance, uniform explicit 405/501 records only method policy. Content/headers/cookies discarded, no budget above four, proxy enumeration, mutation, body, credential or redirect; hop advertisements do not prove proxy presence, topology or vulnerability'),
    'dhcp-discover': ('advanced/native_dhcp/native_udp', 'native-dhcp-offer', 'One connected selected-peer DHCPDISCOVER with a fresh xid and random chaddr, single correlated DHCPOFFER/ACK required with complete bounded option stream; offered address/mask/routers/DNS/domain/broadcast/lease/server advertisements only, identifiers and relay data discarded. No REQUEST, commit, renewal, release, broadcast, relay or retry; source-port-68 servers and pool/authorization state remain unassessed'),
    'http-aspnet-debug': ('native_aspnet_trace/native_http', 'native-http-aspnet-trace', 'One bounded GET on the fixed /trace.axd path; row only for complete HTTP 200 text/html containing both case-insensitive trace-page markers within the body limit. Body/headers/cookies discarded, configuration-exposure observation only, no case variant, traversal, query, POST, credential, redirect or repeat request'),
    'ssl-poodle': ('native_sslv3_cbc/native_wire', 'native-sslv3-cbc', 'One SSLv3 ClientHello offering only three CBC suites on a pinned selected TLS endpoint, single bounded ServerHello classification; a selected SSLv3 CBC suite is CBC-mode negotiation evidence only. No ClientKeyExchange, CCS, Finished, keys or application data, no downgrade fallback or retry; exploitability, data recovery and CVE proof are not asserted'),
    'ssl-ccs-injection': ('native_ccs_injection/native_wire', 'native-ccs-injection', 'One ClientHello immediately followed by an early ChangeCipherSpec before any ServerHello is consumed, at most four bounded records on a pinned TLS endpoint; explicit alert rejection, early-CCS acceptance, or ServerHello without CCS. No ClientKeyExchange, Finished, application data, keys or retransmission; CVE-2014-0224-class precondition only, no exploit or decryption claim'),
    'http-waf-detect': ('native_http_waf/native_wire/native_http', 'native-http-waf-response-filter', 'Two inert GETs on the same pinned endpoint (baseline and angle-bracket marker query), bounded status/Location/body-length comparison with a bounded vendor/interstitial phrase list; failed baseline suppresses the marker request. Bodies/headers/cookies discarded, no script/SQL/shell/traversal/header-injection/POST/credential/redirect; filtering observation only, no WAF product, rule coverage or bypass claim'),
    'dns-cache-snoop': ('native_dns_cache/native_dns/native_wire', 'native-dns-cache-snoop', 'At most six connected selected-peer RD=0 A queries for a fixed compile-time public name list, one datagram each with fresh identifiers and no retry; cache presence requires an echoed question/id, TC=0, RCODE=0 and an owned A record. One bounded row with matched public names or an explicit unassessed record; no user names, dictionary, zone transfer, recursion request, DNSSEC validation or address follow-up'),
    'http-internal-ip-disclosure': ('native_http/native_http_extra', 'native-http-internal-address', 'Bare-host selected path and images HTTP/1.0 GET without Host; complete supported single redirect Location with private IP-literal parsing and mapped normalization, excluding connected peer; raw URLs/secrets discarded, no redirect, DNS or target creation'),

    'gopher-ls': ('native_gopher/native_inventory', 'native-gopher-menu', 'One pinned empty-selector request with complete CRLF/period framing, at most 128 typed root menu records and 16 KiB; separate information/error counts, first 32 resource advertisements retained with explicit display limits; no returned host, selector, URL, file, search or session is followed'),
    'vnc-info': ('native_vnc/native_inventory', 'native-vnc-info', 'Pinned RFB 3.3/3.7/3.8 version and complete security-list negotiation; only advertised VeNCrypt envelope selected to enumerate 0.2 subtypes with explicit partial-stage errors; no authentication subtype, credentials, ClientInit, desktop name, framebuffer or input requests'),
    'rdp-ntlm-info': ('native_rdp/native_inventory/native_wire', 'native-rdp-ntlm-info', 'One validated X.224 CredSSP offer, real same-connection cancellable TLS upgrade and credential-free Type-1 TSRequest; strict complete DER/SPNEGO and Type-2 metadata with explicit rejection; no Type-3, credentials, binding proof, MCS/GCC, desktop or effective-NLA/OS/CVE inference'),
    'quake3-info': ('native_quake/native_udp', 'native-quake3-info', 'One pinned UDP status query with fresh echoed challenge, complete bounded server-info/status framing and allowlisted advertisements; player names/passwords/unknown fields discarded, no game session, rcon, master lookup or TCP-port inference'),
    'ajp-headers': ('native_ajp/native_inventory', 'native-ajp-headers', 'Root-path AJP HEAD with actual local source and selected host/port, zero request content and no attributes/credentials; complete bounded header/body/end-response frames, repeated headers with known-sensitive redaction and discarded body; no redirect or returned-target following'),
    'ajp-methods': ('native_ajp/native_inventory', 'native-ajp-methods', 'One root-path AJP OPTIONS with complete bounded framing, explicit status and typed repeated Allow advertisements; no advertised method execution, credentials, request attributes, file access or authorization/CVE inference'),
    'ssl-cert-intaddr': ('observe/native_certificate', 'native-certificate-internal-addresses', 'Already-observed peer certificate only, complete bounded DER framing and exact subject CN / SAN IP or DNS-literal parsing; private/loopback/link-local IPv4/IPv6 with mapped normalization; no DNS, AIA/CRL, returned-target connection, extra handshake or trust/reachability claim'),
    'ldap-rootdse': ('native_ldap/native_inventory', 'native-ldap-rootdse', 'One anonymous empty-DN base-scope selected-attribute search on pinned LDAP/LDAPS or GC endpoints; complete bounded correlated BER/result and explicit denial/referral/display limits; no bind, subtree/object traversal, credential, referral connection, write or AD-identity inference'),
    'x11-access': ('native_x11/native_inventory', 'native-x11-access', 'One credential-free X11 connection setup, requiring complete bounded nested screen/format/visual structures before acceptance; explicit rejection or further-authentication outcomes, selected vendor/release metadata; no core requests, images, input, windows or access-list inference'),
    'ntp-info': ('advanced/native_ntp/native_udp', 'native-ntp-info', 'Correlated NTP clock metadata with explicit era ambiguity plus one selected system READVAR after confirmed time response; bounded complete nonoverlapping mode-6 assembly and explicit errors, stratum-zero/KoD skips follow-up; no clients/peers, amplification probes or clock/config changes'),
    'rpcinfo': ('native_rpc/native_inventory/native_udp', 'native-rpc-info', 'Pinned RPC mapper DUMP versions 4/3/2 with fallback only after explicit unavailability, fresh XIDs, complete bounded XDR and TCP record assembly or correlated UDP; numeric registrations and universal-address advertisements only, no registration writes, indirect calls or returned-endpoint connections'),
    'memcached-info': ('native_memcached/native_datastore/native_udp', 'native-memcached-metadata', 'Pinned TCP/TLS or extended UDP stats and stats settings with complete framing, typed allowlisted statistics/security settings, explicit command failures and bounded correlated out-of-order UDP reassembly; no keys, values, paths, credentials or writes'),
    'knx-gateway-info': ('native_knx/native_udp', 'native-knx-gateway-info', 'One endpoint-pinned IPv4 unicast Description request with actual source HPAI; complete mandatory device and service-family blocks with typed addresses; no broadcast, multicast join, bus telegram, tunnel or control writes'),
    'murmur-version': ('native_murmur/advanced', 'native-murmur-version', 'Selected UDP legacy ping plus bounded protobuf fallback with echoed transaction value and typed version/user/capacity metadata; no voice, login, media or corresponding TCP-port inference'),
    'hddtemp-info': ('native_hddtemp/native_inventory', 'native-hddtemp-info', 'Passive EOF-terminated banner with at most 32 complete disk records, typed C/F readings and explicit unavailable/sleep/error status; no application command, device path access or hardware-health inference'),
    'http-generator': ('observe/native_http/native_html', 'native-http-generator', 'Existing scoped GET only, complete HTTP 200 UTF-8 text/html framing, exact generator name/content attributes with bounded entity decoding and inert/raw-text exclusion; no redirects, script execution or resource following'),
    'icap-info': ('native_icap/native_inventory', 'native-icap-info', 'OPTIONS only on five fixed endpoint-pinned paths, complete bounded headers, required typed service-state tag and successful method/encapsulation metadata, per-path denials; no content adaptation, credentials or HTTP-body submission'),
    'tls-alpn': ('tls/native_alpn', 'native-tls-alpn', 'Up to eight cancellable real TLS handshakes with bounded explicit ALPN offers and selected-protocol elimination, including TLS 1.3 encrypted extensions; no application data, certificate trust or unsupported-protocol claims'),
    'dict-info': ('native_dict/native_inventory', 'native-dict-info', 'DICT greeting message-ID validation, bounded SHOW SERVER with dot unescaping and mandatory final success; denials explicit, no credentials, database selection or definitions'),
    'rtsp-methods': ('native_rtsp/native_inventory', 'native-rtsp-methods', 'One RTSP/1.0 OPTIONS request, matching CSeq and complete bounded Public/Allow headers, explicit status and selected server advertisement; no media, session setup or method execution'),
    'sip-methods': ('native_sip/native_inventory', 'native-sip-methods', 'Pinned TCP/TLS and extended UDP OPTIONS with Max-Forwards zero, strong transaction IDs, compact headers, complete bounded framing and selected methods/extensions; no calls, registration, authentication or redirects'),
    'smtp-ntlm-info': ('native_inventory/native_mail_ntlm/native_ntlm', 'native-smtp-ntlm-info', 'Exact EHLO NTLM advertisement, same-connection AUTH NTLM and credential-free Type-1, strict canonical Type-2 target metadata; no Type-3, credentials or delivery'),
    'imap-ntlm-info': ('native_inventory/native_mail_ntlm/native_ntlm', 'native-imap-ntlm-info', 'Exact AUTH=NTLM capability, tagged AUTHENTICATE and credential-free Type-1, strict Type-2 metadata; PREAUTH skips negotiation, no login/mailbox commands or Type-3'),
    'pop3-ntlm-info': ('native_inventory/native_mail_ntlm/native_ntlm', 'native-pop3-ntlm-info', 'Exact SASL NTLM capability, AUTH NTLM and credential-free Type-1 on the same connection, strict Type-2 metadata; no Type-3, credentials or message access'),
    'pptp-version': ('native_pptp/native_inventory', 'native-pptp-version', 'Complete fixed-size Start-Control-Connection-Reply with magic/control/result checks and bounded advertised host/vendor/firmware/capabilities; no call setup, GRE/PPP or authentication'),
    'nat-pmp-info': ('native_natpmp/advanced', 'native-nat-pmp-info', 'External-address query only on selected UDP port, exact opcode/length/version and explicit result/epoch; denied address fields discarded, no returned address following or mapping operations'),
    'bacnet-info': ('native_bacnet', 'native-bacnet-info', 'Pinned IPv4 unicast ReadProperty for nine device metadata properties; complete BVLC/NPDU/tags and invoke/object/property correlation, typed strings/numeric vendor and explicit errors; no broadcast, routing or control writes'),
    'http-robots.txt': ('native_http/native_http_content', 'native-http-robots', 'Complete bounded UTF-8 crawler directives with agent/allow/disallow/sitemap advertisements and explicit denied/malformed outcomes; selected URL path retained, no returned path is followed'),
    'coap-resources': ('native_coap/native_link_format/native_wire', 'native-coap-resources', 'Endpoint-pinned UDP/DTLS GET with validated relative URI, correlated tokens, separate-response acknowledgements and bounded Block2/ETag collection; complete link-format advertisements only, no resource following or writes'),
    'enip-info': ('native_enip', 'native-enip-info', 'TCP/UDP correlated ListIdentity with bounded complete identity items, numeric vendor/type IDs and advertised addresses; no CIP sessions, control writes or returned-address following'),
    'docker-version': ('native_http/native_http_api', 'native-docker-version', 'Pinned GET version schema on selected API path or engine ports; version/component metadata only, no container operations'),
    'couchdb-stats': ('native_http/native_http_api', 'native-couchdb-stats', 'Bounded numeric stats plus GET configuration metadata on legacy/modern node paths; administrator values are discarded and denials remain explicit'),
    'couchdb-databases': ('native_http/native_http_api', 'native-couchdb-databases', 'Bounded typed catalog names from the selected all-databases endpoint; no database contents or writes'),
    'riak-http-info': ('native_http/native_http_api', 'native-riak-http-info', 'Pinned GET stats with schema-checked node, architecture, backend and component advertisements; unrelated fields discarded'),
    'snmp-info': ('datagram_discovery/native_snmp', 'native-snmp-info', 'Correlated complete unauthenticated SNMPv3 USM replies with numeric enterprise, typed engine ID and boot/time advertisements; IDs are never followed or treated as verified manufacturers'),
    'http-ntlm-info': ('native_http/native_ntlm', 'native-http-ntlm-info', 'Advertised 401 NTLM/Negotiate endpoint, one credential-free Type-1 request on the scoped path, validated Type-2 names/version/time; no Type-3 or stored challenge'),
    'telnet-ntlm-info': ('native_telnet/native_ntlm', 'native-telnet-ntlm-info', 'Advertised MS-TNAP NTLM modifier, Type-1 IS and length-checked Type-2 REPLY with escaped IAC support; no Type-3 or terminal operation'),
    'mongodb-info': ('native_mongodb/native_bson', 'native-mongodb-info', 'Correlated OP_MSG buildInfo/serverStatus with selected bounded metadata, explicit denial outcomes and CRC32C validation; no documents or credentials'),
    'mongodb-databases': ('native_mongodb/native_bson', 'native-mongodb-databases', 'Authorized listDatabases catalog names/size/empty metadata; no database contents, writes or authentication attempts'),
    'telnet-encryption': ('native_telnet', 'native-telnet-encryption', 'Fragment-safe ENCRYPT negotiation with explicit per-direction replies; option support is not active encryption or CVE proof'),
    'mysql-info': ('native_mysql', 'native-mysql-info', 'Passive protocol-10 version, capability/status flags, character set and auth plugin; challenges and connection IDs are discarded'),
    'dns-nsid': ('native_dns', 'native-dns-nsid', 'TCP/UDP nonrecursive CHAOS TXT id.server/version.bind and EDNS NSID; correlated full replies, no returned name is followed'),
    'epmd-info': ('native_epmd', 'native-epmd-info', 'Complete EOF-terminated NAMES response with mapper port and node names/ports; node ports are not contacted'),
    'http-headers': ('native_http/native_http_metadata', 'native-http-headers', 'Pinned response header inventory preserving repeated fields; sensitive values are redacted and long values explicitly truncated'),
    'http-server-header': ('native_http/native_http_metadata', 'native-http-server-header', 'Server advertisements from pinned scoped responses; no unscoped alternate-host probes or product proof'),
    'http-date': ('native_http/native_http_metadata/time_format', 'native-http-date', 'Three HTTP date wire formats with calendar validation and request-start skew; caching/network delay remains explicit'),
    'http-auth': ('native_http/native_http_metadata', 'native-http-auth-schemes', 'Repeated challenge scheme, realm, algorithm, qop and charset inventory; nonces and auth tokens are discarded, credentials are never sent'),
    'amqp-info': ('native_amqp', 'native-amqp-info', 'AMQP 0-9-1 Connection.Start typed server properties, mechanisms and locales; stops before authentication'),
    'daytime': ('native_inventory/native_datagrams', 'native-daytime', 'Bounded one-line TCP/UDP server clock advertisement; clock accuracy is not independently verified'),
    'rfc868-time': ('native_inventory/native_datagrams', 'native-rfc868-time', 'Complete 32/64-bit network-order TCP/UDP time; era ambiguity is explicit'),
    'stun-info': ('native_datagrams', 'native-stun-info', 'Correlated binding reply with IPv4/IPv6 mapped and XOR-mapped addresses; no address is followed'),
    'stun-version': ('native_datagrams', 'native-stun-version', 'Software advertisement from the correlated binding reply; absence is not a product/version claim'),
    'ssh2-enum-algos': ('native_ssh', 'native-ssh-algorithms', 'All ten SSH2 KEXINIT lists, including both directions; no authentication'),
    'rsync-list-modules': ('native_inventory', 'native-rsync-modules', 'Complete terminated module listing, up to 128 entries; no module selection'),
    'socks-auth-info': ('native_inventory', 'native-socks-authentication', 'Separate no-auth, GSSAPI and username/password offers; no forwarding or credentials'),
    'imap-capabilities': ('native_inventory', 'native-imap-capabilities', 'Complete tagged CAPABILITY response; explicit endpoint and optional TLS'),
    'pop3-capabilities': ('native_inventory', 'native-pop3-capabilities', 'Complete dot-terminated CAPA response, preserving arguments; optional TLS'),
    'smtp-commands': ('native_inventory', 'native-smtp-commands', 'EHLO capabilities and HELP reply/status; no delivery, relay or authentication'),
}


# Reviewed native scope, including conservative partial and explicit deferral records.
IMPLEMENTED.update({'acarsd-info': ('native_acarsd/native_inventory',
                 'native-acarsd-info',
                 'One passive selected-peer greeting max4096B with acarsd marker plus selected '
                 'version/API/authorization/client/frequency/license ads; admin email/host/port/UUID/raw '
                 'data discarded, no command/login/client-list/returned peer'),
 'afp-ls': ('native_afp_ls/native_afp_volumes/native_afp/scanner/advanced',
            'native-afp-ls',
            'Explicit afp_guest_inventory and observed supported AFP status/NoUserAuthent; one bounded guest '
            'volume-root listing, max32 name/type ads, own volume/session resources closed; no '
            'contents/owners/IDs/credentials/recursive traversal or complete-directory claim'),
 'auth-owners': ('native_ident/native_inventory',
                 'native-ident-control-owner',
                 'Exact owned selected control-connection port pair only; correlated RFC1413 USERID/error '
                 'parsing and bounded ASCII UNIX owner advertisement when supported; no unrelated '
                 'connection/user lookup, login or verified identity proof'),
 'auth-spoof': ('native_ident/native_inventory',
                'native-ident-invalid-pair-context',
                'One fresh invalid zero-port pair only after complete valid owned-pair reply; qualified '
                'response-policy context with synthetic identifiers discarded, no '
                'malware/authentication-bypass proof or unrelated owner lookup'),
 'backorifice-info': ('native_backorifice/native_udp',
                      'native-backorifice-info',
                      'One no-password PING on selected connected UDP/31337 using documented obfuscation and '
                      'a fresh packet ID; exact decrypted magic, size, echoed packet identifier and packet '
                      'type and bounded complete PONG version/host structure required. Only a bounded '
                      'unverified version advertisement is retained; host, packet ID and raw payload '
                      'discarded. Full SYSINFO/host/plugin inventory is deliberately excluded; no password '
                      'guessing, process/file/registry/plugin action, redirect, flood or returned-peer '
                      'connection. Invalid/missing/password-required replies remain unassessed Echoed packet '
                      'ID must match the fresh request, but the shared no-password obfuscation is not '
                      'authenticated identity or cryptographic replay protection.'),
 'bittorrent-discovery': ('native_dht/native_udp',
                          'native-dht-discovery',
                          'At most one BEP 5 ping and one BEP 5/32 find_node on the same selected connected '
                          'UDP/6881-6889 peer; fresh distinct transaction IDs, stable responder ID and '
                          'canonical bounded bencoding required. Random local node ID is the search target; '
                          'up to128 contacts per family parsed and first16 distinct endpoint advertisements '
                          'displayed. No bootstrap, get_peers, infohash/file/user lookup, token use, '
                          'announce_peer, traversal, returned-peer connection or target expansion; '
                          'advertised peers are not confirmed reachable clients'),
 'cccam-version': ('native_cccam/native_inventory',
                   'native-cccam-version',
                   'At most two independent passive TCP greetings share one original cancellable deadline on '
                   'the selected pinned endpoint. Both exact16-byte greetings must pass the bounded '
                   'chi-square screen and20ms quiet/EOF window and must differ; no client byte, credential '
                   'or raw greeting retained. Low-confidence protocol heuristic only, unrelated '
                   'random-challenge protocols can match; no actual '
                   'product/release/authentication/installed-state proof or confirmed-protocol promotion. '
                   'Automatic candidate ports12000/12001/16000/16001 or explicitCCCAM alias; no override of '
                   'NDMP10000.'),
 'dhcp-discover': ('native_dhcp/native_udp/advanced',
                   'native-dhcp-offer',
                   'One connected selected-unicast UDP/67 DHCPDISCOVER with fresh xid and random chaddr; one '
                   'complete correlated BOOTP/DHCP DHCPOFFER or DHCPACK with bounded options. Offered '
                   'address, subnet, routers, DNS, domain, broadcast, lease and server metadata only; '
                   'identifiers and relay data discarded. No DHCPREQUEST, lease commit/renewal/release, '
                   'address/route changes, broadcast, relay or retry; servers requiring source port 68 and '
                   'pool/authentication/security conclusions remain unassessed'),
 'dicom-cfind-ls': ('native_dicom_cfind/native_inventory',
                    'native-dicom-cfind-ls',
                    'After observed DICOM, one plaintext Study Root STUDY-level C-FIND under bounded UL '
                    'association with max64 pending responses then cancel; only '
                    'counts/attribute-presence/modality codes, no patient '
                    'identifiers/names/UIDs/dates/content/retrieval/store or authorization proof'),
 'dicom-web-enum': ('native_dicomweb/scanner',
                    'native-dicom-web-enum',
                    'At most five fixed pinned QIDO-RS /studies?limit=21 candidate roots, stop on first '
                    'complete typed DICOM JSON; counts/attribute-presence/modality only, PHI/UIDs/bodies '
                    'discarded; no WADO/STOW/retrieval/write/credential/redirect or deployment/access proof'),
 'dns-nsec-enum': ('native_dns_nsec/native_dns_zone/scanner/advanced',
                   'native-dns-nsec-intervals',
                   'Explicit selected zone, at most four authoritative same-peer NSEC interval steps with '
                   'complete IDs/questions/uncompressed next-owner/type bitmap validation; names remain '
                   'within zone, no DNSSEC-signature/trust/global completeness or target expansion'),
 'dns-nsec3-enum': ('native_dns_nsec/native_dns_zone/scanner/advanced',
                    'native-dns-nsec3-intervals',
                    'Explicit selected zone, one NSEC3PARAM selection and at most four authoritative '
                    'same-peer hashed interval steps, bounded SHA1<=250 extra iterations/32B salt, typed '
                    'complete framing; no cracking/dictionary/DNSSEC signature/global completeness or '
                    'returned-address scan'),
 'flume-master-info': ('native_flume/native_http/scanner',
                       'native-flume-master-info',
                       'Selected web port35871 or explicit /flumemaster.jsp gates at most three bounded '
                       'fixed-page GETs preserving TLS and one overall deadline. HTTP200 text/html with '
                       'exact Flume Master title/version context is required. Selected version/build/server, '
                       'bounded node/quorum/root advertisements and exact environment/configuration '
                       'properties only; builder/user identity, unknown keys and credential-bearing URI '
                       'values discarded. No returned location, config change, command, credential, cookie, '
                       'redirect, topology/trust/product/CVE proof.'),
 'freelancer-info': ('native_freelancer/native_udp',
                     'native-freelancer-info',
                     'One fixed 21-byte selected-unicast UDP/2302 status request and one at most 4096-byte '
                     'reply with exact prefix, bounded fixed-offset player/password flags and complete '
                     'name/description terminators. Public advertised counts/password flag/name/description '
                     'only; sanitized bounded text retained, no installed-game/occupancy/access-policy/CVE '
                     'proof. No game join, player query, session, broadcast, retry, returned-peer action or '
                     'target expansion'),
 'http-chrono': ('native_http_chrono/native_http',
                 'native-http-request-timing',
                 'Monotonic elapsed time of already scheduled complete pinned diagnostic HTTP requests '
                 'grouped by method/scope: at most 16 groups, 64 samples each, count/min/max/mean '
                 'microseconds and status codes. Query values/digests discarded. No additional request, '
                 'repeated benchmark load or crawl; measurement includes connection/TLS/transfer/scheduling '
                 'and does not isolate server processing time or prove performance/DoS risk.'),
 'http-config-backup': ('native_http_resources/native_http/scanner',
                        'native-http-config-backup-metadata',
                        'At most eight explicit relative metadata paths; only supported config/settings '
                        'backup-suffixed paths with successful complete HEAD receive one bounded GET on the '
                        'pinned endpoint preserving TLS. Strict selected JSON-object or INI field and '
                        'credential-shaped-key counts only; keys, values and bodies discarded. No filename '
                        'generation, CMS PHP/swap coverage, traversal, secret retention, login, write, '
                        'redirect or deployment/vulnerability proof.'),
 'http-default-accounts': ('auth/factory_credentials/scanner',
                           'native-http-default-account',
                           'Fresh explicitly enabled credential audit only: a documented product-specific '
                           'RabbitMQ management or ActiveMQ Classic HTTP Basic pair was actually accepted '
                           'under existing protocol/candidate/attempt/delay limits. Projection adds no '
                           'attempt or saved-credential replay; retains product/profile/protocol only, no '
                           'usernames, secrets, indexes or cookies. Accepted authentication is not effective '
                           'privilege, factory configuration, arbitrary product/account coverage or CVE '
                           'proof.'),
 'http-drupal-enum': ('native_drupal_manifest/native_http/scanner',
                      'native-http-drupal-manifest',
                      'Only explicitly selected machine-name .info.yml or .info paths receive HEAD and, '
                      'after HTTP200, one bounded same-peer GET preserving TLS. Modern and legacy selected '
                      'scalar manifest fields only; strict duplicate/unsupported-text profiles rejected, '
                      'descriptions/dependencies/links discarded. No wordlist, LICENSE probing, crawl, '
                      'installed/enabled-component, effective compatibility, exact deployed-release or CVE '
                      'proof; unsupported YAML/INI remains unassessed.'),
 'http-exif-spider': ('native_image_metadata/native_http',
                      'native-http-selected-image-metadata',
                      'Only explicitly selected .jpg/.jpeg URI receives the existing pinned GET: complete '
                      'HTTP200 image/jpeg, bounded JPEG segment/scan framing, one EXIF APP1 and supported '
                      'TIFF IFD0 selected tags. Make/model/software/orientation and frame dimensions are '
                      'unverified advertisements; GPS/people/date/serial/raw image data discarded. No '
                      'spider, image-link traversal, rendering/pixel validation, device/ownership/OS '
                      'identity or vulnerability proof; over32KiB and unsupported profiles unassessed.'),
 'http-fetch': ('native_http_fetch/native_http/scanner',
                'native-http-fetch',
                'At most eight explicitly configured unique relative metadata paths receive one bounded GET '
                'on the pinned endpoint preserving TLS and one overall deadline. Complete response status, '
                'normalized MIME type and discarded-body byte count only. No response '
                'body/header/cookie/credential/redirect-location retention, pattern spider, local '
                'destination file write, extraction, returned target or resource/access/vulnerability '
                'proof.'),
 'http-open-redirect': ('native_redirect_query/native_http/scanner',
                        'native-http-open-redirect',
                        'Only explicit selected URLs with exactly one allowlisted redirect query parameter '
                        'permit one pinned GET with a fresh128-bit reserved.invalid HTTPS destination '
                        'replacing only that value. Other query bytes/order/path, '
                        'peer/interface/TLS/Host/SNI preserved; strict unambiguous3xx Location must exactly '
                        'equal entire canary for qualified low-risk arbitrary-destination indicator. No '
                        'destination DNS/follow-up, crawler, auth/cookie/header/query/body/canary retention '
                        'or executable-injection/CVE proof; fixed approved targets and malformed/ambiguous '
                        'responses cannot qualify.'),
 'http-traceroute': ('native_http_trace/native_wire/scanner',
                     'native-http-trace-hop',
                     'One pinned TRACE / with Max-Forwards:0 under explicit extended HTTP checks, bounded '
                     'response status and reflected request-line/header framing, Via advertisement only; no '
                     'multi-hop route reconstruction, topology or transparent proxy identity proof, '
                     'credential or redirect follow-up.'),
 'http-unsafe-output-escaping': ('native_output_context/native_html/observe',
                                 'native-http-inert-output-context',
                                 'Existing selected HTML must contain an explicitly supplied inert '
                                 'cumo-escape-probe tag/nonce query value as actual markup outside comments, '
                                 'attributes and raw-text/foreign/template contexts. Only selected parameter '
                                 'names retained; nonce/query/response snippets discarded. No payload '
                                 'generation, extra request, script execution, crawl or executable-XSS '
                                 'proof; intentional rich-text handling can match.'),
 'http-vhosts': ('native_http_vhosts/native_http/scanner',
                 'native-http-explicit-vhosts',
                 'One baseline root GET plus at most eight operator-supplied DNS-name root GETs on the same '
                 'pinned IP/port/interface within one deadline, preserving HTTPS and using each selected '
                 'name as Host/SNI. Existing exclusions apply to peer/original/virtual names. '
                 'Status/media-type/ephemeral-body-equality comparison only; no retained '
                 'body/hash/header/cookie, DNS/wordlist/control hostname, redirect, hostname '
                 'existence/ownership/application or trusted-identity proof.'),
 'iec61850-mms': ('native_mms/native_inventory/scanner/advanced',
                  'native-mms-identify',
                  'Pinned selector1 ISO/COTP/session/presentation/ACSE/MMSv1 Identify-only association with '
                  'fresh invoke, definite BER and bounded segmentation; vendor/model/revision advertisements '
                  'then conclude/release; no variables/datasets/files/control/credentials or full '
                  'interoperability claim'),
 'ldap-search': ('native_ldap_search/native_inventory/scanner/advanced',
                 'native-ldap-selected-object',
                 'Explicit ldap_search_base plus TCP extended checks after LDAP identification; one '
                 'exact-object anonymous base search with twelve selected text attributes, exact returned DN '
                 'and complete entry/result required; no bind/tree walk/referral/password/hash/write'),
 'lexmark-config': ('native_lexmark/native_udp',
                    'native-lexmark-config',
                    'One 17-byte selected-unicast root IN-PTR query on UDP/9100, or supplemental UDP/5353 '
                    'after existing DNS-SD only when printers are allowed. One at most 4096-byte complete '
                    'bounded DNS response with matching or mDNS zero transaction ID, nontruncated success '
                    'flags, root/empty question and bounded record sections. Product/IEEE1284 model and '
                    'password-set/type flags only; MDNSNAME, hosts, addresses, serials, hardware/product IDs '
                    'and raw TXT discarded. Printer exclusion honored; no broadcast/multicast, credential, '
                    'configuration write, returned-target connection or identity/vulnerability proof'),
 'maxdb-info': ('native_maxdb/native_inventory',
                'native-maxdb-info',
                'One selected TCP DBM handshake/dbm_version/db_enum sequence, max16KiB per framed reply; '
                'selected VERSION/BUILD/OS/INSTROOT/SYSNAME and database instance/path/version/kernel/state '
                'advertisements only; unknown fields discarded, no logon/password/SQL/configuration or '
                'returned peer, legacy profile and unverified advertisements'),
 'mikrotik-routeros-version': ('native_mikrotik/native_inventory',
                               'native-mikrotik-routeros-version',
                               'Two fixed legacy plaintext Winbox index/list requests over pinned '
                               'connections, bounded header/body/chunk framing and selected module/package '
                               'dotted-version ads; no login/configuration/file/returned peer, secure/newer '
                               'profiles and patch proof unassessed'),
 'ms-sql-config': ('native_mssql_session/auth_attempt/auth/scanner',
                   'native-mssql-config',
                   'Fresh accepted explicitly configured verified-TLS SQL audit session; fixed eight-name '
                   'sys.configurations value_in_use projection, strict bounded TDS rows; no arbitrary SQL, '
                   'secret, setting change or effective-configuration claim'),
 'ms-sql-dac': ('native_sql_browser/native_udp',
                'native-mssql-dac',
                'One directed UDP/1434 SQL Browser instance query and at most four per-instance DAC-port '
                'queries within one original cancellable deadline; complete bounded ASCII records and exact '
                'DAC version/length required. Retained local bindings force distinct local source ports to '
                'reduce late-response confusion because replies do not echo an instance or nonce. Returned '
                'instance/version/port metadata only; names/optional paths discarded; port 0 and silence do '
                'not prove disabled or secure DAC. No advertised-port TCP connection, login, SQL command or '
                'administrative session'),
 'ms-sql-empty-password': ('native_mssql_session/auth_attempt/auth/scanner',
                           'native-mssql-empty-password',
                           'Qualified projection only after a fresh explicitly configured SQL login accepted '
                           'an empty supplied secret over verified TLS; no added login, credential '
                           'retention, stored-password or privilege proof'),
 'ms-sql-hasdbaccess': ('native_mssql_session/auth_attempt/auth/scanner',
                        'native-mssql-database-access',
                        'Fresh accepted configured SQL session; TOP16 sys.databases name/HAS_DBACCESS '
                        'advertisements only, no database switch, object/data access or '
                        'completeness/privilege proof'),
 'ms-sql-query': ('native_mssql_session/auth_attempt/auth/scanner',
                  'native-mssql-query',
                  'Only fixed ProductVersion/DB_NAME/transaction-count metadata on fresh accepted configured '
                  'audit; bounded correlated TDS, no operator-supplied SQL, file or data query'),
 'ms-sql-tables': ('native_mssql_session/auth_attempt/auth/scanner',
                   'native-mssql-tables',
                   'Fresh configured accepted audit, TOP16 current-database INFORMATION_SCHEMA.TABLES '
                   'schema/name/type advertisements only; no table rows, arbitrary SQL, traversal or '
                   'completeness claim'),
 'msrpc-enum': ('native_msrpc/native_inventory',
                'native-msrpc-endpoint-map',
                'Pinned EPMv3/NDR32 bind, at most four one-entry endpoint-map pages and same-association '
                'cursor free within original budget; bounded interface/version/transport/port ads only, no '
                'annotations/object IDs, service invocation or endpoint following'),
 'mysql-empty-password': ('native_mysql_session/auth_attempt/auth/scanner',
                          'native-mysql-empty-password',
                          'Qualified projection only from fresh explicitly configured classic MySQL '
                          'acceptance of an empty supplied secret; records actual TCP/verified-TLS context, '
                          'no extra login or stored-password/privilege proof'),
 'ncp-enum-users': ('native_ncp_users/native_inventory',
                    'native-ncp-enum-users',
                    'After validated selected NCP server metadata, one separate owned anonymous slot, '
                    'literal root resolve and one class-filtered NDS User search then destroy when '
                    'synchronized; sequence/task/full16-bit slot and bounded independently flagged DSI '
                    'fields, counts only, no identities/login/continuation/treewalk/write/returned endpoint'),
 'netbus-version': ('native_netbus/native_inventory',
                    'native-netbus-version',
                    'Passive bounded CR-terminated NetBus banner with selected strict dotted numeric version '
                    'token only; no credentials or host commands, reference authentication-dependent '
                    'honeypot distinction omitted; advertisements do not prove product or installed version'),
 'nfs-ls': ('native_nfs4/native_inventory',
            'native-nfs4-root-list',
            'One anonymous NFSv4.0 PUTROOTFH+initial READDIR, max8KiB/64 parsed/first16 name/type/size '
            'advertisements; namespace root only, no continuation/child LOOKUP/file read/mount/session/write '
            'or completeness proof'),
 'nfs-statfs': ('native_nfs4/native_inventory',
                'native-nfs4-space',
                'Pinned NFSv4.0 anonymous PUTROOTFH+GETATTR for six file/byte-capacity attributes only, '
                'fresh RPC XID/echoed tag and strict bounded XDR; partial supported subsets explicit, no '
                'MOUNT/session/open/content/referral/returned-host action'),
 'ovs-agent-version': ('native_agent_document/native_xmlrpc/native_http/observe',
                       'native-http-ovs-agent-document',
                       'Historical response-pattern fingerprint only: exact selected-root interface document '
                       'gives a2.2-compatible candidate; root HEAD501 gates GET501 then one existing fixed '
                       'read-only XML-RPC system.listMethods POST, exact supported403 error shapes '
                       'give3.0/3.0.1-compatible candidates. No getter, arbitrary RPC, credentials/cookies, '
                       'management action, duplicate POST, returned endpoint or confirmed '
                       'installed-product/release/identity claim; addresses/error bodies discarded.'),
 'quake3-master-getservers': ('native_quake_master/native_udp',
                              'native-quake3-master',
                              'One classic getservers protocol68 request on selected connected UDP/27950 and '
                              'only its first complete bounded response datagram; exact response prefix, '
                              'fixed seven-byte endpoints and terminal EOT required. At most256 '
                              'advertisements parsed and first32 distinct displayed. EOT ends the datagram, '
                              'not a complete/fresh master inventory; wire protocol has no echoed nonce or '
                              'authenticated identity. No public master lookup, protocol sweep, '
                              'registration, game/player/rcon action, returned endpoint following or scope '
                              'expansion'),
 'rpc-grind': ('native_rpc_programs/native_inventory',
               'native-rpc-program-identification',
               'Six fixed selected-peer RPC NULL program profiles and at most two explicit version retries; '
               'fresh IDs, complete bounded XDR, stops on first confirmation or explicit auth rejection; no '
               'arbitrary program walk, call body or returned endpoint'),
 'rusers': ('native_rpc_programs/native_inventory',
            'native-rpc-rusers',
            'One same-connection version2/3 NAMES after confirmed rusers profile; complete bounded XDR, '
            'first16 user/terminal/type/idle advertisements, remote host/time discarded; no session action '
            'or returned-host request'),
 'skypev2-version': ('native_skype/native_inventory',
                     'native-skypev2-version',
                     'Two separate pinned connections under one deadline: exact HTTP/1.0 404 sentinel then '
                     'bounded random-data response with at least three non-text bytes; only heuristic '
                     'response measurements retained, no actual product-version/account/call inference'),
 'smb-double-pulsar-backdoor': ('native_smb_pulsar/native_smb/native_inventory',
                                'native-smb-double-pulsar-backdoor',
                                'Bounded selected TCP445 SMB1 negotiation/null session/IPC$ tree plus one '
                                'TRANSACTION2 SESSION_SETUP ping and fixed response-MID signature; signing '
                                'material discarded, cleanup attempted; no implant '
                                'command/upload/execution/key use, positive is compromise indicator not '
                                'forensic proof'),
 'smb-security-mode': ('native_smb/native_inventory',
                       'native-smb1-negotiate',
                       'Distinct from SMB2 baseline: one TCP139 NetBIOS session request and fixed SMB1 '
                       'dialect negotiation; complete bounded NT LM 0.12 security-mode auth/password/signing '
                       'advertisements only, no session setup/credential/file or effective signing '
                       'enforcement proof'),
 'socks-open-proxy': ('native_socks_echo/native_inventory/scanner/advanced',
                      'native-socks-controlled-echo',
                      'Explicit empty-default owned literal-unicast echo target only after observed SOCKS5; '
                      'exclusions apply both ends, one no-auth CONNECT and fresh nonce exact echo; no public '
                      'destination/default, DNS/BIND/UDP, unrestricted proxy or vulnerability proof'),
 'ssh-auth-methods': ('native_ssh_userauth/native_ssh_protected/native_ssh_hostkey/scanner/advanced',
                      'native-ssh-auth-methods',
                      'Explicit username only, verified bounded fresh SSH2 KEX and protected transport, one '
                      'none request; optional configured host-key pin checked before username, no '
                      'guessing/password/signed login/channel/command, methods advertisements only'),
 'ssh-publickey-acceptance': ('native_ssh_userauth/native_ssh_protected/scanner/advanced',
                              'native-ssh-publickey-precheck',
                              'Explicit one canonical Ed25519 public key and username; unsigned precheck '
                              'only after advertised publickey and nonpartial authentication, exact PK_OK '
                              'echo; no private key/signature/actual-login proof'),
 'ssl-heartbleed': ('native_heartbleed/native_wire/scanner',
                    'native-ssl-heartbleed',
                    'One pinned selected TLS endpoint, bounded TLS1.0-1.2 ClientHello/ServerHelloDone '
                    'profile preserving selected DNS SNI and one malformed heartbeat with declared payload21 '
                    'for20 actual bytes. A risk indicator requires matching the full fresh20-byte sent '
                    'prefix, exact21-byte declared echo, negotiated record version and RFC6520 padding; the '
                    'extra byte is never inspected or retained. No key exchange, Finished, application data, '
                    'retry, secret retention or compromise/absence proof; unsupported profiles unassessed.'),
 'tls-nextprotoneg': ('native_npn/tls/scanner',
                      'native-tls-npn',
                      'One pinned completed TLS<=1.2 NPN inventory handshake, max32 printable protocols/4KiB '
                      'under650ms; default cipher policy, no application data or '
                      'trust/usable-protocol/absence proof'),
 'tn3270-screen': ('native_tn3270/native_telnet/native_inventory',
                   'native-tn3270-initial-screen',
                   'One classic BINARY/EOR/terminal-type IBM-3278-2 negotiation and first bounded 24x80 '
                   'Erase/Write display projection, masked non-display fields and unsupported code pages '
                   'explicit; no input/AID/Enter/PF/logon/read-buffer or extended profiles'),
 'ventrilo-info': ('native_ventrilo/native_udp',
                   'native-ventrilo-info',
                   'One fixed 36-byte credential-free public status request on selected connected UDP/3784; '
                   'echoed status identifier, consistent packet count/length, at most 492 bytes per packet, '
                   'at most 60000 bytes across at most 128 packets, unique indices and whole-body CRC '
                   'required. Public version/platform/auth/count/codec/uptime advertisements only; '
                   'server/channel/client names, comments, identifiers, addresses and serials discarded. '
                   'Fixed request ID and CRC are not freshness/authenticated identity proof; no login, '
                   'player/channel action, credential, follow-up or returned-peer connection'),
 'versant-info': ('native_versant/native_inventory',
                  'native-versant-info',
                  'One pinned fixed getNodeInfo request, bounded complete count/record framing, first16 '
                  'database-name/per-database-version advertisements; owner/creation fields discarded, no '
                  'secondary OBE port/hostname/path/global-version phase or login/database '
                  'read/write/returned peer'),
 'vuze-dht-info': ('native_vuze/native_udp',
                   'native-vuze-dht-info',
                   'One correlated Vuze/Azureus PING on selected connected UDP/17555 or 49160-49162, fresh '
                   'connection/transaction/instance identifiers, protocol 50 offer, local socket address and '
                   'timestamp. One at most 1024-byte complete version-dependent reply header with matching '
                   'transaction and connection IDs required. Only numeric protocol version/vendor/network '
                   'advertisements retained, not a product release/version proof; '
                   'identifiers/coordinates/error addresses discarded. No '
                   'FIND_NODE/FIND_VALUE/STORE/bootstrap/traversal, alternate-address retry, returned-peer '
                   'connection or target expansion'),
 'wdb-version': ('native_wdb/native_udp',
                 'native-wdb-version',
                 'One selected connected UDP/17185 WDB_TARGET_CONNECT RPC with fresh transaction ID, bounded '
                 'checksum/sequence wrapper and null credentials; correlated accepted reply plus bounded XDR '
                 'framing required. Only agent/VxWorks/BSP/MTU and memory-region count advertisements '
                 'retained; complete boot line and memory/host-pool contents discarded. Original total '
                 'timeout capped at 3 seconds, lookup ends within first 75 percent with one polling-slice '
                 'reserve for best-effort same-socket WDB_TARGET_DISCONNECT; actual cancellation forbids '
                 'further sends and cleanup uncertainty is persisted. Disconnect transmission does not '
                 'confirm remote session release; no memory/register read/write, task/symbol/exec/control, '
                 'credential, returned-peer connection or vulnerability proof')})

PARTIAL.update({'cics-info': ('native_cics/native_tn3270/native_inventory',
               'Existing successful native TN3270 initial-screen CICS marker advertisements only '
               '(native-cics-info), with no additional connection; no CEMT INQUIRE, sign-on, '
               'APPLID/version/dataset/library/user/program inventory. Markers do not establish complete '
               'CICS inventory.'),
 'http-backup-finder': ('native_http_resources/native_http/scanner',
                        'Check native-http-backup-container-metadata validates bounded ZIP central-directory '
                        'metadata only for explicit .zip paths after HEAD200 and one GET; '
                        'names/content/comments are discarded, with no decompression or extraction. Missing '
                        'core backup-finding behavior: no crawl/discovered-source relation, backup filename '
                        'variants or actual backup ownership. A selected public ZIP is not proof of a '
                        'discovered backup.'),
 'http-enum': ('native_http_resources/native_http/scanner',
               'Check native-http-selected-paths records complete HEAD response statuses for at most eight '
               'explicit relative paths on the pinned endpoint. Missing application-directory enumeration '
               'core: no application fingerprint database/content match, generated candidate path, negative '
               'random-file/catch-all control, application/version or resource-existence proof. No crawl, '
               'path mutation, credentials or redirects.'),
 'http-method-tamper': ('native_http_resources/native_http/scanner',
                        'Check native-http-selected-method-policy compares one explicitly selected path '
                        'whose HEAD returned401/403 with a bounded GET and records statuses/byte count only. '
                        'Missing protected-GET method-tampering core: no confirmed GET401 baseline followed '
                        'by HEAD/POST/unknown-method assessment, no protected-content validation or '
                        'demonstrated authorization bypass. Intended routing/errors can behave identically; '
                        'no credentials, cookies, overrides, mutation or redirects.'),
 'http-passwd': ('native_http_resources/native_http/scanner',
                 'Check native-http-passwd-record-shape reads only explicit passwd/passwd.txt/.passwd paths '
                 'after HEAD200 and one bounded GET, requiring multiple complete seven-field records and a '
                 'UID/GID-zero advertisement; only counts retained, usernames/hash/IDs/paths/body discarded. '
                 'Missing core directory-traversal assessment: no traversal/encoded/query payloads, boot.ini '
                 'test or filesystem-origin/unauthorized-content proof. Intended example records can match.'),
 'http-sap-netweaver-leak': ('native_sap_navigation/native_http/native_html/scanner',
                             'Check native-http-sap-km-navigation-context performs HEAD200-gated GET only '
                             'for an explicit no-query /irj/go/km/navigation path and counts at least two '
                             'distinct same-route nonroot Uri-shaped link advertisements. '
                             'Labels/targets/users/LDAP names/raw HTML are discarded; no returned link, '
                             'script, credential or mutation. Missing core anonymous KM root listing '
                             'assessment: no Uri=/ request, repository/file/directory disclosure '
                             'verification or authorization/CVE proof.'),
 'http-trane-info': ('native_obix_about/native_xml/native_http/scanner',
                     'Check native-http-obix-about reads explicitly selected about/about.xml resources with '
                     'HEAD200-gated GET and strict bounded XML scalar vendor/product/version projection; '
                     'literal Trane/Tracer SC labels are unverified context. Missing Trane-specific '
                     'controller inventory: no installedSummary/equipment, proprietary '
                     'hardware/kernel/serial fields or confirmed controller identity. Generic oBIX About '
                     'results can exist for unrelated products, so full Trane assessment remains '
                     'unimplemented.'),
 'http-userdir-enum': ('native_http_resources/native_http/scanner',
                       'Check native-http-userdir-context records HEAD statuses only for explicit /~name '
                       'metadata paths. No username candidate enumeration, negative catch-all control or '
                       'real account/home-directory verification is performed; wildcard/custom errors can '
                       'match. No login, content retrieval, returned-location follow-up or account-existence '
                       'conclusion.'),
 'ike-version': ('datagram_discovery/native_udp',
                 'Correlated IKEv1 Main Mode SA offers (3DES-CBC/AES-128-CBC, SHA-1, PSK, group 2) and IKEv2 '
                 'SA-init observations on the selected connected UDP/500 or 4500 endpoint; exact '
                 'initiator/responder cookie, exchange, length and bounded SA attribute parsing. '
                 'Protocol/version/numeric transform advertisements only. Aggressive mode, other '
                 'encryption/hash/auth/group profiles, policy strength, PSK/certificate validity, '
                 'identity/vendor/version proof, NAT-T negotiation, fragmentation, phase 2 and key '
                 'derivation remain unassessed; UDP 4500 marker is framing only'),
 'ipmi-cipher-zero': ('native_ipmi/native_udp',
                      'Sessionless current-channel Get Channel Cipher Suites only after v2-capability '
                      'advertisement; up to eight bounded 16-byte pages on the same connected selected '
                      'UDP/623 peer and original deadline, exact reply/channel/sequence/checksum and '
                      'complete packed-suite framing required. Suite0 advertisement is a configuration risk '
                      'indicator only. No RMCP+ Open Session, RAKP, negotiated cipher 0 session, '
                      'authentication-bypass proof, privilege proof, credential, user enumeration, key or '
                      'power/configuration action. Usable cipher 0 acceptance and authenticated/session '
                      'behavior remain unassessed; do not promote to fully implemented vulnerability '
                      'detection'),
 'netbus-info': ('native_netbus/native_inventory',
                 'Only passive native-netbus-info banner projection, duplicated source read with '
                 'netbus-version; original authenticated GetInfo/GetSetup/GetACL/GetApps/GetVolume host '
                 'inventory is not performed, no credential or command action'),
 'smb2-vuln-uptime': ('native_smb/native_inventory/time_format',
                      'Reuses already cataloged native-smb2-time system/start-time advertisements only; no '
                      'distinct request/check, patch-age logic/CVE inference or installed patch '
                      'verification, do not count duplicate baseline row as new implementation'),
 'targets-ipv6-eui64': ('native_target_planner/api/ui',
                        'Builds explicit modified-EUI64 candidates from supplied MAC values/prefix only; no '
                        'OUI guessing, modern privacy-address prediction or scan; real read-only offline '
                        'prepare API mode ipv6_eui64 with explicit preview/apply, exclusions/deduplication; '
                        'no ResultRow or existing native-check identifier, so do not invent synthetic native '
                        'IDs solely for catalog coverage'),
 'targets-ipv6-map4to6': ('native_target_planner/api/ui',
                          'Builds low-order IPv4-embedded candidates from supplied IPv4/prefix only; no host '
                          'discovery or implicit subnet expansion; real read-only offline prepare API mode '
                          'ipv4_in_ipv6 with explicit preview/apply, exclusions/deduplication; no ResultRow '
                          'or existing native-check identifier, so do not invent synthetic native IDs solely '
                          'for catalog coverage'),
 'targets-ipv6-wordlist': ('native_target_planner/api/ui',
                           'Builds supplied hexadecimal IPv6 suffix candidates only, optional left '
                           'alignment; no built-in dictionary, guessing or scan; real read-only offline '
                           'prepare API mode ipv6_suffixes with explicit preview/apply, '
                           'exclusions/deduplication; no ResultRow or existing native-check identifier, so '
                           'do not invent synthetic native IDs solely for catalog coverage'),
 'targets-traceroute': ('native_target_planner/api/ui',
                        'Imports up to4 supplied native historical path JSON reports and max128 validated '
                        'literal hop observations only; no live trace or automatic new target; real '
                        'read-only offline prepare API mode observed_path with explicit preview/apply, '
                        'exclusions/deduplication; no ResultRow or existing native-check identifier, so do '
                        'not invent synthetic native IDs solely for catalog coverage'),
 'targets-xml': ('native_target_planner/api/ui',
                 'Imports bounded up-host literal addresses from supplied XML only; no source-file/network '
                 'fetch or task creation; real read-only offline prepare API mode xml with explicit '
                 'preview/apply, exclusions/deduplication; no ResultRow or existing native-check identifier, '
                 'so do not invent synthetic native IDs solely for catalog coverage')})

DEFERRED = {'citrix-enum-apps': 'UDP ICA browser application enumeration remains unimplemented. Existing '
                     'native-citrix-apps-xml HTTP POST at explicit /scripts/wpnbr.dll is already counted by '
                     'citrix-enum-apps-xml and must not be reused as a second completed workflow.',
 'citrix-enum-servers': 'UDP ICA browser server enumeration remains unimplemented. Existing '
                        'native-citrix-servers-xml HTTP POST at explicit /scripts/wpnbr.dll is already '
                        'counted by citrix-enum-servers-xml and must not be reused as a second completed '
                        'workflow.'}


# Offline preparation has real API/UI entrypoints, not protocol ResultRows.
OFFLINE = {
    'targets-xml': ('native_target_planner/api/ui', 'xml', 'Bounded local XML import with explicit host-state/address-family filters, literal-address validation, exclusion/deduplication, preview and explicit apply. No source fetch, DNS or scan occurs during preparation.'),
    'targets-traceroute': ('native_target_planner/api/ui', 'observed_path', 'Imports validated observed hop addresses from one to four saved/imported native path reports, exclusions/deduplication, preview and explicit apply. Missing hops are not invented; preparing candidates does not probe or scan routers.'),
    'targets-ipv6-eui64': ('native_target_planner/api/ui', 'ipv6_eui64', 'Modified EUI-64 derivation from explicit valid unicast MACs and up to eight supplied /64 networks, bounded128 candidates with exclusions/deduplication, preview and explicit apply. Modern privacy identifiers and reachability are not inferred.'),
    'targets-ipv6-map4to6': ('native_target_planner/api/ui', 'ipv4_in_ipv6', 'Low-order IPv4 embedding from supplied literals or bounded /25-/32 IPv4 networks into up to eight explicit IPv6 networks; 128 total candidate cap, exclusions/deduplication, preview and explicit apply. No DNS, route or NAT64 inference.'),
    'targets-ipv6-wordlist': ('native_target_planner/api/ui', 'ipv6_suffixes', 'Explicit hexadecimal wordlist or original built-in16 candidate words, optional hextet count/left alignment, up to eight explicit network prefixes, total128 bound, exclusion/deduplication, preview and explicit apply. No automatic network expansion or host-existence conclusion.'),
}
for behavior in OFFLINE:
    PARTIAL.pop(behavior, None)


# Completed missing cores, backed by native production entrypoints and fixtures.
CORE_COMPLETIONS = {'cics-info': ('native_cics/native_tn3270/native_inventory',
               'native-cics-inventory',
               'Explicit read-only CICS inventory with fixed CEMT '
               'SYSTEM/DSNAME/LIBRARY/TASK/TRANSACTION/PROGRAM inquiries, bounded screens and optional '
               'single supplied CESN sign-on; selected APPLID/release/user/resource advertisements only. No '
               'transaction execution, dataset read/write or credential guessing; unsupported terminal '
               'layouts are unassessed.'),
 'dicom-info': ('native_dicom/native_inventory',
                'native-dicom-info',
                'Six bounded associations negotiate 22 standard SOP classes against six transfer syntaxes '
                'using unique presentation contexts and correlated complete replies. Server capabilities are '
                'advertisements, not patient/image access permission; no clinical dataset operation or '
                'returned peer.'),
 'ftp-anon': ('native_ftp/native_inventory/advanced',
              'native-ftp-anonymous-listing',
              'Explicit anonymous USER/PASS, same-peer EPSV restricted to supplied allowed passive ports, '
              'bounded LIST and Unix write-mode advertisements; protected control/data transport where '
              'selected. No file contents, upload, write permission test or returned-address connection. '
              'Without permitted data ports listing remains unassessed.'),
 'http-backup-finder': ('native_http_workflows/native_http_resources/scanner',
                        'native-http-backup-discovery',
                        'Selected/discovered source relation, bounded backup filename variants and '
                        'missing-backup controls; validated backup structure/relationship only, no recursive '
                        'crawl, decompression, extraction or file execution. Shared pinned '
                        'deadline,48-request and512KiB body budgets; no credentials/cookies, external '
                        'redirects or target writes.'),
 'http-cookie-flags': ('native_http_workflows/native_http_resources/scanner',
                       'native-http-cookie-policy',
                       'Scoped cookie Secure/HttpOnly/SameSite, duplicate and invalid attribute semantics; '
                       'cookie values discarded. No authenticated-session coverage or assertion of missing '
                       'flags outside selected responses. Shared pinned deadline,48-request and512KiB body '
                       'budgets; no credentials/cookies, external redirects or target writes.'),
 'http-cors': ('native_http_workflows/native_http_resources/scanner',
               'native-http-cors-policy',
               'Two-origin comparisons and safe OPTIONS preflight with credential/wildcard semantics; '
               'selected unauthenticated responses only, no authenticated-content or browser authorization '
               'proof. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, '
               'external redirects or target writes.'),
 'http-cross-domain-policy': ('native_http_workflows/native_http_resources/scanner',
                              'native-http-crossdomain-policy',
                              'Complete bounded Flash/Silverlight XML policy grants, wildcard/insecure '
                              'semantics and malformed-document rejection. No browser execution or effective '
                              'cross-origin access claim. Shared pinned deadline,48-request and512KiB body '
                              'budgets; no credentials/cookies, external redirects or target writes.'),
 'http-enum': ('native_http_workflows/native_http_resources/scanner',
               'native-http-application-enum',
               'Generated bounded WordPress/phpMyAdmin/Jenkins/Tomcat fingerprint candidates, paired content '
               'markers and randomized negative controls suppress catchalls. Finite fingerprint database, no '
               'exhaustive directory inventory or trusted version proof. Shared pinned deadline,48-request '
               'and512KiB body budgets; no credentials/cookies, external redirects or target writes.'),
 'http-git': ('native_http_workflows/native_http_resources/scanner',
              'native-http-git-inventory',
              'Validated Git HEAD followed by bounded config/refs/packs/index metadata inventory with '
              'secret/body suppression. No object/pack download, repository reconstruction or advertised '
              'endpoint follow. Shared pinned deadline,48-request and512KiB body budgets; no '
              'credentials/cookies, external redirects or target writes.'),
 'http-method-tamper': ('native_http_workflows/native_http_resources/scanner',
                        'native-http-method-tamper',
                        'Denied GET baseline followed by HEAD/unknown-method comparisons and same-method '
                        'nonexistent-path controls, generic-error/catchall suppression. Distinct content '
                        'remains a qualified risk indicator, not confirmed private-content ownership or '
                        'authorization bypass; no destructive method. Shared pinned deadline,48-request '
                        'and512KiB body budgets; no credentials/cookies, external redirects or target '
                        'writes.'),
 'http-methods': ('native_http_workflows/native_http_resources/scanner',
                  'native-http-method-validation',
                  'Actual GET/HEAD/OPTIONS/unknown-token response comparison alongside Allow advertisements. '
                  'Destructive/POST methods are not executed and declared support is distinct from effective '
                  'application behavior. Shared pinned deadline,48-request and512KiB body budgets; no '
                  'credentials/cookies, external redirects or target writes.'),
 'http-passwd': ('native_http_workflows/native_http_resources/scanner',
                 'native-http-traversal-files',
                 'Four bounded raw/encoded/query Unix/Windows traversal candidates with complete '
                 'passwd/boot.ini shapes and selected/missing-page controls; no stored usernames, hashes, '
                 'body or filesystem-origin certainty. No file write or arbitrary-path crawl. Shared pinned '
                 'deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or '
                 'target writes.'),
 'http-sap-netweaver-leak': ('native_http_workflows/native_http_resources/scanner',
                             'native-http-sap-km-root-listing',
                             'Anonymous Uri=/ KM root request with actual KM label tags and multiple '
                             'distinct inert navigation advertisements. Counts retained, returned '
                             'repositories/files/links never fetched; no effective authorization/CVE claim. '
                             'Shared pinned deadline,48-request and512KiB body budgets; no '
                             'credentials/cookies, external redirects or target writes.'),
 'http-security-headers': ('native_http_workflows/native_http_resources/scanner',
                           'native-http-security-policy',
                           'Selected HSTS/CSP/XFO/nosniff/referrer/permissions semantics, qualified '
                           'nonce/hash/strict-dynamic interactions and explicit unsupported scope. No full '
                           'browser simulation or nonce-to-document matching claim. Shared pinned '
                           'deadline,48-request and512KiB body budgets; no credentials/cookies, external '
                           'redirects or target writes.'),
 'http-title': ('native_http_workflows/native_http_resources/scanner',
                'native-http-title-workflow',
                'Complete selected title parsing with up to three same-origin/scheme safe redirects, loop '
                'and endpoint boundaries; per-path GET baseline preserved. Cross-origin/query redirects are '
                'not followed. Shared pinned deadline,48-request and512KiB body budgets; no '
                'credentials/cookies, external redirects or target writes.'),
 'http-trane-info': ('native_http_workflows/native_http_resources/scanner',
                     'native-http-trane-inventory',
                     'Coherent Trane About plus supported installed/equipment summary list, kernel/hardware '
                     'labels and equipment/offline/family counts. Error/foreign wrappers rejected; no '
                     'serial/identifier retention, equipment follow-up or controller writes. Shared pinned '
                     'deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects '
                     'or target writes.'),
 'http-userdir-enum': ('native_http_workflows/native_http_resources/scanner',
                       'native-http-userdir-enumeration',
                       'Up to eight configured userdir names or four bounded common candidates, actual '
                       'listing qualification and missing-user negative control. No OS-account attribution, '
                       'login or returned-location follow. Shared pinned deadline,48-request and512KiB body '
                       'budgets; no credentials/cookies, external redirects or target writes.'),
 'ike-version': ('native_ike/datagram_discovery/native_udp',
                 'native-ike-version',
                 'Correlated expanded IKEv1 Main Mode SA profiles and IKEv2 SA_INIT with fresh MODP2048 '
                 'KE/nonce, strict offered-transform matching and bounded known vendor/version '
                 'advertisements. Provider/deadline bounded; no Aggressive Mode, authentication, key '
                 'derivation, phase2 or returned endpoint. Unknown vendor bytes retain only length/hash.'),
 'ipmi-cipher-zero': ('native_ipmi/native_ipmi_zero/native_udp',
                      'native-ipmi-cipher-zero',
                      'Cipher suites plus genuine correlated RMCP+ OpenSession/RAKP1-4 with None algorithms, '
                      'empty username and callback privilege, followed by best-effort own-session close. '
                      'Advertisement alone is never activation proof. No privileged command, user '
                      'enumeration, password guess, power or configuration operation; only demonstrated '
                      'minimal session acceptance is a risk indicator.'),
 'iscsi-info': ('native_iscsi/native_inventory',
                'native-iscsi-discovery',
                'Pinned discovery-only None/no-digest session with bounded multi-PDU login and SendTargets '
                'continuation including split keys, stable transfer/task tags, sequences and logout. At most '
                'eight PDUs and32KiB per exchange; target/portal names remain advertisements. No normal '
                'session, CHAP, SCSI/LUN/disk operation or returned-target connection.'),
 'ms-sql-info': ('native_mssql_info/native_sql_browser/scanner',
                 'native-mssql-instance-inventory',
                 'Actual selected-endpoint TDS PRELOGIN full version/revision and conservative '
                 'release/service-pack mapping, consolidated with already-selected SQL Browser '
                 'server/instance/named-pipe advertisements when available. No LOGIN7, credentials, query or '
                 'connection to advertised instance/pipe; unknown builds remain unmapped.'),
 'netbus-info': ('native_netbus/native_inventory/advanced',
                 'native-netbus-authenticated-inventory',
                 'Explicit opt-in and one supplied password, exact Access acceptance then fixed '
                 'GetInfo/GetSetup/GetACL/GetApps/GetVolume inventory with bounded typed replies and secret '
                 'redaction. No dictionary/default retries, application start/stop, command/file action, '
                 'configuration change or returned peer.'),
 'nfs-showmount': ('native_nfs_mount/native_rpc/native_inventory',
                   'native-nfs-showmount',
                   'Mountd-specific portmapper GETPORT100005v3/v1 plus complete EXPORT paths/client '
                   'policies, same selected address/interface and explicit allowed-port gate; direct '
                   'selected mountd supported. Bounded XDR/record correlation and version fallback; no '
                   'MOUNT, NFS handle, file read/write or inferred effective authorization.'),
 'nrpe-enum': ('native_nrpe/native_inventory/advanced',
               'native-nrpe-configured-checks',
               'Up to16 operator-selected monitoring check names without arguments/shell syntax, real framed '
               'CRC-validated NRPEv2/v4 requests and typed return codes with bounded deadline/TLS handling. '
               'Command output discarded; no arbitrary arguments, configuration-file/plugin-list read or '
               'unselected command execution.'),
 'rdp-enum-encryption': ('native_rdp_encryption/native_inventory',
                         'native-rdp-enum-encryption',
                         'Actual X.224 selection for six security-layer offers and four standard-security '
                         'method offers through bounded MCS/GCC Server Security Data with real certificate '
                         'framing. Exact profile/deadline coverage recorded; no credential, input, desktop '
                         'or trust/effective bulk-encryption assertion.'),
 'redis-info': ('native_datastore/native_inventory',
                'native-redis-metadata',
                'Actual bounded INFO response projects allowlisted '
                'Server/Clients/Memory/Persistence/Stats/Replication/CPU/Cluster/Keyspace operational fields '
                'with typed values. Secret identifiers, config paths, raw body and unknown sections '
                'discarded. No keys, CONFIG, authentication guess or mutation.'),
 'rmi-dumpregistry': ('native_rmi/native_rmi_metadata/native_inventory',
                      'native-rmi-registry-dump',
                      'JRMP Registry.list plus up to eight unique binding lookups with strict native '
                      'static-stub/proxy/RemoteObject wire schemas and class/interface/codebase/reference '
                      'advertisements. Bounded128 names/32KiB replies and explicit partial failures. No Java '
                      'execution/classloading, arbitrary deserialization, remote object method/DGC/callback '
                      'or returned-target request.'),
 'smb-os-discovery': ('native_smb/native_smb_ntlm/native_inventory',
                      'native-smb1-os-info',
                      'Selected-transport SMB1 negotiate/session Type1-Type2 metadata including bounded '
                      'NativeOS/NativeLANManager/domain strings, alongside existing SMB2 NTLM '
                      'names/version/time. No Type3, completed authentication, share/file or returned-target '
                      'operation; strings are server advertisements, not installed-OS/patch proof.'),
 'smb-protocols': ('native_smb/native_inventory',
                   'native-smb1-protocol-matrix',
                   'Five singleton SMB2/3 dialect attempts and four singleton legacy SMB dialects on direct '
                   'TCP or correctly framed NetBIOS sessions. Complete correlated negotiation and explicit '
                   'per-profile outcomes; bounded deadlines, no Type3/tree/file/write or inferred '
                   'enforcement. Servers requiring another called name remain unassessed.'),
 'smb2-vuln-uptime': ('native_smb/native_inventory/time_format',
                      'native-smb2-uptime-assessment',
                      'Distinct assessment of valid negotiated system/start-time advertisements against '
                      'fixed disclosure/patch-age boundaries with explicit risk qualifications. '
                      'Zero/future/inverted clocks and insufficient dates are unassessed. No '
                      'installed-patch/CVE confirmation, exploit, new connection or duplicate baseline-only '
                      'credit.'),
 'ssl-cert': ('tls/tls_certificate_details/native_certificate/scanner',
              'native-certificate-inventory',
              'Observed leaf certificate subject/issuer, validity/name match, serial, signature/public-key '
              'algorithm/bits and all bounded public extension values including unknown DER hex, persisted '
              'and displayed. Compact row plus full typed inventory; no trust, AIA/CRL/DNS lookup or '
              'ownership proof.'),
 'ssl-enum-ciphers': ('tls/tls_cipher_catalog/native_cipher_inventory/scanner',
                      'native-ssl-enum-ciphers',
                      'Per-suite exact-version handshakes over the selected endpoint against the local '
                      'provider cipher universe for TLS1.0-1.3, with weak-profile labels and explicit '
                      'attempted/accepted/deadline/cancellation coverage. Local provider restrictions and '
                      'failed handshakes do not prove server rejection or secure configuration; no '
                      'application data.'),
 'xdmcp-discover': ('native_xdmcp/native_udp',
                    'native-xdmcp-discover',
                    'Two directed Query profiles with explicit None and XDM-AUTHENTICATION-1 offers, '
                    'complete correlated Willing/Unwilling authentication-name advertisements, retained '
                    'local binding and deadline/cancellation. No Request/Manage, desktop allocation, '
                    'authorization cookie acquisition or authentication-success claim.')}
for behavior, binding in CORE_COMPLETIONS.items():
    PARTIAL.pop(behavior, None)
    if behavior in IMPLEMENTED:
        raise ValueError(f"Duplicate completed behavior: {behavior}")
    IMPLEMENTED[behavior] = binding


# Independently tested bounded pending-workflow implementations.
PENDING_COMPLETIONS = {
    'pcworx-info': ('native_pcworx/native_inventory', 'native-pcworx-info', 'Three fixed framed PC Worx engineering-session identification exchanges on one pinned endpoint; bounded device/firmware advertisements only, no PLC control, memory access or returned peer.'),
    'citrix-enum-apps': ('native_ica_browser/native_udp', 'native-citrix-enum-apps', 'Directed UDP ICA Browser master handshake and bounded paged application-name enumeration; no HTTP XML credit reuse, broadcast or advertised-peer follow-up. UDP completeness and advertisements are unverified.'),
    'citrix-enum-servers': ('native_ica_browser/native_udp', 'native-citrix-enum-servers', 'Directed UDP ICA Browser master handshake and bounded paged server-name enumeration; no HTTP XML credit reuse, broadcast or advertised-peer follow-up. UDP completeness and advertisements are unverified.'),
    'teamspeak2-version': ('native_teamspeak2/native_udp/advanced', 'native-teamspeak2-version', 'Explicit teamspeak2_guest_inventory with UDP and extended checks enables one CRC-validated anonymous guest login request for bounded server/platform/version advertisements; no channel, voice, input or returned-target operation. Guest session effects are possible; identity remains unverified.'),
    'http-frontpage-login': ('native_http_legacy/native_http/scanner', 'native-http-frontpage-login', 'Fixed FrontPage version metadata GET gates fixed read-only root open-service author RPC; strict method/root/version/metadata shape and count-only projection. No author writes, credentials or redirects; anonymous metadata does not prove write privileges.'),
    'http-vmware-path-vuln': ('native_http_legacy/native_http/scanner', 'native-http-vmware-path-vuln', 'Two fixed SDK traversal spellings for inventory XML only, gated by complete direct/missing-path negative controls. Strict XML entry counts only; no VM configuration or discovered file follow-up. Routing differences are risk indicators, not confirmed filesystem access or CVE.'),
    'http-vuln-cve2010-0738': ('native_http_legacy/native_http/scanner', 'native-http-vuln-cve2010-0738', 'Fixed or explicitly selected JBoss jmx-console GET/HEAD comparison with same-method missing-path controls. Protected GET and divergent HEAD candidate only; no JMX action or state change, no confirmed CVE. Shared HTTP group budget 24 requests/256KiB/2s.'),
    'vnc-title': ('native_vnc_title/native_inventory', 'native-vnc-title', 'Genuine shared RFB3.3/3.7/3.8 None-only ServerInit on the selected endpoint, preserving configured outer TLS. Bounded desktop title/dimensions/pixel-format; auth-required outcomes explicit. No framebuffer request, credential, clipboard or input.'),
    'netbus-auth-bypass': ('native_netbus/native_inventory/advanced', 'native-netbus-anonymous-access', 'Explicit netbus_anonymous_check enables exactly empty and single-space super-login credentials in independent framed sessions under one deadline. Acceptance is a qualified risk indicator; first acceptance survives incomplete second control. No inventory, files, commands, configuration changes or guessed password list.'),
}
PENDING_COMPLETIONS.update({
    'dns-brute': ('native_dns_candidates/native_dns_zone/native_inventory/advanced', 'native-dns-brute', 'Up to16 explicit relative hostnames in an explicit zone, bounded A/AAAA queries and two fresh wildcard controls per family and distinct parent (at most96 queries). Correlated pinned DNS TCP/optional TLS only, RD=0; alias-only controls unassessed, wildcard uncertainty explicit, no CNAME/returned-target following.'),
    'dns-ip6-arpa-scan': ('native_dns_candidates/native_dns_zone/native_inventory/advanced', 'native-dns-ip6-arpa-scan', 'Exhaustive PTR queries only for one supplied IPv6 literal or canonical /124-/128 scope, at most16 leaves, through the selected pinned DNS TCP/optional TLS endpoint. Strict question/resource correlation, per-scope coverage; no broad recursive reverse-tree discovery or returned-host scanning.'),
    'irc-botnet-channels': ('native_irc_channels/native_inventory/advanced', 'native-irc-botnet-channels', 'Explicit guest opt-in and up to8 literal selected channel names; correlated temporary registration, LIST and bounded PING/QUIT only. Channel counts and fixed recognizable-name indicators, no topics, JOIN/messages or credentials. Prior validated replies survive missing LIST end with explicit incomplete coverage; names do not prove malware.'),
    'tftp-enum': ('native_tftp_enum/native_udp/advanced/scan_policy', 'native-tftp-enum', 'Up to8 explicitly selected relative filenames, first DATA/OACK/ERROR only, same pinned IP and exact selected or up to16 allowed transfer ports. No ACK, continuation, upload or contents/size retention; scoped ERROR cancellation best effort, prior evidence retained on later failure, OACK/errors do not prove file availability.'),
    'ssl-known-key': ('native_known_keys/tls/tls_certificate_details/scanner/advanced', 'native-ssl-known-key', 'Exact offline comparison of observed certificate SHA256/legacySHA1 or public SPKI SHA256 against up to128 operator-supplied fingerprints. Includes renewed-certificate/same-key matching; no bundled threat feed, fetch, private key or extra handshake. Match inherits list semantics and is a qualified indicator, not compromise/attribution/CVE proof.'),
    'smb-enum-shares': ('native_smb_inventory/native_smb_session/auth_attempt/native_inventory/advanced', 'native-smb-enum-shares', 'Explicit opt-in and exactly one supplied audit pair/domain; native NTLMv2 signed SMB2.0.2/2.1 session, fixed IPC$/srvsvc RPC bind and NetrShareEnum level0, at most64 share names. Correlated signed final responses, bounded async interim handling, close/disconnect/logoff. No returned-share follow-up, file contents, writes or privilege inference; paging may omit further shares.'),
    'smb-ls': ('native_smb_inventory/native_smb_session/auth_attempt/native_inventory/advanced', 'native-smb-ls', 'Explicit selected share and canonical relative directory using one supplied audit pair and signed SMB2.0.2/2.1. One bounded directory query page with at most64 names/size/attributes, strict framing/correlation/signatures. No recursion, DFS referrals, returned-host connections or disk-content read/write; account visibility and paging limit inventory.'),
})
for behavior, binding in PENDING_COMPLETIONS.items():
    DEFERRED.pop(behavior, None)
    if behavior in IMPLEMENTED or behavior in PARTIAL:
        raise ValueError(f'Duplicate pending completion mapping: {behavior}')
    IMPLEMENTED[behavior] = binding


# Standalone offline artifacts have explicit API bindings, never invented protocol IDs.
OFFLINE_EXPORTS = {
    'ip-geolocation-map-kml': ('native_geo_export/api/ui', 'POST /api/native/geolocation-kml', 'Offline KML2.2 export of up to512 explicit IP/latitude/longitude/label records within128KiB. Literal unicast addresses, finite coordinate bounds, duplicate/conflict handling and XML escaping; browser download only. Coordinates are supplied/unverified; no geolocation provider, network/DNS, server file write, scan creation or target expansion.'),
    'unittest': ('native_unittest/api', 'POST /api/native/unittest-selfcheck', 'Offline infrastructure self-check of embedded behavior-inventory counts, offline KML roundtrip, Ticketbleed Session-ID classifiers and SRVSVC statistics NDR fixture. No sockets, DNS, scan task or synthetic network ResultRow; report-only JSON entrypoint.'),
}
for behavior in OFFLINE_EXPORTS:
    DEFERRED.pop(behavior,None)

NEXT_PENDING_COMPLETIONS = {
    'smb-enum-sessions': ('native_smb_server/native_smb_rpc/native_smb_session/native_inventory/advanced', 'native-smb-enum-sessions', 'Explicit one-pair signed SMB2 SRVSVC NetrSessionEnum; bounded level10 page with level1 fallback only after exact unsupported-level124 response. Up to64 advertised file-share sessions with user/client/age/idle metadata and paging notice. No physical-login/registry inventory, session delete, returned-peer follow-up or privilege inference; private administrator-scoped Samba interoperability verified.'),
    'smb-enum-domains': ('native_smb_accounts/native_smb_rpc/native_smb_session/native_inventory/advanced', 'native-smb-enum-domains', 'Explicit one-pair signed SMB2 SAMR domain-name enumeration and SID lookup, up to8 advertised domains and4pages. Actual returned identifiers only, strict NDR32/handle/SID validation and close cleanup; no domain discovery outside peer, RID guessing, password policy inference or account modification.'),
    'smb-enum-users': ('native_smb_accounts/native_smb_rpc/native_smb_session/native_inventory/advanced', 'native-smb-enum-users', 'Signed same-peer SAMR enumeration of advertised domains and up to64 returned user names/RIDs/SIDs per domain within4pages/5seconds. Per-domain denied/interrupted coverage; earlier validated pages retained, no RID sweep, password/hash/profile extraction, membership graph or account changes.'),
    'smb-enum-groups': ('native_smb_accounts/native_smb_rpc/native_smb_session/native_inventory/advanced', 'native-smb-enum-groups', 'Signed same-peer SAMR domain-group and local-alias names/RIDs/SIDs, separately qualified, bounded8domains/4pages/64entries per class and5seconds. Returned IDs only; per-class denial/paging explicit, no membership claim, RID guessing, modification or returned-host connection.'),
    'omp2-enum-targets': ('native_omp_targets/native_wire/tls/native_inventory/advanced', 'native-omp2-enum-targets', 'Explicit custom single account, factory defaults disabled; system/scoped-CA and host-verified pinned TLS before authenticate, then one same-session get_targets. Strict status200/direct-child XML,32KiB/128targets/512-byte display caps and secret redaction. No returned-host resolution/enqueue, scan command, credential reference or rawXML persistence; account scope/paging qualified.'),
}
for behavior,binding in NEXT_PENDING_COMPLETIONS.items():
    DEFERRED.pop(behavior,None)
    if behavior in IMPLEMENTED or behavior in PARTIAL:raise ValueError(f'Duplicate new completion: {behavior}')
    IMPLEMENTED[behavior]=binding


READ_ONLY_PENDING_COMPLETIONS = {
    'tls-ticketbleed': ('native_ticketbleed/tls/scanner', 'native-tls-ticketbleed', 'Extended-checks direct TLS path. Completes one TLS 1.2 inventory handshake; when a server-issued RFC 5077 session ticket is obtained, one second ClientHello replays that ticket with a fresh 16-byte Session ID. Risk only when ServerHello echoes a 32-byte Session ID with matching 16-byte prefix (Ticketbleed-class / CVE-2016-9244). Trailing Session ID and ticket bytes are discarded. Peers without tickets stay not_assessed. No application data; independent risk/observed Session-ID fixtures.'),
    'smb-server-stats': ('native_smb_server/native_smb_rpc/native_smb_session/native_inventory/advanced', 'native-smb-server-stats', 'Explicit smb_server_inventory with one supplied account and factory defaults disabled; signed SMB2 SRVSVC NetrServerStatisticsGet level 0 for fixed LanmanServer, options zero. Seventeen server-reported counters only. Unsupported or denied peers (including Samba op-range faults) stay not_assessed with Assessment detail. No Samba interoperability claim; independent NDR statistics fixtures prove the observed parser path. No session delete, returned-peer follow-up or privilege inference.'),
    'smb-enum-services': ('native_smb_services/native_smb_rpc/native_inventory/advanced', 'native-smb-enum-services', 'Explicit one supplied account and factory defaults disabled; signed SMB2 SCMR svcctl OpenSCManager/EnumServicesStatus/close, one 4096-byte page and at most64 service name/display/type/state advertisements. Paging and cleanup failures explicit. No create/start/stop/configuration, command execution or returned endpoint; private Samba interoperability verified.'),
    'profinet-cm-lookup': ('native_profinet_cm/native_udp/advanced', 'native-profinet-cm-lookup', 'Explicit selected UDP34964 and extended-check opt-in; pinned unicast DCE/RPCv4 EPM lookup, up to3 single-entry pages with strict activity/sequence/server-boot/cursor/NDR/tower correlation. PNIO interface and bounded annotation advertisements only; no broadcast, association, process read/write/control or advertised-endpoint follow. Unsupported fragmentation/source ports explicit; independent UDP fixtures, no physical-device validation.'),
    'http-vuln-cve2010-2861': ('native_http_readonly_vulns/scanner/advanced', 'native-http-coldfusion-traversal', 'Explicit read-only HTTP opt-in, selected direct pinned HTTP/HTTPS without proxy bypass. Literal ColdFusion login gates fixed legacy Unix neo-runtime.xml locale traversal and denied-direct/missing controls; complete WDDX shape unique to traversal required. Bounded requests/body/deadline, no password/hash target or raw body persistence. Qualified CVE-associated risk indicator, not confirmed vulnerability/version or exhaustive installation coverage.'),
    'http-vuln-cve2017-8917': ('native_http_readonly_vulns/scanner/advanced', 'native-http-joomla-fields-sqli', 'Explicit read-only HTTP opt-in, attributed Joomla/com_fields gate and normal ordering control; two fresh arithmetic XPath diagnostics with paired missing-component controls reject reflection/catchalls. Shared20-request/256KiB/2-second cap with sibling read-only HTTP checks. No database record/identity extraction, credential, write or command; qualified CVE-associated risk indicator, not confirmed vulnerability or patch status.'),
    'ntp-monlist': ('native_ntp_monitor/native_udp/advanced', 'native-ntp-monlist', 'Explicit ntp_monitor_inventory with UDP and extended checks; one 48-byte NTPv2 mode7 MON_GETLIST_1 request to the selected unicast endpoint. At most eight ordered response packets, 48 client advertisements and 4096 response bytes under one deadline. Strict framing and IPv4/IPv6 record checks; client/destination addresses remain unverified historical advertisements. No modern MRU inventory, amplification conclusion, broadcast, configuration change or returned-address follow-up.'),
    'sip-enum-users': ('native_sip_users/native_udp/advanced', 'native-sip-enum-users', 'Explicit sip_user_candidates (at most eight unique ASCII atoms) with UDP and extended checks on selected UDP5060. Non-forwarded OPTIONS with two fresh synthetic 404 controls bracketing candidates; correlated replies only. Distinct routing responses are advertisements, not account proof. No calls, registration, authentication, password guesses or returned-target follow-up.'),
    'krb5-enum-users': ('native_kerberos_users/native_inventory/advanced', 'native-krb5-enum-users', 'Explicit kerberos_realm plus at most eight kerberos_user_candidates with TCP and extended checks on selected KERBEROS/KRB5 or TCP88. At most ten no-preauthentication AS-REQs on separate connections with two absent-user controls; shared deadline <=2s, frame <=8192 bytes and aggregate <=48 KiB. Candidate differences after both controls advertise client-unknown are qualified recognition indicators only. No passwords, preauthentication guesses, ticket/hash extraction, decryption or returned-target follow-up.'),
    'smb-enum-processes': ('native_smb_registry/native_smb_rpc/native_inventory/advanced', 'native-smb-enum-processes', 'Explicit smb_registry_inventory with one supplied account and factory defaults disabled; signed SMB2 WINREG OpenHKPD QueryValue of Counter 009 and Process object 230. At most 64 process name/pid advertisements. No process control, memory read, execution or Samba interoperability claim; independent PERF fixtures.'),
    'smb-system-info': ('native_smb_registry/native_smb_rpc/native_inventory/advanced', 'native-smb-system-info', 'Explicit smb_registry_inventory with one supplied account and factory defaults disabled; signed SMB2 WINREG OpenHKLM allowlisted CurrentVersion, ProductOptions, environment and up to four CentralProcessor keys. Returned strings/dwords are advertisements only. No arbitrary key crawl, writes or Samba interoperability claim.'),
    'http-vuln-cve2011-3192': ('native_http_readonly_vulns/scanner/advanced', 'native-http-apache-range-filter', 'Explicit read-only HTTP opt-in. Missing-path simple Range control then root HEAD bytes=0-100 gates an eleven-range overlapping HEAD. Only a second 206 after a first 206 is a qualified CVE-2011-3192 risk indicator; not a DoS load test or confirmed version. Shared request/body/deadline budget; no credentials, cookies, redirects or writes.'),
    'http-vuln-cve2015-1635': ('native_http_readonly_vulns/scanner/advanced', 'native-http-httpsys-range', 'Explicit read-only HTTP opt-in. Missing-path oversized Range control then root GET bytes=0-18446744073709551615. Risk requires status 416, Microsoft Server advertisement and exact Requested Range Not Satisfiable phrase without the patched invalid-header phrase. Qualified CVE-2015-1635 indicator only; shared budget; no credentials, cookies, redirects or writes.'),
    'http-malware-host': ('native_http_readonly_vulns/scanner/advanced', 'native-http-malware-host', 'Explicit read-only HTTP opt-in. Missing-path non-302 GET control gates one GET /ts/in.cgi?open2. Only a diagnostic 302 after a non-302 missing control is a qualified malware-host risk indicator. Always-302 catchalls stay unassessed. Shared request/body/deadline budget; bodies/Location discarded; no credentials, followed redirects or writes.'),
    'http-vuln-cve2011-3368': ('native_http_readonly_vulns/scanner/advanced', 'native-http-proxy-loopback-bypass', 'Explicit read-only HTTP opt-in. Missing-path non-200 GET control gates up to three fixed loopback rewrite GETs (/@localhost, /:@localhost, /:@localhost:80) on the selected endpoint only. Only a rewrite 200 after a non-200 missing control is a qualified CVE-2011-3368-associated risk indicator. No RFC1918 timing, no third-party hosts; shared budget; no credentials, cookies, redirects or writes.'),
    'http-vuln-misfortune-cookie': ('native_http_readonly_vulns/scanner/advanced', 'native-http-misfortune-cookie', 'Explicit read-only HTTP opt-in. Plain GET / control without the RomPager misfortune phrase gates one GET / with fixed Cookie C107373883=/cumo_misfortune_probe. Only the exact RomPager not-found phrase tying that probe path is a qualified CVE-2014-9222-associated risk indicator. Shared budget; bodies discarded after phrase check; no credentials, arbitrary cookies, redirects or writes.'),
    'smb-vuln-ms17-010': ('native_smb_ms17/native_smb/native_inventory', 'native-smb-ms17-010', 'Credential-free selected TCP/445 SMB1 NEGOTIATE NT LM 0.12, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one SMB_COM_TRANSACTION PeekNamedPipe against \\PIPE\\ with FID 0. STATUS_INSUFF_SERVER_RESOURCES is a qualified unpatched MS17-010-associated risk indicator; ACCESS_DENIED/INVALID_HANDLE are patched-class observations. No exploit, EternalBlue payload, shell, credential, file write or Samba interoperability claim; independent fixtures only.'),
    'ftp-bounce': ('native_ftp_bounce/native_ftp/native_inventory/advanced', 'native-ftp-bounce', 'Extended-checks FTP path: anonymous control login with fixed reserved-domain diagnostic email, then two PORT commands using the selected peer own IPv4 octets (80,80 then 0,80). Risk only if both replies are 2xx. No data connection, LIST/RETR/STOR, PASV/EPSV, EPRT, third-party bounce target or credential persistence.'),
    'broadcast-ataoe-discover': ('native_broadcast_ataoe/native_local_broadcast/advanced', 'native-broadcast-ataoe-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. AoE Ethernet 0x88A2 config-query parse fixtures; live path stays not_assessed without link-layer send.'),
    'broadcast-bjnp-discover': ('native_broadcast_bjnp/native_local_broadcast/advanced', 'native-broadcast-bjnp-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. BJNP identity broadcast probe.'),
    'broadcast-db2-discover': ('native_broadcast_db2/native_local_broadcast/advanced', 'native-broadcast-db2-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. DB2 discovery broadcast.'),
    'broadcast-dhcp-discover': ('native_broadcast_dhcp/native_local_broadcast/advanced', 'native-broadcast-dhcp-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. DHCPDISCOVER/OFFER advertisements; no lease commit.'),
    'broadcast-dhcp6-discover': ('native_broadcast_dhcp6/native_local_broadcast/advanced', 'native-broadcast-dhcp6-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. DHCPv6 Solicit/Advertise advertisements; no lease commit.'),
    'broadcast-dns-service-discovery': ('native_broadcast_dns_sd/native_local_broadcast/advanced', 'native-broadcast-dns-service-discovery', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. DNS-SD PTR/SRV advertisements.'),
    'broadcast-dropbox-listener': ('native_broadcast_dropbox/native_local_broadcast/advanced', 'native-broadcast-dropbox-listener', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Dropbox LAN sync listener advertisements.'),
    'broadcast-jenkins-discover': ('native_broadcast_jenkins/native_local_broadcast/advanced', 'native-broadcast-jenkins-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Jenkins UDP discovery advertisements.'),
    'broadcast-ms-sql-discover': ('native_broadcast_mssql/native_local_broadcast/advanced', 'native-broadcast-ms-sql-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. SQL Browser SSRP broadcast advertisements.'),
    'broadcast-networker-discover': ('native_broadcast_networker/native_local_broadcast/advanced', 'native-broadcast-networker-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. NetWorker discovery advertisements.'),
    'broadcast-novell-locate': ('native_broadcast_novell/native_local_broadcast/advanced', 'native-broadcast-novell-locate', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Novell locate advertisements.'),
    'broadcast-sybase-asa-discover': ('native_broadcast_sybase/native_local_broadcast/advanced', 'native-broadcast-sybase-asa-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Sybase ASA discovery advertisements.'),
    'broadcast-tellstick-discover': ('native_broadcast_tellstick/native_local_broadcast/advanced', 'native-broadcast-tellstick-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. TellStick discovery advertisements.'),
    'broadcast-eigrp-discovery': ('native_broadcast_eigrp/native_local_broadcast/advanced', 'native-broadcast-eigrp-discovery', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. EIGRP hello parse fixtures; raw IP may stay not_assessed.'),
    'broadcast-igmp-discovery': ('native_broadcast_igmp/native_local_broadcast/advanced', 'native-broadcast-igmp-discovery', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. IGMP membership parse fixtures; raw IP may stay not_assessed.'),
    'broadcast-ospf2-discover': ('native_broadcast_ospf/native_local_broadcast/advanced', 'native-broadcast-ospf2-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. OSPFv2 hello parse fixtures; raw IP may stay not_assessed.'),
    'broadcast-pim-discovery': ('native_broadcast_pim/native_local_broadcast/advanced', 'native-broadcast-pim-discovery', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. PIM hello parse/fixtures.'),
    'broadcast-rip-discover': ('native_broadcast_rip/native_local_broadcast/advanced', 'native-broadcast-rip-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. RIPv2 request/response advertisements.'),
    'broadcast-ripng-discover': ('native_broadcast_ripng/native_local_broadcast/advanced', 'native-broadcast-ripng-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. RIPng request/response advertisements.'),
    'broadcast-ping': ('native_broadcast_ping/native_local_broadcast/advanced', 'native-broadcast-ping', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Broadcast ICMP echo parse fixtures; privilege-gated live path.'),
    'broadcast-pppoe-discover': ('native_broadcast_pppoe/native_local_broadcast/advanced', 'native-broadcast-pppoe-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. PPPoE PADI/PADO parse fixtures; Ethernet-layer live path may stay not_assessed.'),
    'broadcast-listener': ('native_broadcast_listener/native_local_broadcast/advanced', 'native-broadcast-listener', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Bounded generic UDP broadcast capture helper.'),
    'broadcast-hid-discoveryd': ('native_broadcast_hid/native_local_broadcast/advanced', 'native-broadcast-hid-discoveryd', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Apple HID discoveryd advertisements.'),
    'broadcast-netbios-master-browser': ('native_broadcast_netbios_mb/native_local_broadcast/advanced', 'native-broadcast-netbios-master-browser', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. NetBIOS master browser advertisements.'),
    'broadcast-pc-anywhere': ('native_broadcast_pcanywhere/native_local_broadcast/advanced', 'native-broadcast-pc-anywhere', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. pcAnywhere discovery advertisements.'),
    'broadcast-pc-duo': ('native_broadcast_pcduo/native_local_broadcast/advanced', 'native-broadcast-pc-duo', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. PC Duo discovery advertisements.'),
    'broadcast-sonicwall-discover': ('native_broadcast_sonicwall/native_local_broadcast/advanced', 'native-broadcast-sonicwall-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. SonicWall discovery advertisements.'),
    'broadcast-upnp-info': ('native_broadcast_upnp/native_local_broadcast/advanced', 'native-broadcast-upnp-info', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. SSDP/UPnP info advertisements; no control URL follow.'),
    'broadcast-versant-locate': ('native_broadcast_versant/native_local_broadcast/advanced', 'native-broadcast-versant-locate', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Versant locate advertisements.'),
    'broadcast-wpad-discover': ('native_broadcast_wpad/native_local_broadcast/advanced', 'native-broadcast-wpad-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. WPAD discovery advertisements; no proxy fetch.'),
    'broadcast-wsdd-discover': ('native_broadcast_wsdd/native_local_broadcast/advanced', 'native-broadcast-wsdd-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. WSDD discovery advertisements.'),
    'broadcast-xdmcp-discover': ('native_broadcast_xdmcp/native_local_broadcast/advanced', 'native-broadcast-xdmcp-discover', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. XDMCP Query/Willing advertisements; no session.'),
    'eap-info': ('native_eap_info/native_local_broadcast/advanced', 'native-eap-info', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. EAP identity/info advertisements; no authentication.'),
    'llmnr-resolve': ('native_llmnr_resolve/native_local_broadcast/advanced', 'native-llmnr-resolve', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. LLMNR name advertisements.'),
    'mrinfo': ('native_mrinfo/native_local_broadcast/advanced', 'native-mrinfo', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Multicast mrinfo advertisements.'),
    'mtrace': ('native_mtrace/native_local_broadcast/advanced', 'native-mtrace', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Multicast mtrace advertisements.'),
    'multicast-profinet-discovery': ('native_mcast_profinet/native_local_broadcast/advanced', 'native-multicast-profinet-discovery', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Multicast PROFINET discovery advertisements.'),
    'targets-ipv6-multicast-echo': ('native_targets_mcast_echo/native_local_broadcast/advanced', 'native-targets-ipv6-multicast-echo', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. IPv6 multicast echo peer advertisements are never enqueued as scan targets.'),
    'db2-das-info': ('native_db2_das/native_unicast_safe/advanced', 'native-db2-das-info', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. DB2 DAS identity on selected TCP.'),
    'eppc-enum-processes': ('native_eppc/native_unicast_safe/advanced', 'native-eppc-enum-processes', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. EPPC process-name advertisements only.'),
    'firewalk': ('native_firewalk/native_unicast_safe/advanced', 'native-firewalk', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. Bounded hop/ACL path diagnostics.'),
    'ip-forwarding': ('native_ip_forward/native_unicast_safe/advanced', 'native-ip-forwarding', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. IP forwarding capability diagnostic.'),
    'ipidseq': ('native_ipidseq/native_unicast_safe/advanced', 'native-ipidseq', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. IP ID sequence class diagnostic; no idle scan.'),
    'ipv6-node-info': ('native_ipv6_nodeinfo/native_unicast_safe/advanced', 'native-ipv6-node-info', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. IPv6 node information query advertisements.'),
    'nat-pmp-mapport': ('native_natpmp_map/native_unicast_safe/advanced', 'native-nat-pmp-mapport', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. NAT-PMP public-address/read-style probe; no lasting mapping intent.'),
    'p2p-conficker': ('native_conficker/native_unicast_safe/advanced', 'native-p2p-conficker', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. Conficker P2P presence indicators only; no infection.'),
    'path-mtu': ('native_path_mtu/native_unicast_safe/advanced', 'native-path-mtu', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. Path MTU diagnostic.'),
    'qscan': ('native_qscan/native_unicast_safe/advanced', 'native-qscan', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. Bounded quadratic timing diagnostic.'),
    'smb-mbenum': ('native_smb_mbenum/native_unicast_safe/advanced', 'native-smb-mbenum', 'Explicit extended_checks on the selected peer; bounded probe/window with honest not_assessed when privileges or required ports are absent. Returned values are advertisements/diagnostics only; no exploit payload, credential guessing, lasting NAT mapping, or third-party bounce; independent fixtures only. SMB mailslot/browser enum advertisements; no Samba interoperability claim.'),
    'lltd-discovery': ('native_lltd_discovery/native_local_broadcast/advanced', 'native-lltd-discovery', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. LLTD parse fixtures; Ethernet-layer live path may stay not_assessed.'),
    'http-iis-webdav-vuln': ('native_http_readonly_vulns/scanner/advanced', 'native-http-iis-webdav-vuln', 'Explicit read-only HTTP opt-in. Matched missing-folder PROPFIND controls gate up to sixteen fixed well-known folder PROPFINDs. Only a 2xx response to the MS09-020 overlong-slash encoding after HTTP 401 on the same normal path is a qualified MS09-020 risk indicator. Shared request/body/deadline budget; bodies discarded after status checks; no credentials, writes, uploads or ~900-entry folder wordlist.'),
    'sslv2-drown': ('native_sslv2_drown/scanner', 'native-sslv2-drown', 'Extended-checks direct TLS path; at most two pinned SSLv2 ClientHello probes. Risk only when a complete ServerHello advertises or accepts a General-DROWN weak cipher (export40 or single-DES). No master key, encryption, application data, handshake storm, STARTTLS or proxy tunnel; independent fixtures only.'),
    'stuxnet-detect': ('native_stuxnet_detect/native_inventory', 'native-stuxnet-detect', 'Credential-free selected TCP/445 SMB1 NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT, NT_CREATE of \\browser or \\ntsvcs, DCE bind to the Stuxnet UUID and RPC opnum 0 (GET_VERSION) only. Opnum 4 (GET_EXECUTABLE) is never sent. A correlated version stub is a qualified infection-presence risk indicator. No executable download, credential, file write or Samba interoperability claim; independent fixtures only.'),
    'mysql-vuln-cve2012-2122': ('native_mysql_cve2012_2122/native_inventory', 'native-mysql-cve2012-2122', 'Selected MySQL/MariaDB classic mysql_native_password login with one explicit wrong fixed probe secret under a hard attempt/byte/deadline budget. Risk only when an accepted OK packet follows a prior denied attempt on the same account. No SQL, username dump, password-hash dump or secret retention; independent fixtures only.'),
    'smtp-vuln-cve2011-1720': ('native_smtp_cve2011_1720/native_inventory', 'native-smtp-cve2011-1720', 'Selected SMTP: Postfix 220 greeting correlated with Cyrus-associated AUTH mechanisms from EHLO. Optional single AUTH start aborted with `*`. No second AUTH kill pair, credentials, MAIL/RCPT/DATA, crash payload or DoS; independent fixtures only.'),
    'smtp-vuln-cve2011-1764': ('native_smtp_cve2011_1764/native_inventory', 'native-smtp-cve2011-1764', 'Selected SMTP: Exim 220 version advertisement in the historical 4.70-4.75 window with optional EHLO DKIM capability text. No MAIL/RCPT/DATA, DKIM-Signature format-string payload or mail delivery; independent fixtures only.'),
    'sniffer-detect': ('native_sniffer_detect/native_unicast_safe/advanced', 'native-sniffer-detect', 'Explicit extended_checks on the selected peer; eight-bit ARP destination-MAC response classifier with independent fixtures. Live path stays not_assessed without raw Ethernet ARP craft/capture. No packet forge on the unicast path, credential or third-party query.'),
    'oracle-enum-users': ('native_oracle_enum_users/native_inventory/advanced', 'native-oracle-enum-users', 'Explicit oracle_sid plus at most eight oracle_user_candidates with TCP and extended checks on selected Oracle TNS. PreAuth AUTH_VFR_DATA classified by length only (20-byte existing-user advertisement vs shorter absent/unknown); salt bytes discarded. Both synthetic absent controls must stay short before candidate differences are reported. No password guesses, SQL, hash dump or returned-target follow-up.'),
    'domino-enum-users': ('native_domino_enum_users/native_inventory/advanced', 'native-domino-enum-users', 'Explicit domino_user_candidates (at most eight unique printable ASCII names) with TCP and extended checks on selected Lotus Notes/Domino or TCP1352. NRPC length-prefixed init plus per-candidate probes classify existence from response type bytes only. Packet type 0x7e is treated as an existing-user advertisement while ID-file follow-up bytes are drained and discarded. No ID file download, storage, password guess or returned-target follow-up; independent fixtures only.'),
    'ipv6-multicast-mld-list': ('native_ipv6_mld_list/native_local_broadcast/advanced', 'native-ipv6-multicast-mld-list', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. MLD listener-list parse fixtures; ICMPv6 live path may stay not_assessed.'),
    'targets-ipv6-multicast-invalid-dst': ('native_targets_mcast_invalid/native_local_broadcast/advanced', 'native-targets-ipv6-multicast-invalid-dst', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Invalid-destination ICMPv6 parse fixtures; live path may stay not_assessed.'),
    'targets-ipv6-multicast-mld': ('native_targets_mcast_mld/native_local_broadcast/advanced', 'native-targets-ipv6-multicast-mld', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. MLD query/report parse fixtures; live path may stay not_assessed.'),
    'targets-ipv6-multicast-slaac': ('native_targets_mcast_slaac/native_local_broadcast/advanced', 'native-targets-ipv6-multicast-slaac', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Neighbor Advertisement parse fixtures; live path may stay not_assessed.'),
    'targets-sniffer': ('native_targets_sniffer/native_local_broadcast/advanced', 'native-targets-sniffer', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned addresses/names are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Passive-backed address dump classifier; live L2 sniff path may stay not_assessed.'),
    'metasploit-info': ('native_metasploit_info/native_inventory/advanced', 'native-metasploit-info', 'Explicit metasploit_info_inventory with TCP, extended checks and one supplied custom audit account (factory defaults off). Selected TCP55553 or metasploit/msgrpc. Bounded MessagePack auth.login then core.version over POST /api/; optional auth.logout. Version/ruby/api advertisements only. No console.create/write/read/destroy, custom command, module execution or token/password retention; independent fixtures only.'),
    'url-snarf': ('native_url_snarf/native_local_broadcast/advanced', 'native-url-snarf', 'Explicit local_broadcast_discovery with extended checks and selected interface; bounded window, dedupe, at most 32 advertisements. Returned URLs/addresses are advertisements only and are never enqueued as scan targets. No credential, write, mutation, DoS or third-party query; independent fixtures only. Fixture HTTP request-line URL classifier; live L2 sniff path may stay not_assessed.'),
    'firewall-bypass': ('native_firewall_bypass/native_unicast_safe/advanced', 'native-firewall-bypass', 'Explicit extended_checks on the selected peer; FTP 227 Entering Passive Mode helper payload parse fixtures. Live helper-spoof path stays not_assessed without raw Ethernet/IP spoof. No lasting firewall change claim, credential or third-party bounce; independent fixtures only.'),
    'http-put': ('native_http_put/scanner/advanced', 'native-http-put', 'Explicit http_put_probe with TCP, extended checks and one operator-supplied absolute ASCII path. Fixed cumo-http-put-probe diagnostic body only; host files are never read. Successful PUT (2xx) triggers one best-effort DELETE cleanup on the same path. Status/cleanup outcomes only; bodies/headers/cookies discarded. Upload-capability observation only, not verified authorization or confirmed vulnerability; independent fixtures only.'),
    'pjl-ready-message': ('native_pjl_ready_message/native_inventory/advanced', 'native-pjl-ready-message', 'Selected JetDirect/PJL TCP 9100-9102: @PJL INFO STATUS DISPLAY observation. Optional Advanced pjl_ready_message (printable ASCII) sets RDYMSG then restores the prior DISPLAY; empty message stays observe-only. Failed restore is noted without a permanent-change claim. No job submission, filesystem access or credential; independent fixtures only.'),
    'http-vuln-cve2017-1001000': ('native_http_wp_rest_date/scanner/advanced', 'native-http-wp-rest-date', 'Explicit http_mutation_checks with TCP and extended checks. WordPress REST posts listing gates a missing-path control and one same-date POST on the first returned post id. Risk only when POST returns HTTP 200 after controls. Bodies discarded after routing parse; CVE-2017-1001000-associated content-injection indicator only, not confirmed exploitability or patch status; independent fixtures only.'),
    'http-vuln-cve2017-5638': ('native_http_struts_content_type/scanner/advanced', 'native-http-struts-content-type', 'Explicit http_mutation_checks with TCP and extended checks. Control GET / with multipart/form-data Content-Type gates one GET / whose Content-Type only invokes HttpServletResponse.addHeader for an X-Check-Struts correlation token. ProcessBuilder/Runtime/shell and any OGNL beyond addHeader are never used. Risk only when HTTP 200 returns the matching header after a clean control. Bodies discarded; CVE-2017-5638-associated Content-Type OGNL indicator only, not confirmed RCE or patch status; independent fixtures only.'),
    'http-vuln-cve2015-1427': ('native_http_elasticsearch_version/scanner/advanced', 'native-http-elasticsearch-version', 'Explicit http_readonly_vulnerability_checks with TCP and extended checks. One GET / parses JSON version.number only. Risk only when the advertisement is in the historical 1.3.0-1.3.7 or 1.4.0-1.4.2 window. No groovy, _search, script_fields, command or index creation. Version-associated CVE-2015-1427 indicator only, not confirmed RCE or patch status; independent fixtures only.'),
    'smb-vuln-cve-2017-7494': ('native_smb_sambacry_pipe/native_inventory', 'native-smb-sambacry-pipe', 'Credential-free selected TCP/445 SMB1 NEGOTIATE NT LM 0.12, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one SMB_COM_NT_CREATE_ANDX for \\PIPE\\/cumo_sambacry_probe. STATUS_OBJECT_NAME_NOT_FOUND or unexpected open is a qualified unpatched slash-acceptance risk indicator; OBJECT_NAME_INVALID/ACCESS_DENIED/INVALID_PARAMETER are patched-class observations. No shared-library upload, write, load, shell, credential or Samba interoperability claim; independent fixtures only.'),
    'mysql-dump-hashes': ('native_mysql_dump_hashes/native_inventory/auth_attempt/advanced', 'native-mysql-dump-hashes', 'Explicit secret_extraction with TCP, extended checks and one supplied custom audit account. Fresh accepted classic MySQL session runs one fixed mysql.user SELECT User,Host,plugin,authentication_string LIMIT 32. Retained fields are username, host, algorithm label, count and literal [redacted] for secret bytes; authentication_string material never enters evidence/details/export. Denied/incomplete stay not_assessed; independent fixtures prove redaction.'),
    'ms-sql-dump-hashes': ('native_mssql_dump_hashes/native_inventory/auth_attempt/advanced', 'native-mssql-dump-hashes', 'Explicit secret_extraction with TCP, extended checks and one supplied custom audit account. Fresh accepted verified-TLS SQL session runs one fixed sys.sql_logins TOP(32) login_name/type_desc/password_hash query. Retained fields are login name, type, algorithm label, count and literal [redacted] for secret bytes; hash material never enters evidence/details/export. Denied/incomplete stay not_assessed; independent fixtures prove redaction.'),
    'ldap-novell-getpass': ('native_ldap_novell_getpass/native_inventory/advanced', 'native-ldap-novell-getpass', 'Explicit secret_extraction with TCP, extended checks, ldap_search_base as account DN and one supplied audit account. Novell/eDirectory simple bind then bounded attribute/NMAS read. Attribute names retained; password/NMAS secret bytes always literal [redacted] and never exported. Cap 32; independent fixtures prove redaction.'),
    'snmp-hh3c-logins': ('native_snmp_hh3c_logins/scanner/advanced', 'native-snmp-hh3c-logins', 'Explicit secret_extraction with UDP, extended checks and SNMP community from audit. Bounded hh3c-user MIB walk (at most 32). Usernames are advertisements; passwords always [redacted] and never exported; independent fixtures prove redaction.'),
    'snmp-ios-config': ('native_snmp_ios_config/scanner/advanced', 'native-snmp-ios-config', 'Explicit secret_extraction with UDP, extended checks and SNMP RW community from audit. SNMP config-copy indication only; config body never stored—retained fields are byte count, sha256 of body and literal [redacted]. Independent fixtures prove redaction.'),
    'http-domino-enum-passwords': ('native_http_domino_enum_passwords/scanner/advanced', 'native-http-domino-enum-passwords', 'Explicit secret_extraction with TCP and extended checks on selected HTTP Domino endpoints. Bounded names.nsf/person document enumeration (at most 32). Person names retained; password hash/ID material always [redacted] and never exported; independent fixtures prove redaction.'),
    'http-slowloris-check': ('native_http_slowloris_check/scanner/advanced', 'native-http-slowloris-check', 'Explicit disruption_checks with TCP and extended checks. At most four incomplete HTTP/1.1 connections held under a hard 2s wall deadline then closed; one control GET observes continued acceptance. CVE-2007-6750-associated bounded incomplete-hold indicator only; no sustained DoS, flood or multi-minute hold; independent fixtures only.'),
    'rdp-vuln-ms12-020': ('native_rdp_ms12_020/scanner/advanced', 'native-rdp-ms12-020', 'Explicit disruption_checks with TCP and extended checks. At most two classic (pre-NLA) RDP connections; risk only on documented free-channel join success class 0x3e00 (CVE-2012-0152/CVE-2012-0002-associated). No channel DoS storm; independent fixtures only.'),
    'ftp-libopie': ('native_ftp_libopie/scanner/advanced', 'native-ftp-libopie', 'Explicit disruption_checks with TCP and extended checks. After a complete 220 greeting: one short control USER then one malformed long USER (39 ASCII A). Risk on control-plane drop (CVE-2010-1938-associated); normal FTP replies stay non-risk. No shell, data connection or crash loop; independent fixtures only.'),
    'ftp-vuln-cve2010-4221': ('native_ftp_cve2010_4221/scanner/advanced', 'native-ftp-cve2010-4221', 'Explicit disruption_checks with TCP and extended checks. After a ProFTPD 220 greeting: one bounded TELNET IAC overflow-shaped control write (no shellcode). Risk on control-plane drop; complete FTP error replies stay non-risk. No shell or crash loop; independent fixtures only.'),
    'samba-vuln-cve-2012-1182': ('native_samba_cve_2012_1182/scanner/advanced', 'native-samba-cve-2012-1182', 'Explicit disruption_checks with TCP and extended checks on selected TCP/445. Credential-free SMB1 NULL session opens IPC$ \\PIPE\\samr, binds SAMR, one GetAliasMembership with elevated num_sids. Risk on drop after that single request; MSRPC fault is patched-class. No heap spray beyond one request, no shell; independent fixtures only.'),
    'smb-psexec': ('native_smb_psexec/native_inventory/advanced', 'native-smb-psexec', 'Explicit execution_checks with TCP, extended checks, one audit account and one operator execution_command. SCMR CreateServiceW/StartServiceW with BinaryPathName=command then best-effort DeleteService cleanup. Status truncated/redacted; no share upload or output-file retrieval; independent fixtures only.'),
    'ssh-run': ('native_ssh_run/native_inventory/advanced', 'native-ssh-run', 'Explicit execution_checks with TCP, extended checks, one audit account and one operator execution_command. Fresh pinned SSH2 password auth (optional SHA256 host-key pin) then one session-channel EXEC. Capture ≤4 KiB with secret-shaped lines [redacted]. No interactive shell, agent forwarding or file transfer; independent fixtures only.'),
    'ms-sql-xp-cmdshell': ('native_mssql_xp_cmdshell/native_inventory/auth_attempt/advanced', 'native-mssql-xp-cmdshell', 'Explicit execution_checks with TCP, extended checks, one audit account and one operator execution_command. Verified-TLS SQL session may enable xp_cmdshell for the probe then EXEC the command. Capture ≤4 KiB redacted; factory defaults off; independent fixtures only.'),
    'mmouse-exec': ('native_mmouse_exec/scanner/advanced', 'native-mmouse-exec', 'Explicit execution_checks with TCP, extended checks, one audit account and one operator execution_command. Mobile Mouse CONNECT/SETOPTION/SWITCHMODE then one SENDPROGRAMACTION RUN. No KEYSTRING flood; status truncated/redacted; independent fixtures only.'),
    'domcon-cmd': ('native_domcon_cmd/scanner/advanced', 'native-domcon-cmd', 'Explicit execution_checks with TCP, extended checks, one audit account and one operator execution_command. Domino console TLS on TCP/2050: #API, #UI, one command, drain until EndData within 4 KiB redacted capture. No multi-command chaining; independent fixtures only.'),
    'smb-vuln-webexec': ('native_smb_webexec/native_inventory/advanced', 'native-smb-webexec', 'Explicit execution_checks with TCP, extended checks, one audit account and one operator execution_command. Opens SCManager + WebExService then StartServiceW with install software-update 1 plus command argv (CVE-2018-15442-associated). No persistent test service create beyond StartServiceW; status redacted; independent fixtures only.'),
    'dns-update': ('native_dns_update/native_udp/advanced', 'native-dns-update', 'Requires intrusive_mutation with extended checks and UDP/53 plus one operator FQDN (dns_update_name). One UPDATE adding fixed TXT cumo-dns-update-probe then best-effort DELETE cleanup. Response codes/cleanup only; no zone expansion or returned-target follow-up; independent fixtures only.'),
    'http-rfi-spider': ('native_http_rfi_spider/scanner/advanced', 'native-http-rfi-spider', 'Requires intrusive_mutation with TCP and extended checks. Control GET /cumo_rfi_probe plus one file=http://cumo.invalid/rfi-<token> probe on the selected host only. Token reflection after clean control is an RFI indicator; no third-party fetch by this check; bodies discarded; independent fixtures only.'),
    'http-sql-injection': ('native_http_sql_injection/scanner/advanced', 'native-http-sql-injection', 'Requires intrusive_mutation with TCP and extended checks. Boolean true/false GETs on one explicit path/query (Advanced http_sql_injection_path or fixed /cumo_sqli_probe?id=1). Status/length only; no data dump and no time-based waits; independent fixtures only.'),
    'dicom-cmove': ('native_dicom_cmove/native_inventory/advanced', 'native-dicom-cmove', 'Requires intrusive_mutation with TCP and extended checks on selected DICOM peers. One Study Root C-MOVE with Move Destination CUMO, pending bound, C-CANCEL-MOVE, values discarded; independent fixtures only.'),
    'dicom-get': ('native_dicom_get/native_inventory/advanced', 'native-dicom-get', 'Requires intrusive_mutation with TCP and extended checks on selected DICOM peers. One Study Root C-GET, pending bound, C-CANCEL-GET, values/storage datasets discarded; independent fixtures only.'),
    'dicom-store-inject': ('native_dicom_store_inject/native_inventory/advanced', 'native-dicom-store-inject', 'Requires intrusive_mutation with TCP and extended checks on selected DICOM peers. One Secondary Capture C-STORE of fixed synthetic object then best-effort N-DELETE cleanup; status/cleanup only; independent fixtures only.'),
    'smb-print-text': ('native_smb_print_text/native_inventory/advanced', 'native-smb-print-text', 'Requires intrusive_mutation with TCP, extended checks, and one audit account. MS-RPRN/spoolss prints fixed cumo-smb-print-text bytes then best-effort job delete cleanup; independent fixtures only.'),
    'puppet-naivesigning': ('native_puppet_naivesigning/native_inventory/advanced', 'native-puppet-naivesigning', 'Requires intrusive_mutation with TCP and extended checks on Puppet CA ports/names. Fixed probe CSR PUT, certificate GET for autosign observation, best-effort DELETE cleanup; bodies discarded; independent fixtures only.'),
    'sip-call-spoof': ('native_sip_call_spoof/native_udp/advanced', 'native-sip-call-spoof', 'Requires intrusive_mutation with extended checks and UDP/5060. One INVITE with From spoof marker then CANCEL cleanup; correlated status only; no media; independent fixtures only.'),
    'informix-tables': ('native_informix_tables/native_informix_session/native_inventory/advanced', 'native-informix-tables', 'Explicit secret_extraction or extended checks with TCP and one supplied audit account. Fixed read-only systables/syscolumns SELECT FIRST 32 retains table/column names and nrows ads only; no user-row dumps. Credentials never enter ResultRow. Independent fixtures for connect parse and SELECT validation.'),
    'informix-query': ('native_informix_query/native_informix_session/native_inventory/advanced', 'native-informix-query', 'Explicit secret_extraction or extended checks with TCP and one supplied audit account. One SELECT (Advanced or fixed DBINFO metadata). Non-metadata cells redacted to [redacted]; at most 32 rows. Independent fixtures prove redaction and SELECT-only validation.'),
    'smb-vuln-ms10-061': ('native_smb_ms10_061/native_smb/native_inventory', 'native-smb-ms10-061', 'Credential-free TCP/445 SMB1 IPC$ \\spoolss bind, OpenPrinterEx, StartDocPrinter with ",", WritePrinter of four benign a bytes, AbortPrinter. Zero written-byte count is qualified CVE-2010-2729/MS10-061 indicator. No SYSTEM32 drop or exploit payload; independent fixtures classify written-byte counts.'),
    'rmi-vuln-classloader': ('native_rmi_classloader/native_rmi/native_inventory', 'native-rmi-classloader', 'One JRMP DGC dirty call with non-routable file:./dummy.jar codebase annotation only. Absence of literal RMI class loader disabled is qualified remote class-loader acceptance. No attacker HTTP(S) URL and no class load/execution; independent fixtures.'),
    'mikrotik-routeros-username-brute': ('native_mikrotik_user_brute/native_inventory/advanced', 'native-mikrotik-user-brute', 'Explicit brute_force with custom audit username dictionary at most eight. Fresh Winbox TCP session per candidate; reply length 51=valid, 35=invalid. No password/login/config; independent fixtures.'),
    'tso-brute': ('native_tso_brute/native_tn3270/native_inventory/advanced', 'native-tso-brute', 'Explicit brute_force with custom audit dictionary at most eight pairs over classic TN3270. TSO routing then username/password field submits; already-logged-on skipped without reconnect kick. Passwords retained only as [redacted]; independent classifier fixtures.'),
    'broadcast-wake-on-lan': ('native_broadcast_wake_on_lan/native_local_broadcast/advanced', 'native-broadcast-wake-on-lan', 'Explicit local_broadcast_discovery with extended checks, selected interface and wake_on_lan_mac; one UDP/9 magic packet then stop. Optional wake_on_lan_broadcast IPv4; no third-party or repeated flood; independent MAC/packet fixtures.'),
    'asn-query': ('native_external_host/native_external/scanner/advanced', 'native-asn-query', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior asn-query.'),
    'dns-blacklist': ('native_external_host/native_external/scanner/advanced', 'native-dns-blacklist', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior dns-blacklist.'),
    'dns-random-srcport': ('native_external_protocol/native_external/scanner/advanced', 'native-dns-random-srcport', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior dns-random-srcport.'),
    'dns-random-txid': ('native_external_protocol/native_external/scanner/advanced', 'native-dns-random-txid', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior dns-random-txid.'),
    'dns-zeustracker': ('native_external_host/native_external/scanner/advanced', 'native-dns-zeustracker', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior dns-zeustracker.'),
    'hostmap-crtsh': ('native_external_host/native_external/scanner/advanced', 'native-hostmap-crtsh', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior hostmap-crtsh.'),
    'hostmap-robtex': ('native_external_host/native_external/scanner/advanced', 'native-hostmap-robtex', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior hostmap-robtex.'),
    'http-google-malware': ('native_external_host/native_external/scanner/advanced', 'native-http-google-malware', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-google-malware.'),
    'http-icloud-findmyiphone': ('native_external_host/native_external/scanner/advanced', 'native-http-icloud-findmyiphone', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-icloud-findmyiphone.'),
    'http-icloud-sendmsg': ('native_external_host/native_external/scanner/advanced', 'native-http-icloud-sendmsg', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-icloud-sendmsg.'),
    'http-open-proxy': ('native_external_host/native_external/scanner/advanced', 'native-http-open-proxy', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-open-proxy.'),
    'http-proxy-brute': ('native_external_host/native_external/scanner/advanced', 'native-http-proxy-brute', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-proxy-brute.'),
    'http-robtex-reverse-ip': ('native_external_host/native_external/scanner/advanced', 'native-http-robtex-reverse-ip', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-robtex-reverse-ip.'),
    'http-robtex-shared-ns': ('native_external_host/native_external/scanner/advanced', 'native-http-robtex-shared-ns', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-robtex-shared-ns.'),
    'http-virustotal': ('native_external_host/native_external/scanner/advanced', 'native-http-virustotal', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-virustotal.'),
    'http-xssed': ('native_external_host/native_external/scanner/advanced', 'native-http-xssed', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior http-xssed.'),
    'ip-geolocation-geoplugin': ('native_external_host/native_external/scanner/advanced', 'native-ip-geolocation-geoplugin', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior ip-geolocation-geoplugin.'),
    'ip-geolocation-ipinfodb': ('native_external_host/native_external/scanner/advanced', 'native-ip-geolocation-ipinfodb', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior ip-geolocation-ipinfodb.'),
    'ip-geolocation-map-bing': ('native_external_host/native_external/scanner/advanced', 'native-ip-geolocation-map-bing', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior ip-geolocation-map-bing.'),
    'ip-geolocation-map-google': ('native_external_host/native_external/scanner/advanced', 'native-ip-geolocation-map-google', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior ip-geolocation-map-google.'),
    'ip-geolocation-maxmind': ('native_external_host/native_external/scanner/advanced', 'native-ip-geolocation-maxmind', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior ip-geolocation-maxmind.'),
    'shodan-api': ('native_external_host/native_external/scanner/advanced', 'native-shodan-api', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior shodan-api.'),
    'smtp-enum-users': ('native_external_protocol/native_external/scanner/advanced', 'native-smtp-enum-users', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior smtp-enum-users.'),
    'smtp-open-relay': ('native_external_protocol/native_external/scanner/advanced', 'native-smtp-open-relay', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior smtp-open-relay.'),
    'targets-asn': ('native_external_host/native_external/scanner/advanced', 'native-targets-asn', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior targets-asn.'),
    'tor-consensus-checker': ('native_external_host/native_external/scanner/advanced', 'native-tor-consensus-checker', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior tor-consensus-checker.'),
    'traceroute-geolocation': ('native_external_host/native_external/scanner/advanced', 'native-traceroute-geolocation', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior traceroute-geolocation.'),
    'vulners': ('native_external_host/native_external/scanner/advanced', 'native-vulners', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior vulners.'),
    'whois-domain': ('native_external_host/native_external/scanner/advanced', 'native-whois-domain', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior whois-domain.'),
    'whois-ip': ('native_external_host/native_external/scanner/advanced', 'native-whois-ip', 'Explicit external_service_queries with TCP and extended checks; operator external_service_endpoint (+ API key/aux where documented). Fixture-backed parsers; one bounded live GET only when endpoint supplied; otherwise not_assessed. No implicit public internet; API keys redacted; no returned-target follow-up. Behavior whois-ip.'),
    'broadcast-avahi-dos': ('native_disruption_extended/native_local_broadcast/advanced', 'native-broadcast-avahi-dos', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. mDNS reflection crash-class fixture; live L2 omitted.'),
    'dicom-slowloris': ('native_disruption_extended/native_inventory/advanced', 'native-dicom-slowloris', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. One partial DICOM association hold ≤2s.'),
    'http-slowloris': ('native_disruption_extended/scanner/advanced', 'native-http-slowloris', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. Alias of bounded incomplete HTTP hold (≤4 connections, 2s).'),
    'ipv6-ra-flood': ('native_disruption_extended/scanner/advanced', 'native-ipv6-ra-flood', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. Raw ICMPv6 RA flood omitted; honest not_assessed live path.'),
    'smb-flood': ('native_disruption_extended/native_inventory/advanced', 'native-smb-flood', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. One SMB1 negotiate only; no sustained flood.'),
    'smb-vuln-conficker': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-conficker', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; exploit omitted.'),
    'smb-vuln-cve2009-3103': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-cve2009-3103', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; exploit omitted.'),
    'smb-vuln-ms06-025': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-ms06-025', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; exploit omitted.'),
    'smb-vuln-ms07-029': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-ms07-029', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; exploit omitted.'),
    'smb-vuln-ms08-067': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-ms08-067', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; crash-class exploit omitted.'),
    'smb-vuln-ms10-054': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-ms10-054', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; exploit omitted.'),
    'smb-vuln-regsvc-dos': ('native_disruption_extended/native_inventory/advanced', 'native-smb-vuln-regsvc-dos', 'Explicit disruption_checks with TCP/UDP and extended checks; hard byte/connection/duration caps; cancelable; detection-class only; no sustained flood or exploit payload; independent fixtures. SMB STATUS classifier fixtures; regsvc DoS exploit omitted.'),
    'dicom-store-fuzzer': ('native_fuzz_checks/native_inventory/scanner/advanced', 'native-dicom-store-fuzzer', 'Explicit fuzz_checks with TCP/UDP and extended checks. One bounded DICOM store fuzz class probe; status only; no open-ended fuzz loop.'),
    'dns-fuzz': ('native_fuzz_checks/native_udp/advanced', 'native-dns-fuzz', 'Explicit fuzz_checks with UDP/TCP and extended checks. One malformed DNS query; no timelimit loop.'),
    'http-form-fuzzer': ('native_fuzz_checks/scanner/advanced', 'native-http-form-fuzzer', 'Explicit fuzz_checks with TCP and extended checks. Control GET then one 4096-byte POST; hard caps.'),
    'http-phpself-xss': ('native_fuzz_checks/scanner/advanced', 'native-http-phpself-xss', 'Explicit fuzz_checks with TCP and extended checks. One PHP_SELF marker GET; reflection only.'),
    'afp-path-vuln': ('native_exploit_protocol/native_inventory/advanced', 'native-afp-path-vuln', 'Explicit exploit_checks with TCP and extended checks. One bounded AFP DSI probe; traversal class indicator only.'),
    'clamav-exec': ('native_exploit_protocol/native_inventory/advanced', 'native-clamav-exec', 'Explicit exploit_checks with TCP and extended checks. One zINSTREAM probe; execution-surface indicator only.'),
    'distcc-cve2004-2687': ('native_exploit_protocol/native_inventory/advanced', 'native-distcc-cve2004-2687', 'Explicit exploit_checks with TCP and extended checks. One distcc probe; banner indicator only.'),
    'ftp-proftpd-backdoor': ('native_exploit_protocol/native_inventory/advanced', 'native-ftp-proftpd-backdoor', 'Explicit exploit_checks with TCP and extended checks. HELP ACIDBITCHEZ; shell-shaped reply redacted.'),
    'ftp-vsftpd-backdoor': ('native_exploit_protocol/native_inventory/advanced', 'native-ftp-vsftpd-backdoor', 'Explicit exploit_checks with TCP and extended checks. USER test:) probe; backdoor-class reply only.'),
    'http-adobe-coldfusion-apsa1301': ('native_exploit_http/scanner/advanced', 'native-http-adobe-coldfusion-apsa1301', 'Explicit exploit_checks with TCP and extended checks. One ColdFusion admin probe after control.'),
    'http-avaya-ipoffice-users': ('native_exploit_http/scanner/advanced', 'native-http-avaya-ipoffice-users', 'Explicit exploit_checks with TCP and extended checks. One IP Office users probe after control.'),
    'http-awstatstotals-exec': ('native_exploit_http/scanner/advanced', 'native-http-awstatstotals-exec', 'Explicit exploit_checks with TCP and extended checks. One awstats probe after control.'),
    'http-axis2-dir-traversal': ('native_exploit_http/scanner/advanced', 'native-http-axis2-dir-traversal', 'Explicit exploit_checks with TCP and extended checks. One Axis2 traversal GET; passwd shape only.'),
    'http-barracuda-dir-traversal': ('native_exploit_http/scanner/advanced', 'native-http-barracuda-dir-traversal', 'Explicit exploit_checks with TCP and extended checks. One Barracuda traversal GET; passwd shape only.'),
    'http-coldfusion-subzero': ('native_exploit_http/scanner/advanced', 'native-http-coldfusion-subzero', 'Explicit exploit_checks with TCP and extended checks. One Subzero locale probe after control.'),
    'http-dlink-backdoor': ('native_exploit_http/scanner/advanced', 'native-http-dlink-backdoor', 'Explicit exploit_checks with TCP and extended checks. One HNAP probe after control.'),
    'http-dombased-xss': ('native_exploit_http/scanner/advanced', 'native-http-dombased-xss', 'Explicit exploit_checks with TCP and extended checks. One DOM XSS fragment probe.'),
    'http-fileupload-exploiter': ('native_exploit_http/scanner/advanced', 'native-http-fileupload-exploiter', 'Explicit exploit_checks with TCP and extended checks. One upload form probe.'),
    'http-huawei-hg5xx-vuln': ('native_exploit_http/scanner/advanced', 'native-http-huawei-hg5xx-vuln', 'Explicit exploit_checks with TCP and extended checks. One HG5xx probe after control.'),
    'http-litespeed-sourcecode-download': ('native_exploit_http/scanner/advanced', 'native-http-litespeed-sourcecode-download', 'Explicit exploit_checks with TCP and extended checks. One .php%00.txt probe.'),
    'http-majordomo2-dir-traversal': ('native_exploit_http/scanner/advanced', 'native-http-majordomo2-dir-traversal', 'Explicit exploit_checks with TCP and extended checks. One majordomo traversal GET.'),
    'http-phpmyadmin-dir-traversal': ('native_exploit_http/scanner/advanced', 'native-http-phpmyadmin-dir-traversal', 'Explicit exploit_checks with TCP and extended checks. One phpMyAdmin traversal GET.'),
    'http-shellshock': ('native_exploit_http/scanner/advanced', 'native-http-shellshock', 'Explicit exploit_checks with TCP and extended checks. Shellshock User-Agent echo marker probe only.'),
    'http-stored-xss': ('native_exploit_http/scanner/advanced', 'native-http-stored-xss', 'Explicit exploit_checks with TCP and extended checks. One stored-marker guestbook probe.'),
    'http-tplink-dir-traversal': ('native_exploit_http/scanner/advanced', 'native-http-tplink-dir-traversal', 'Explicit exploit_checks with TCP and extended checks. One TP-Link traversal GET.'),
    'http-vuln-cve2006-3392': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2006-3392', 'Explicit exploit_checks with TCP and extended checks. One IIS unicode path probe.'),
    'http-vuln-cve2009-3960': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2009-3960', 'Explicit exploit_checks with TCP and extended checks. One Adobe XML probe.'),
    'http-vuln-cve2012-1823': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2012-1823', 'Explicit exploit_checks with TCP and extended checks. One PHP ?-s probe.'),
    'http-vuln-cve2013-0156': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2013-0156', 'Explicit exploit_checks with TCP and extended checks. One Rails YAML probe.'),
    'http-vuln-cve2013-6786': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2013-6786', 'Explicit exploit_checks with TCP and extended checks. One RomPager Cookie probe.'),
    'http-vuln-cve2013-7091': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2013-7091', 'Explicit exploit_checks with TCP and extended checks. One Linksys traversal probe.'),
    'http-vuln-cve2014-3704': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2014-3704', 'Explicit exploit_checks with TCP and extended checks. One Drupal sqli-shaped login GET.'),
    'http-vuln-cve2014-8877': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2014-8877', 'Explicit exploit_checks with TCP and extended checks. One wp repair.php probe.'),
    'http-vuln-cve2017-5689': ('native_exploit_http/scanner/advanced', 'native-http-vuln-cve2017-5689', 'Explicit exploit_checks with TCP and extended checks. One Intel AMT probe.'),
    'http-vuln-wnr1000-creds': ('native_exploit_http/scanner/advanced', 'native-http-vuln-wnr1000-creds', 'Explicit exploit_checks with TCP and extended checks. One Netgear success page probe; secrets redacted.'),
    'irc-unrealircd-backdoor': ('native_exploit_protocol/native_inventory/advanced', 'native-irc-unrealircd-backdoor', 'Explicit exploit_checks with TCP and extended checks. One AB IRC sequence; ERROR Closing Link classifier only.'),
    'jdwp-exec': ('native_exploit_protocol/native_inventory/advanced', 'native-jdwp-exec', 'Requires execution_checks with operator command on JDWP ports; bytecode injection not performed; intent redacted.'),
    'jdwp-inject': ('native_exploit_protocol/native_inventory/advanced', 'native-jdwp-inject', 'Explicit exploit_checks with TCP and extended checks. JDWP handshake surface only; no class injection.'),
    'qconn-exec': ('native_exploit_protocol/native_inventory/advanced', 'native-qconn-exec', 'Explicit exploit_checks with TCP and extended checks. One qconn banner read.'),
    'smb-webexec-exploit': ('native_exploit_protocol/native_smb_webexec/native_inventory/advanced', 'native-smb-webexec-exploit', 'Requires execution_checks with audit account and operator command on TCP/445; bounded StartServiceW; status redacted.'),
    'smtp-vuln-cve2010-4344': ('native_exploit_protocol/native_inventory/advanced', 'native-smtp-vuln-cve2010-4344', 'Explicit exploit_checks with TCP and extended checks. Exim 4.69/4.70 greeting window only.'),
    'supermicro-ipmi-conf': ('native_exploit_protocol/native_inventory/advanced', 'native-supermicro-ipmi-conf', 'Explicit exploit_checks with TCP and extended checks. One IPMI probe; hash fields redacted.'),
}

_brute_cohort = Path(__file__).resolve().parents[1] / 'tasks/brute-cohort-catalog.snippet'
if _brute_cohort.exists():
    import ast

    for _line in _brute_cohort.read_text().splitlines():
        if not _line.strip().startswith("'"):
            continue
        _behavior = _line.split("'")[1]
        _binding = ast.literal_eval(_line.split(':', 1)[1].strip().rstrip(','))
        READ_ONLY_PENDING_COMPLETIONS[_behavior] = _binding
for behavior, binding in READ_ONLY_PENDING_COMPLETIONS.items():
    DEFERRED.pop(behavior, None)
    if behavior in IMPLEMENTED or behavior in PARTIAL:
        raise ValueError(f'Duplicate read-only completion: {behavior}')
    IMPLEMENTED[behavior] = binding


def build(source):
    names = {script.stem for script in source.glob('*.nse')}
    if set(PARTIAL) & set(IMPLEMENTED):
        raise ValueError('A behavior cannot have conflicting coverage mappings')
    if set(DEFERRED) & (set(PARTIAL) | set(IMPLEMENTED) | set(OFFLINE) | set(OFFLINE_EXPORTS)):
        raise ValueError('Deferred behaviors cannot earn partial or implemented coverage')
    if missing := (set(PARTIAL) | set(IMPLEMENTED) | set(DEFERRED) | set(OFFLINE) | set(OFFLINE_EXPORTS)) - names:
        raise ValueError(f'Coverage mapping refers to missing behavior IDs: {sorted(missing)}')
    check_ids = [binding[1] for binding in IMPLEMENTED.values()]
    if len(check_ids) != len(set(check_ids)) or any(not check.startswith('native-') for check in check_ids):
        raise ValueError('Native workflow identifiers must be explicit and unique')
    behaviors = []
    for script in sorted(source.glob('*.nse')):
        content = script.read_bytes()
        text = content.decode('utf-8', errors='replace')
        match = re.search(r'^\s*categories\s*=\s*\{([^}]*)\}', text, re.M | re.S)
        categories = sorted(set(re.findall(r'["\']([a-z]+)["\']', match.group(1)))) if match else []
        if not categories:
            raise ValueError(f'Missing categories: {script.name}')
        cves = sorted(set(m.upper().replace('_', '-') for m in re.findall(r'CVE[-_]\d{4}[-_]\d{4,7}', text, re.I)))
        prerequisites = []
        for category, prerequisite in [('external', 'external_service_contract'), ('brute', 'credential_policy'),
                                       ('broadcast', 'local_network_scope'), ('exploit', 'state_changing_workflow'),
                                       ('dos', 'disruption_test_environment'), ('fuzzer', 'fuzz_test_environment')]:
            if category in categories:
                prerequisites.append(prerequisite)
        adapter, limits = PARTIAL.get(script.stem, ('', DEFERRED.get(script.stem, 'Native implementation and independent response fixtures are pending')))
        check_id = ''
        coverage = 'partial' if adapter else 'pending'
        if script.stem in IMPLEMENTED:
            adapter, check_id, limits = IMPLEMENTED[script.stem]
            coverage = 'implemented'
        workflow_kind = 'protocol_assessment'
        entrypoint = ''
        preparation_mode = ''
        if script.stem in OFFLINE:
            adapter, preparation_mode, limits = OFFLINE[script.stem]
            coverage = 'implemented'
            workflow_kind = 'target_preparation'
            entrypoint = 'POST /api/native/prepare-targets'
        if script.stem in OFFLINE_EXPORTS:
            adapter,entrypoint,limits=OFFLINE_EXPORTS[script.stem]
            coverage='implemented'
            workflow_kind='offline_export'
        behaviors.append({'id': script.stem, 'categories': categories, 'vulnerability_ids': cves,
                          'prerequisites': prerequisites, 'coverage': coverage,
                          'adapter': adapter, 'native_check_id': check_id, 'limits': limits,
                          'workflow_kind': workflow_kind, 'entrypoint': entrypoint, 'preparation_mode': preparation_mode,
                          'reference_digest': hashlib.sha256(content).hexdigest()})
    if len(behaviors) != 619:
        raise ValueError(f'Expected reviewed 619-entry inventory, found {len(behaviors)}')
    return {'schema': 'cumo-behavior-inventory-v1', 'execution': 'metadata-only', 'count': len(behaviors),
            'note': 'Reference identifiers and categories are inventory facts; no script bodies are included. Related native adapters do not establish full parity.',
            'behaviors': behaviors}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='Reference script directory; files are read as inert metadata')
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parents[1] / 'resources/native-behavior-inventory.json')
    args = parser.parse_args()
    manifest = build(args.source)
    args.output.write_text(json.dumps(manifest, indent=2) + '\n')
    print(f"Inventoried {manifest['count']} behaviors; metadata is not an executable check library.")
