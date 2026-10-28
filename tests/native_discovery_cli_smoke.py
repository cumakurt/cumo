# SPDX-License-Identifier: AGPL-3.0-only
"""Check native scan options against the release binary without starting workers."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

binary = Path(os.environ.get('CUMO_TEST_BINARY', str(Path(__file__).resolve().parents[1] / 'target/release/cumo'))).resolve()
with tempfile.TemporaryDirectory(prefix='cumo-native-cli-') as directory:
    process = subprocess.Popen([str(binary), '--data-dir', directory, '--stdio'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)

    def request(method, path, body=None, success=True):
        process.stdin.write(json.dumps({'method': method, 'path': path, 'body': body}) + '\n')
        process.stdin.flush()
        response = json.loads(process.stdout.readline())
        assert response['ok'] is success, response
        return response.get('result') if success else response['error']

    try:
        fixture = json.loads((Path(__file__).resolve().parents[1] / 'examples/sample-tasks.json').read_text())
        service = fixture['tasks'][0]['assets'][0]['services'][0]
        details = {'Key exchange': ['curve25519-sha256'], 'Server identification': ['SSH-2.0-Fixture']}
        service['fingerprint'] = {'protocol_checks': [{
            'id': 'native-ssh-algorithms', 'title': 'SSH2 algorithms',
            'status': 'observed', 'severity': 'info', 'evidence': 'Synthetic protocol fixture',
            'recommendation': 'Review advertised algorithms', 'details': details}]}
        protocol_rows = [
            {'id': 'native-iscsi-discovery', 'title': 'iSCSI discovery-session target advertisements',
             'status': 'observed', 'severity': 'info', 'evidence': 'Synthetic bounded discovery fixture',
             'recommendation': 'Confirm target authorization separately',
             'details': {'Advertised target count': ['1'],
                         'Advertised target names': ['#1 eui.0011223344556677'],
                         'Cleanup': ['Logout not assessed: deadline reached; transport closed']}},
            {'id': 'native-isns-info', 'title': 'iSNS portal and storage-node advertisements',
             'status': 'observed', 'severity': 'info', 'evidence': 'Synthetic independent registry fixture',
             'recommendation': 'Confirm discovery-domain scope separately',
             'details': {'Validated Portal count': ['1'],
                         'Displayed Portal records': ['192.0.2.5; port 3260/tcp'],
                         'Node query status': ['Status 8; not assessed; completed portal query retained']}}
        ]
        for identifier, title, status, fields in [
            ('native-http-svn-info', 'Selected Subversion resource advertisements', 'observed',
             {'Selected resource revision advertisement': ['42'],
              'Repository identifier assessment': ['UUID-shaped advertisement; identifier discarded']}),
            ('native-mssql-ntlm-info', 'TDS NTLM pre-authentication target advertisements', 'not_assessed',
             {'Pre-login version advertisement': ['15.0.4096; sub-build 0'],
              'NTLM assessment': ['Not assessed: TLS required; no LOGIN7 or fallback sent']}),
            ('native-http-webdav-info', 'Selected WebDAV resource advertisements', 'observed',
             {'Selected-scope advertised URI count': ['1'],
              'Selected resource and immediate-child advertisements': ['/repo/: Collection advertisement'],
              'Remaining response assessment': ['Not assessed: limit reached; completed metadata retained']}),
            ('native-couchbase-http-info', 'Couchbase cluster and node advertisements', 'observed',
             {'Implementation version advertisement': ['7.6.2-1-enterprise'],
              'Node assessment': ['Not assessed: HTTP 403; completed cluster metadata retained']}),
            ('native-http-vpn-init', 'TLS VPN initial-response metadata', 'observed',
             {'Server version advertisement': ['9.20(1)'],
              'Authentication assessment': ['Not assessed: initial phase only; no auth reply sent']}),
            ('native-cups-job-states', 'CUPS visible job-state metadata', 'observed',
             {'Visible response job-group count': ['1'],
              'Remaining state assessment': ['Not assessed: unsupported state; prior aggregates retained']}),
            ('native-iphttps-discover', 'IP-HTTPS-compatible HTTP-layer advertisements', 'observed',
             {'HTTP-layer request outcomes': ['POST /IPTLS: HTTP 200; compatible HTTP-layer profile only'],
              'Protocol/tunnel assessment': ['Not assessed: actual protocol and authenticated access unverified']}),
            ('native-giop-naming-list', 'CORBA naming binding advertisements', 'observed',
             {'Advertised binding names/kinds': ['["public","service"] (object)'],
              'Iterator/cleanup assessment': ['Partial inventory: iterator cleanup not assessed; completed list preserved']}),
            ('native-nrpe-version', 'NRPE built-in daemon version advertisement', 'not_assessed',
             {'Protocol profile': ['NRPE wire version 4; no downgrade or retry'],
              'Result code': ['3'], 'Version assessment': ['Not assessed: unsupported built-in response; output discarded']}),
            ('native-snmp-sysdescr', 'snmp-sysdescr bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-snmp-interfaces', 'snmp-interfaces bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-snmp-processes', 'snmp-processes bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-snmp-software', 'snmp-win32-software bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-snmp-tcp', 'snmp-netstat bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-framework-ads', 'http-devframework bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-auth-scope', 'http-auth-finder bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-gitweb-projects', 'http-gitweb-projects-enum bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-selected-link-map', 'http-sitemap-generator bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-jsonp-wrapper', 'http-jsonp-detection bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-referrer-context', 'http-referer-checker bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-agent-context', 'http-useragent-tester bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-http-cakephp-release', 'http-cakephp-version bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-mqtt-system-version', 'mqtt-subscribe bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-bitcoin-rpc-info', 'bitcoinrpc-info bounded metadata', 'observed', {'Coverage': ['Synthetic bounded selected metadata; independent protocol fixtures validate execution']}),
            ('native-tls-dh-params', 'Selected TLS key exchange parameters', 'observed',
             {'Peer temporary key algorithm': ['DH'], 'Provider key bit length': ['2048'], 'Modulus SHA-256': ['ab' * 32]}),
            ('native-http-form-token-metadata', 'Static form CSRF field advertisements', 'observed',
             {'Form summaries': ['Form 1: declared method=POST; candidate hidden fields=1'], 'Scope and limits': ['1 closed form; no submission']}),
            ('native-jdwp-capabilities', 'JDWP VM capability advertisements', 'observed',
             {'Advertised supported capabilities': ['redefine-classes'], 'Uninterpreted trailing capability flags': ['11 flags; meanings unassessed']}),
            ('native-ndmp-filesystems', 'NDMPv4 filesystem capacity advertisements', 'observed',
             {'Supported capacity advertisements': ['{"index":1,"total-bytes":1099511627776}'], 'Scope and limits': ['one returned advertisement; no file access']}),
            ('native-smtp-port-context', 'Confirmed SMTP port context', 'observed',
             {'Selected TCP port': ['2525'], 'Port profile relation': ['Outside the limited SMTP/submission port profile']}),
            ('native-http-errors', 'Selected HTTP error response', 'observed',
             {'Response status': ['503'], 'Status class': ['Server/upstream handling'], 'Selected resource path': ['/selected']}),
            ('native-http-feed', 'Selected syndication feed advertisements', 'observed',
             {'Feed format advertisement': ['RSS 2.0'], 'Feed title advertisement': ['Public notices'], 'Direct entry element count': ['0']}),
            ('native-http-directory-listing', 'Selected directory index advertisements', 'observed',
             {'Advertised file segments': ['report.txt'], 'Scope and limits': ['one selected advertisement; no download']}),
            ('native-http-php-version', 'PHP release header advertisement', 'observed',
             {'Upstream release advertisement': ['8.3.12'], 'Header sources': ['x-powered-by'],
              'Request': ['HEAD /selected.php (query omitted)']}),
            ('native-vnc-unoffered-none', 'VNC unoffered authentication method acceptance', 'not_assessed',
             {'Enforcement assessment': ['Not assessed: unsupported current profile; no selector or desktop initialization sent']}),
            ('native-finger-users', 'Finger visible login-name advertisements', 'observed',
             {'Validated user-list row count': ['2'], 'Distinct advertised login-name count': ['1'],
              'Advertised login names': ['fixture-user'], 'Coverage': ['Returned rows are not a complete account/session inventory']}),
            ('native-ftp-system', 'FTP system and status', 'observed',
             {'SYST status': ['215'], 'SYST request outcomes': ['Reply 530', 'Reply 215'],
              'Remaining assessment': ['Not assessed: STAT truncated; SYST metadata preserved']}),
            ('native-ftp-anonymous-status', 'FTP anonymous control-session outcome', 'observed',
             {'Anonymous USER status': ['331'], 'Anonymous PASS status': ['230'],
              'Acceptance assessment': ['Anonymous control login accepted; data/file access unassessed'],
              'Cleanup': ['QUIT completed; no data session created']})
        ]:
            protocol_rows.append({'id': identifier, 'title': title, 'status': status, 'severity': 'info',
                                  'evidence': 'Synthetic persistence fixture; not a live target result',
                                  'recommendation': 'Confirm metadata and assessment scope separately',
                                  'details': fields})
        discovery_rows = [{'port': 3702, 'status': 'responded', 'protocol': 'WS-Discovery',
                           'evidence': 'Synthetic correlated directed discovery fixture',
                           'records': [{'kind': 'WS-Discovery 2005 device advertisement',
                                        'name': 'validated_match_count', 'value': '1'},
                                       {'kind': 'WS-Discovery 2009 generic advertisement',
                                        'name': 'profile_assessment',
                                        'value': 'Not assessed: unsupported response; earlier profile retained'}]}]
        for cve,relation in [(2126,'Below the historical first-fixed boundary; configuration unverified'),
                             (2127,'At or above historical boundary; current security unverified'),
                             (2128,'Not assessed: unsupported attributed version'),
                             (2129,'Not assessed: branch outside historical table; SIP inspection unverified')]:
            protocol_rows.append({'id': f'native-http-asa-cve2014-{cve}',
                                  'title': f'ASA historical CVE-2014-{cve} release relation',
                                  'status': 'observed' if cve < 2128 else 'not_assessed',
                                  'severity': 'info', 'evidence': 'Synthetic historical release metadata fixture',
                                  'recommendation': 'Validate trusted inventory and per-advisory configuration',
                                  'details': {'Release relation': [relation],
                                              'Applicability assessment': ['Not assessed: configuration and product identity unverified']}})
        discovery_rows.extend([
            {'port': 69, 'status': 'responded', 'protocol': 'TFTP-compatible error profile',
             'evidence': 'Synthetic filename-free error profile fixture',
             'records': [{'kind': 'TFTP', 'name': 'illegal_operation_status', 'value': 'Compatible ERROR/4 framing; no file operation'}]},
            {'port': 161, 'status': 'unknown', 'protocol': 'UDP',
             'evidence': 'Synthetic unanswered probe fixture', 'records': []}])
        fixture['tasks'][0]['assets'][0]['discovery'] = {'udp': discovery_rows}
        discovery_rows.append({'port': 4569, 'status': 'responded', 'protocol': 'IAX2',
                               'evidence': 'Synthetic correlated out-of-call POKE/PONG fixture',
                               'records': [{'kind': 'IAX2 peer connectivity',
                                            'name': 'version_policy_assessment',
                                            'value': 'Not assessed: no software version or effective call-policy proof'}]})
        discovery_rows.append({'port': 5353, 'status': 'responded', 'protocol': 'DNS-SD',
                               'evidence': 'Synthetic bounded directed legacy-unicast discovery fixture',
                               'records': [{'kind': 'DNS-SD advertisement', 'name': 'service_type',
                                            'value': '_http._tcp.local'},
                                           {'kind': 'DNS-SD advertisement', 'name': 'instance_assessment',
                                            'value': 'Not assessed: malformed response; type advertisement preserved'}]})
        for check in ['native-dns-brute','native-dns-ip6-arpa-scan','native-irc-botnet-channels',
                      'native-tftp-enum','native-ssl-known-key','native-smb-enum-shares','native-smb-ls']:
            protocol_rows.append({'id':check,'title':'Explicit bounded workflow persistence fixture',
                                  'status':'observed','severity':'info',
                                  'evidence':'Synthetic persistence fixture only; not a live assessment',
                                  'recommendation':'Review explicit scope',
                                  'details':{'Coverage':['Earlier validated replies retained; remaining scope unassessed']}})
        service['fingerprint']['certificate']={'sha256':'ab'*32,'sha1':'cd'*20,
                                                'public_key_sha256':'ef'*32}
        service['fingerprint']['protocol_checks'].extend(protocol_rows)
        request('POST', '/api/import', fixture)
        before = request('GET', '/api/export')
        imported = next(t for t in before['tasks'] if t['assets'])
        assert imported['assets'][0]['services'][0]['fingerprint']['protocol_checks'][0]['details'] == details
        assert imported['assets'][0]['services'][0]['fingerprint']['protocol_checks'][1:] == protocol_rows
        assert imported['assets'][0]['discovery']['udp'] == discovery_rows
        saved_cert=imported['assets'][0]['services'][0]['fingerprint']['certificate']
        assert saved_cert['sha1']=='cd'*20 and saved_cert['public_key_sha256']=='ef'*32
        saved_selector = {'task_id': imported['id'], 'host': imported['assets'][0]['host'],
                          'port': imported['assets'][0]['services'][0]['port'], 'transport': 'TCP'}
        saved_analysis = request('POST', '/api/native/saved-analysis', {'endpoints': [saved_selector]})
        assert saved_analysis['schema'] == 'cumo-saved-analysis-v1'
        assert saved_analysis['scope']['selected_latest'] == 1
        assert saved_analysis['reverse_index']['total_groups'] == 1
        assert saved_analysis['reverse_index']['groups'][0]['port'] == saved_selector['port']
        state_selector = {**saved_selector, 'port': 161, 'transport': 'UDP'}
        state_report = request('POST', '/api/native/saved-analysis',
                               {'endpoints': [saved_selector], 'state_endpoints': [state_selector]})
        assert state_report['scope']['state_requested'] == 1
        assert state_report['reverse_index']['total_groups'] == 1
        unknown_group = next(group for group in state_report['recorded_states']['groups']
                             if group['transport'] == 'UDP' and group['recorded_state'] == 'unknown')
        assert unknown_group['endpoints'][0]['selection'] == 1
        assert unknown_group['endpoints'][0]['port'] == 161
        assert state_report['recorded_states']['unmatched'] == 0
        assert state_report['clock_offsets']['id'] == 'native-saved-clock-offsets'
        request('POST', '/api/native/saved-analysis',
                {'endpoints': [saved_selector], 'state_endpoints': [saved_selector]}, success=False)

        missing = request('POST', '/api/native/saved-analysis',
                          {'endpoints': [{**saved_selector, 'port': 1, 'transport': 'UDP'}]})
        assert missing['scope']['unmatched'] == 1 and missing['scope']['selected_latest'] == 0
        request('POST', '/api/native/saved-analysis', {'endpoints': [saved_selector, saved_selector]}, success=False)
        error = request('POST', '/api/native/saved-analysis', {'endpoints': [], 'password': 'PRIVATE'}, success=False)
        assert 'PRIVATE' not in error
        assert request('GET', '/api/export') == before, 'saved analysis must not mutate the workspace'
        service['fingerprint']['protocol_checks'][0]['details'] = {'Oversized': ['x' * 513]}
        request('POST', '/api/import', fixture, success=False)
        assert request('GET', '/api/export') == before
        service['fingerprint']['protocol_checks'][0]['details'] = details
        discovery_rows[0]['records'][0]['value'] = 'x' * 1025
        request('POST', '/api/import', fixture, success=False)
        assert request('GET', '/api/export') == before
        discovery_rows[0]['records'][0]['value'] = '1'
        readiness = request('GET', '/api/scan/preflight')
        assert readiness['effective_mode'] in ('socket', 'pcap')
        catalog = request('GET', '/api/scan/check-catalog')
        assert catalog['execution'] == 'metadata-only'
        assert catalog['total'] == 619 and catalog['full_parity'] == 0
        assert catalog['native_complete'] + catalog['partial'] + catalog['pending'] == 619
        amqp = next(row for row in catalog['behaviors'] if row['id'] == 'amqp-info')
        assert amqp['coverage'] == 'implemented' and amqp['native_check_id'] == 'native-amqp-info'
        for behavior, check in [('mysql-info', 'native-mysql-info'), ('dns-nsid', 'native-dns-nsid'),
                                ('epmd-info', 'native-epmd-info'), ('http-date', 'native-http-date'),
                                ('http-auth', 'native-http-auth-schemes'),
                                ('coap-resources', 'native-coap-resources'), ('bacnet-info', 'native-bacnet-info'),
                                ('http-robots.txt', 'native-http-robots'), ('smtp-ntlm-info', 'native-smtp-ntlm-info'),
                                ('imap-ntlm-info', 'native-imap-ntlm-info'), ('pop3-ntlm-info', 'native-pop3-ntlm-info'),
                                ('pptp-version', 'native-pptp-version'), ('nat-pmp-info', 'native-nat-pmp-info'),
                                ('dict-info', 'native-dict-info'), ('rtsp-methods', 'native-rtsp-methods'),
                                ('sip-methods', 'native-sip-methods'), ('tls-alpn', 'native-tls-alpn'),
                                ('icap-info', 'native-icap-info'), ('http-generator', 'native-http-generator'),
                                ('murmur-version', 'native-murmur-version'), ('hddtemp-info', 'native-hddtemp-info'), ('knx-gateway-info', 'native-knx-gateway-info'), ('memcached-info', 'native-memcached-metadata'), ('rpcinfo', 'native-rpc-info'), ('x11-access', 'native-x11-access'), ('ntp-info', 'native-ntp-info'), ('ldap-rootdse', 'native-ldap-rootdse'), ('ssl-cert-intaddr', 'native-certificate-internal-addresses'), ('rdp-ntlm-info', 'native-rdp-ntlm-info'), ('quake3-info', 'native-quake3-info'), ('ajp-headers', 'native-ajp-headers'), ('ajp-methods', 'native-ajp-methods'), ('vnc-info', 'native-vnc-info'), ('gopher-ls', 'native-gopher-menu'), ('smb2-capabilities', 'native-smb2-capabilities'), ('smb2-security-mode', 'native-smb2-security-mode'), ('smb2-time', 'native-smb2-time'), ('http-bigip-cookie', 'native-http-bigip-cookie'), ('http-favicon', 'native-http-favicon'), ('http-apache-server-status', 'native-http-apache-status'), ('http-trace', 'native-http-trace'), ('http-internal-ip-disclosure', 'native-http-internal-address'), ('hadoop-namenode-info', 'native-hadoop-namenode-info'), ('hadoop-datanode-info', 'native-hadoop-datanode-info'), ('hadoop-secondary-namenode-info', 'native-hadoop-secondary-namenode-info'), ('hadoop-jobtracker-info', 'native-hadoop-jobtracker-info'), ('hadoop-tasktracker-info', 'native-hadoop-tasktracker-info'), ('hbase-master-info', 'native-hbase-master-info'), ('hbase-region-info', 'native-hbase-region-info'), ('cassandra-info', 'native-cassandra-info'), ('modbus-discover', 'native-modbus-device-info'), ('nbd-info', 'native-nbd-info'), ('ndmp-version', 'native-ndmp-version'), ('nntp-ntlm-info', 'native-nntp-ntlm-info'), ('fox-info', 'native-fox-info'), ('drda-info', 'native-drda-info'), ('nbstat', 'native-netbios-status'), ('nbns-interfaces', 'native-netbios-addresses'), ('hnap-info', 'native-hnap-info'), ('http-qnap-nas-info', 'native-http-qnap-info'), ('http-hp-ilo-info', 'native-http-ilo-info'), ('vmware-version', 'native-vmware-version'), ('gpsd-info', 'native-gpsd-info'), ('weblogic-t3-info', 'native-weblogic-t3-info'), ('uptime-agent-info', 'native-uptime-agent-info'), ('gkrellm-info', 'native-gkrellm-info'), ('openflow-info', 'native-openflow-info'), ('jdwp-version', 'native-jdwp-version'), ('quake1-info', 'native-quake1-info'), ('xmlrpc-methods', 'native-xmlrpc-methods'), ('https-redirect', 'native-https-redirect'), ('irc-info', 'native-irc-info'), ('dicom-ping', 'native-dicom-ping'), ('dns-recursion', 'native-dns-recursion'), ('http-apache-negotiation', 'native-http-content-negotiation'), ('ganglia-info', 'native-ganglia-info'), ('omron-info', 'native-fins-controller-info'), ('ipmi-version', 'native-ipmi-info'), ('afp-serverinfo', 'native-afp-server-info'), ('ssh-hostkey', 'native-ssh-hostkey'), ('rsa-vuln-roca', 'native-rsa-roca'), ('sstp-discover', 'native-sstp-discover'), ('ubiquiti-discovery', 'native-ubiquiti-discovery'), ('address-info', 'native-address-info'), ('voldemort-info', 'native-voldemort-info'), ('bjnp-discover', 'native-bjnp-identity'), ('oracle-tns-version', 'native-oracle-tns-version'), ('sshv1', 'native-sshv1'), ('sslv2', 'native-sslv2'), ('s7-info', 'native-s7-info'), ('cups-info', 'native-cups-info'), ('xmpp-info', 'native-xmpp-info'), ('bitcoin-info', 'native-bitcoin-info'), ('openlookup-info', 'native-openlookup-info'), ('http-mcmp', 'native-http-mcmp'), ('bitcoin-getaddr', 'native-bitcoin-getaddr'), ('rpcap-info', 'native-rpcap-info'), ('allseeingeye-info', 'native-ase-info'), ('upnp-info', 'native-upnp-info'), ('isns-info', 'native-isns-info'), ('wsdd-discover', 'native-wsdd-discover'), ('http-svn-info', 'native-http-svn-info'), ('ms-sql-ntlm-info', 'native-mssql-ntlm-info'), ('http-webdav-scan', 'native-http-webdav-info'), ('membase-http-info', 'native-couchbase-http-info'), ('http-cisco-anyconnect', 'native-http-vpn-init'), ('cups-queue-info', 'native-cups-job-states'), ('ip-https-discover', 'native-iphttps-discover'), ('giop-info', 'native-giop-naming-list'), ('iax2-version', 'native-iax2-poke'), ('dns-service-discovery', 'native-dnssd-info'), ('http-php-version', 'native-http-php-version'), ('realvnc-auth-bypass', 'native-vnc-unoffered-none'), ('http-vuln-cve2014-2126', 'native-http-asa-cve2014-2126'), ('http-vuln-cve2014-2127', 'native-http-asa-cve2014-2127'), ('http-vuln-cve2014-2128', 'native-http-asa-cve2014-2128'), ('http-vuln-cve2014-2129', 'native-http-asa-cve2014-2129'), ('finger', 'native-finger-users'), ('ftp-syst', 'native-ftp-system'), ('snmp-sysdescr', 'native-snmp-sysdescr'), ('snmp-interfaces', 'native-snmp-interfaces'), ('snmp-processes', 'native-snmp-processes'), ('snmp-win32-software', 'native-snmp-software'), ('snmp-netstat', 'native-snmp-tcp'), ('http-devframework', 'native-http-framework-ads'), ('http-auth-finder', 'native-http-auth-scope'), ('http-gitweb-projects-enum', 'native-http-gitweb-projects'), ('http-sitemap-generator', 'native-http-selected-link-map'), ('http-jsonp-detection', 'native-http-jsonp-wrapper'), ('http-referer-checker', 'native-http-referrer-context'), ('http-useragent-tester', 'native-http-agent-context'), ('http-cakephp-version', 'native-http-cakephp-release'), ('mqtt-subscribe', 'native-mqtt-system-version'), ('tftp-version', 'native-tftp-error-profile'), ('bitcoinrpc-info', 'native-bitcoin-rpc-info'), ('port-states', 'native-saved-port-states'), ('clock-skew', 'native-saved-clock-offsets'), ('ssl-dh-params', 'native-tls-dh-params'), ('http-csrf', 'native-http-form-token-metadata'), ('jdwp-info', 'native-jdwp-capabilities'), ('ndmp-fs-info', 'native-ndmp-filesystems'), ('smtp-strangeport', 'native-smtp-port-context'), ('http-errors', 'native-http-errors'), ('http-feed', 'native-http-feed'), ('http-ls', 'native-http-directory-listing'), ('reverse-index', 'native-saved-reverse-index'), ('duplicates', 'native-saved-duplicates'), ('unusual-port', 'native-saved-nondefault-ports'), ('creds-summary', 'native-saved-credential-summary')]:
            row = next(row for row in catalog['behaviors'] if row['id'] == behavior)
            assert row['coverage'] == 'implemented' and row['native_check_id'] == check
        assert len({row['id'] for row in catalog['behaviors']}) == 619
        completed_workset = {
            'cics-info', 'dicom-info', 'ftp-anon', 'http-backup-finder', 'http-cookie-flags',
            'http-cors', 'http-cross-domain-policy', 'http-enum', 'http-git', 'http-method-tamper',
            'http-methods', 'http-passwd', 'http-sap-netweaver-leak', 'http-security-headers',
            'http-title', 'http-trane-info', 'http-userdir-enum', 'ike-version', 'ipmi-cipher-zero',
            'iscsi-info', 'ms-sql-info', 'netbus-info', 'nfs-showmount', 'nrpe-enum',
            'rdp-enum-encryption', 'redis-info', 'rmi-dumpregistry', 'smb-os-discovery',
            'smb-protocols', 'smb2-vuln-uptime', 'ssl-cert', 'ssl-enum-ciphers',
            'targets-ipv6-eui64', 'targets-ipv6-map4to6', 'targets-ipv6-wordlist',
            'targets-traceroute', 'targets-xml', 'xdmcp-discover',
        }
        assert len(completed_workset) == 38
        assert catalog['native_complete'] >= 314 and catalog['partial'] == 0
        assert catalog['offline_complete'] == 7
        assert catalog['target_preparation_complete'] == 5 and catalog['offline_export_complete'] == 2
        offline_modes = {'targets-xml': 'xml', 'targets-traceroute': 'observed_path',
                         'targets-ipv6-eui64': 'ipv6_eui64', 'targets-ipv6-map4to6': 'ipv4_in_ipv6',
                         'targets-ipv6-wordlist': 'ipv6_suffixes'}
        workset_rows = [row for row in catalog['behaviors'] if row['id'] in completed_workset]
        assert len(workset_rows) == 38
        protocol_ids = set()
        for row in workset_rows:
            assert row['coverage'] == 'implemented' and row['adapter'] and row['limits']
            if row['id'] in offline_modes:
                assert row['workflow_kind'] == 'target_preparation'
                assert row['entrypoint'] == 'POST /api/native/prepare-targets'
                assert row['preparation_mode'] == offline_modes[row['id']]
                assert row['native_check_id'] == ''  # No invented protocol row for an offline API.
            else:
                assert row['native_check_id'].startswith('native-')
                assert row['native_check_id'] not in protocol_ids
                protocol_ids.add(row['native_check_id'])
        assert len(protocol_ids) == 33
        pending_batch = {
            'pcworx-info': 'native-pcworx-info',
            'citrix-enum-apps': 'native-citrix-enum-apps',
            'citrix-enum-servers': 'native-citrix-enum-servers',
            'teamspeak2-version': 'native-teamspeak2-version',
            'http-frontpage-login': 'native-http-frontpage-login',
            'http-vmware-path-vuln': 'native-http-vmware-path-vuln',
            'http-vuln-cve2010-0738': 'native-http-vuln-cve2010-0738',
            'vnc-title': 'native-vnc-title',
            'netbus-auth-bypass': 'native-netbus-anonymous-access',
        }
        pending_batch.update({'dns-brute':'native-dns-brute','dns-ip6-arpa-scan':'native-dns-ip6-arpa-scan',
                              'irc-botnet-channels':'native-irc-botnet-channels','tftp-enum':'native-tftp-enum',
                              'ssl-known-key':'native-ssl-known-key','smb-enum-shares':'native-smb-enum-shares',
                              'smb-ls':'native-smb-ls'})
        pending_batch.update({'smb-enum-sessions':'native-smb-enum-sessions',
                              'smb-enum-domains':'native-smb-enum-domains',
                              'smb-enum-users':'native-smb-enum-users','smb-enum-groups':'native-smb-enum-groups',
                              'omp2-enum-targets':'native-omp2-enum-targets'})
        pending_batch.update({'smb-enum-services':'native-smb-enum-services',
                              'profinet-cm-lookup':'native-profinet-cm-lookup',
                              'http-vuln-cve2010-2861':'native-http-coldfusion-traversal',
                              'http-vuln-cve2017-8917':'native-http-joomla-fields-sqli'})
        pending_batch.update({'ntp-monlist':'native-ntp-monlist',
                              'sip-enum-users':'native-sip-enum-users',
                              'krb5-enum-users':'native-krb5-enum-users'})
        pending_batch.update({'smb-enum-processes':'native-smb-enum-processes',
                              'smb-system-info':'native-smb-system-info',
                              'http-vuln-cve2011-3192':'native-http-apache-range-filter',
                              'http-vuln-cve2015-1635':'native-http-httpsys-range'})
        pending_batch.update({
            'broadcast-dhcp-discover': 'native-broadcast-dhcp-discover',
            'broadcast-rip-discover': 'native-broadcast-rip-discover',
            'broadcast-upnp-info': 'native-broadcast-upnp-info',
            'targets-ipv6-multicast-echo': 'native-targets-ipv6-multicast-echo',
            'db2-das-info': 'native-db2-das-info',
            'smb-mbenum': 'native-smb-mbenum',
            'ipidseq': 'native-ipidseq',
        })
        pending_batch.update({
            'http-iis-webdav-vuln': 'native-http-iis-webdav-vuln',
            'sslv2-drown': 'native-sslv2-drown',
            'stuxnet-detect': 'native-stuxnet-detect',
            'mysql-vuln-cve2012-2122': 'native-mysql-cve2012-2122',
            'smtp-vuln-cve2011-1720': 'native-smtp-cve2011-1720',
            'smtp-vuln-cve2011-1764': 'native-smtp-cve2011-1764',
            'sniffer-detect': 'native-sniffer-detect',
            'oracle-enum-users': 'native-oracle-enum-users',
        })
        pending_batch.update({
            'domino-enum-users': 'native-domino-enum-users',
            'ipv6-multicast-mld-list': 'native-ipv6-multicast-mld-list',
            'targets-ipv6-multicast-invalid-dst': 'native-targets-ipv6-multicast-invalid-dst',
            'targets-ipv6-multicast-mld': 'native-targets-ipv6-multicast-mld',
            'targets-ipv6-multicast-slaac': 'native-targets-ipv6-multicast-slaac',
            'targets-sniffer': 'native-targets-sniffer',
        })
        pending_batch.update({
            'metasploit-info': 'native-metasploit-info',
            'url-snarf': 'native-url-snarf',
            'firewall-bypass': 'native-firewall-bypass',
        })
        pending_batch.update({
            'http-put': 'native-http-put',
            'pjl-ready-message': 'native-pjl-ready-message',
            'http-vuln-cve2017-1001000': 'native-http-wp-rest-date',
        })
        pending_batch.update({
            'http-vuln-cve2017-5638': 'native-http-struts-content-type',
            'http-vuln-cve2015-1427': 'native-http-elasticsearch-version',
            'smb-vuln-cve-2017-7494': 'native-smb-sambacry-pipe',
        })
        pending_batch.update({
            'mysql-dump-hashes': 'native-mysql-dump-hashes',
            'ms-sql-dump-hashes': 'native-mssql-dump-hashes',
            'ldap-novell-getpass': 'native-ldap-novell-getpass',
            'snmp-hh3c-logins': 'native-snmp-hh3c-logins',
            'snmp-ios-config': 'native-snmp-ios-config',
            'http-domino-enum-passwords': 'native-http-domino-enum-passwords',
        })
        pending_batch.update({
            'informix-tables': 'native-informix-tables',
            'informix-query': 'native-informix-query',
            'smb-vuln-ms10-061': 'native-smb-ms10-061',
            'rmi-vuln-classloader': 'native-rmi-classloader',
            'mikrotik-routeros-username-brute': 'native-mikrotik-user-brute',
            'tso-brute': 'native-tso-brute',
        })
        pending_batch.update({
            'http-slowloris-check': 'native-http-slowloris-check',
            'rdp-vuln-ms12-020': 'native-rdp-ms12-020',
            'ftp-libopie': 'native-ftp-libopie',
            'ftp-vuln-cve2010-4221': 'native-ftp-cve2010-4221',
            'samba-vuln-cve-2012-1182': 'native-samba-cve-2012-1182',
            'smb-psexec': 'native-smb-psexec',
            'ssh-run': 'native-ssh-run',
            'ms-sql-xp-cmdshell': 'native-mssql-xp-cmdshell',
            'mmouse-exec': 'native-mmouse-exec',
            'domcon-cmd': 'native-domcon-cmd',
            'smb-vuln-webexec': 'native-smb-webexec',
            'dns-update': 'native-dns-update',
            'http-rfi-spider': 'native-http-rfi-spider',
            'http-sql-injection': 'native-http-sql-injection',
            'dicom-cmove': 'native-dicom-cmove',
            'dicom-get': 'native-dicom-get',
            'dicom-store-inject': 'native-dicom-store-inject',
            'smb-print-text': 'native-smb-print-text',
            'puppet-naivesigning': 'native-puppet-naivesigning',
            'sip-call-spoof': 'native-sip-call-spoof',
        })
        assert catalog['native_complete'] >= 460
        for behavior, check in pending_batch.items():
            entry = next(row for row in catalog['behaviors'] if row['id'] == behavior)
            assert entry['coverage'] == 'implemented' and entry['native_check_id'] == check
        for selected, transport in [('netbus_anonymous_check', 'tcp'),
                                    ('teamspeak2_guest_inventory', 'udp'),
                                    ('smb_service_inventory', 'tcp'),
                                    ('smb_registry_inventory', 'tcp'),
                                    ('profinet_cm_lookup', 'udp'),
                                    ('http_readonly_vulnerability_checks', 'tcp'),
                                    ('http_put_probe', 'tcp'),
                                    ('http_mutation_checks', 'tcp'),
                                    ('secret_extraction', 'tcp'),
                                    ('disruption_checks', 'tcp'),
                                    ('intrusive_mutation', 'tcp'),
                                    ('brute_force', 'tcp'),
                                    ('local_broadcast_discovery', 'tcp')]:
            advanced = {selected: True, transport: True, 'extended_checks': True}
            if selected == 'profinet_cm_lookup':
                advanced['udp_ports'] = '34964'
            if selected == 'http_put_probe':
                advanced['http_put_path'] = '/cumo_put_probe.txt'
            if selected == 'local_broadcast_discovery':
                # Flag only needs extended_checks; TCP transport satisfies validate allow-list.
                pass
            scope = {'name': 'Explicit session diagnostic preview', 'targets': '2001:db8::1',
                     'ports': '12345', 'nuclei': False, 'advanced': advanced}
            preview = request('POST', '/api/scan/preview', scope)
            assert preview['queued'] is False and preview['resolved'] is False
            advanced['extended_checks'] = False
            assert request('POST', '/api/scan/preview', scope, success=False)
        exec_ok = {'name': 'Execution checks preview', 'targets': '2001:db8::1', 'ports': '22',
                   'nuclei': False,
                   'advanced': {'tcp': True, 'extended_checks': True, 'execution_checks': True,
                                'execution_command': 'whoami'}}
        assert request('POST', '/api/scan/preview', exec_ok)['queued'] is False
        assert request('POST', '/api/scan/preview',
                       {**exec_ok, 'advanced': {**exec_ok['advanced'], 'execution_command': ''}},
                       success=False)
        assert request('GET', '/api/export') == before
        export_row=next(row for row in catalog['behaviors'] if row['id']=='ip-geolocation-map-kml')
        assert export_row['coverage']=='implemented' and export_row['workflow_kind']=='offline_export'
        assert export_row['entrypoint']=='POST /api/native/geolocation-kml' and export_row['native_check_id']==''
        stats_row=next(row for row in catalog['behaviors'] if row['id']=='smb-server-stats')
        assert stats_row['coverage']=='implemented' and stats_row['native_check_id']=='native-smb-server-stats'
        ticket_row=next(row for row in catalog['behaviors'] if row['id']=='tls-ticketbleed')
        assert ticket_row['coverage']=='implemented' and ticket_row['native_check_id']=='native-tls-ticketbleed'
        unit_row=next(row for row in catalog['behaviors'] if row['id']=='unittest')
        assert unit_row['coverage']=='implemented' and unit_row['workflow_kind']=='offline_export'
        assert unit_row['entrypoint']=='POST /api/native/unittest-selfcheck' and unit_row['native_check_id']==''
        location=request('POST','/api/native/geolocation-kml',{'values':'192.0.2.5,41,29,Office & lab'})
        assert location['points']==1 and location['network_requests']==0 and location['task_created'] is False
        assert '<coordinates>29,41,0</coordinates>' in location['kml'] and 'Office &amp; lab' in location['kml']
        assert request('POST','/api/native/geolocation-kml',{'values':'192.0.2.5,NaN,0'},success=False)
        selfcheck=request('POST','/api/native/unittest-selfcheck',{})
        assert selfcheck['status']=='passed' and selfcheck['failed']==0 and selfcheck['network_requests']==0
        assert selfcheck['task_created'] is False and selfcheck['result_rows']==0
        for flag in ['smb_server_inventory','smb_account_inventory','smb_service_inventory','smb_registry_inventory','omp_target_inventory','metasploit_info_inventory']:
            scope={'name':'New native inventory readiness','targets':'192.0.2.10','ports':'445,9390,55553','nuclei':False,
                   'audit':{'enabled':True},'advanced':{'tcp':True,'extended_checks':True,flag:True}}
            preview=request('POST','/api/scan/preview',scope)
            assert preview['credentials_verified'] is False and preview['queued'] is False
            assert request('POST','/api/tasks',scope,success=False)
        assert request('GET','/api/export')==before
        printer_scope = {'name': 'Printer exclusion preview', 'targets': '2001:db8::1', 'nuclei': False,
                         'advanced': {'tcp': False, 'udp': True, 'udp_ports': '177,8611,8612',
                                      'host_liveness': False, 'extended_checks': True,
                                      'exclude_printers': True}}
        assert request('POST', '/api/scan/preview', printer_scope)['progress_units'] == 1
        printer_scope['advanced']['exclude_printers'] = False
        assert request('POST', '/api/scan/preview', printer_scope)['progress_units'] == 3
        printer_scope['advanced'].update(exclude_printers=True, udp_ports='8611,8612')
        assert 'excluded by printer policy' in request('POST', '/api/scan/preview', printer_scope, success=False)
        assert request('GET', '/api/export') == before
        options = {'trace_route': True, 'trace_port': 33434, 'trace_hops': 4, 'coap_resource': '/inventory?public=1',
                   'local_neighbor': True, 'extended_checks': True,
                   'http_readonly_vulnerability_checks': True, 'http_put_probe': True,
                   'http_put_path': '/cumo_put_probe.txt', 'http_mutation_checks': True,
                   'profinet_cm_lookup': True, 'pjl_ready_message': 'probe',
                   'ntp_monitor_inventory': True, 'sip_user_candidates':['operator','support'],
                   'kerberos_realm':'LAB.EXAMPLE','kerberos_user_candidates':['operator'],
                   'oracle_sid':'ORCL','oracle_user_candidates':['scott'],
                   'domino_user_candidates':['Patrik Karlsson'],
                   'dns_zone':'example.test','dns_candidates':['www','mail.dev'],
                   'dns_ipv6_scope':'2001:db8::10/124','irc_guest_inventory':True,
                   'irc_channels':['#ops'],'udp':True,'udp_ports':'69,123,5060,34964',
                   'tftp_filenames':['public.txt'],'tftp_transfer_ports':[50000],
                   'known_tls_fingerprints':['spki-sha256:'+'ab'*32]}
        body = {'name': 'Native options fixture', 'targets': '2001:db8::1',
                'ports': '443', 'nuclei': False, 'advanced': options}
        preview = request('POST', '/api/scan/preview', body)
        assert preview['preflight']['effective_mode'] == 'socket'
        assert preview['targets'] == 1 and preview['retry_limit'] == 1
        assert preview['queued'] is False and preview['resolved'] is False
        assert request('GET', '/api/export') == before
        invalid = {**body, 'advanced': {**options, 'trace_hops': 33}}
        assert request('POST', '/api/scan/preview', invalid, success=False)
        invalid = {**body, 'advanced': {**options, 'coap_resource': 'coap://198.51.100.99/resource'}}
        assert request('POST', '/api/scan/preview', invalid, success=False)
        assert request('GET', '/api/export') == before
        for changes in [
                {'sip_user_candidates':['operator','operator']},
                {'sip_user_candidates':['bad\r\nVia']},
                {'kerberos_realm':''}, {'kerberos_realm':'LAB..EXAMPLE'},
                {'kerberos_user_candidates':[]}, {'kerberos_user_candidates':['operator']*9},
                {'oracle_sid':''}, {'oracle_sid':'bad sid'},
                {'oracle_user_candidates':['scott']*9},
                {'domino_user_candidates':['Patrik Karlsson']*9},
                {'domino_user_candidates':['bad\x01name']},
                {'http_put_path':''}, {'http_put_path':'../escape'},
                {'http_put_probe':False},
                {'pjl_ready_message':'bad"quote'},
                {'udp':False}, {'tcp':False}, {'extended_checks':False}]:
            invalid = {**body, 'advanced': {**options, **changes}}
            assert request('POST','/api/scan/preview',invalid,success=False)
        assert request('GET','/api/export')==before
        smb={'name':'Signed SMB readiness','targets':'192.0.2.10','ports':'445','nuclei':False,
             'audit':{'enabled':True},'advanced':{'tcp':True,'extended_checks':True,'smb_inventory':True,
                                                'smb_share':'Public','smb_directory':'reports'}}
        assert request('POST','/api/scan/preview',smb)['credentials_verified'] is False
        assert 'exactly one supplied' in request('POST','/api/tasks',smb,success=False)
        assert request('GET','/api/export')==before
        service_scope = {'name': 'SCMR explicit credential scope', 'targets': '192.0.2.10',
                         'ports': '445', 'nuclei': False,
                         'advanced': {'tcp': True, 'extended_checks': True,
                                      'smb_service_inventory': True},
                         'audit': {'enabled': True, 'factory_defaults': True,
                                   'dictionary_source': 'custom',
                                   'usernames': ['fixture-user'], 'passwords': ['']}}
        assert 'disable factory defaults' in request('POST', '/api/tasks', service_scope, success=False)
        service_scope['audit']['factory_defaults'] = False
        service_scope['audit']['usernames'].append('second-fixture-user')
        assert 'exactly one supplied' in request('POST', '/api/tasks', service_scope, success=False)
        assert request('GET', '/api/export') == before
        service_scope['audit']['usernames'].pop()
        configured = request('POST', '/api/tasks', service_scope)
        configured_saved = next(t for t in request('GET', '/api/export')['tasks']
                                if t['id'] == configured['id'])
        assert configured_saved['advanced']['smb_service_inventory'] is True
        assert configured_saved['audit']['factory_defaults'] is False
        assert 'passwords' not in configured_saved['audit']
        task = request('POST', '/api/tasks', body)
        exported = request('GET', '/api/export')
        saved = next(t for t in exported['tasks'] if t['id'] == task['id'])
        assert saved['status'] == 'queued' and not saved['assets']
        for name, value in options.items():
            assert saved['advanced'][name] == value
    finally:
        process.stdin.close()
        process.wait(timeout=10)
        assert process.returncode == 0, process.stderr.read()
    restarted = subprocess.run([str(binary), '--data-dir', directory, '--stdio'],
                               input=json.dumps({'method': 'GET', 'path': '/api/export'}) + '\n',
                               text=True, capture_output=True, check=True, timeout=15)
    result = json.loads(restarted.stdout)
    assert result['ok']
    assert next(t for t in result['result']['tasks'] if t['id'] == task['id'])['advanced']['trace_hops'] == 4
    assert next(t for t in result['result']['tasks'] if t['id'] == task['id'])['advanced']['coap_resource'] == '/inventory?public=1'
    persisted = next(t for t in result['result']['tasks'] if t['id'] == task['id'])
    assert persisted['advanced']['http_readonly_vulnerability_checks'] is True
    assert persisted['advanced']['http_put_probe'] is True
    assert persisted['advanced']['http_put_path'] == '/cumo_put_probe.txt'
    assert persisted['advanced']['http_mutation_checks'] is True
    assert persisted['advanced']['pjl_ready_message'] == 'probe'
    assert persisted['advanced']['profinet_cm_lookup'] is True
    assert persisted['advanced']['ntp_monitor_inventory'] is True
    assert persisted['advanced']['sip_user_candidates'] == ['operator','support']
    assert persisted['advanced']['kerberos_realm'] == 'LAB.EXAMPLE'
    assert persisted['advanced']['kerberos_user_candidates'] == ['operator']
    assert persisted['advanced']['oracle_sid'] == 'ORCL'
    assert persisted['advanced']['oracle_user_candidates'] == ['scott']
    assert persisted['advanced']['domino_user_candidates'] == ['Patrik Karlsson']
    persisted_service = next(t for t in result['result']['tasks'] if t['id'] == configured['id'])
    assert persisted_service['advanced']['smb_service_inventory'] is True
    assert persisted_service['audit']['factory_defaults'] is False
    reloaded = next(t for t in result['result']['tasks'] if t['assets'])
    assert reloaded['assets'][0]['services'][0]['fingerprint']['protocol_checks'][0]['details'] == details
    assert reloaded['assets'][0]['services'][0]['fingerprint']['protocol_checks'][1:] == protocol_rows
    assert reloaded['assets'][0]['discovery']['udp'] == discovery_rows
print('Native release smoke passed: structured evidence import/reload and invalid-detail rejection, coverage catalog, read-only preview, IPv6 fallback, hop validation and queued options. No scan workers started.')
