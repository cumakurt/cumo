#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the existing native assessment checks as one reproducible local batch."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCAL_TLS_TESTS = (
    'native_omp_targets::tests::real_tls_same_session_authentication_gate_inventory_and_secret_redaction',
    'native_cipher_inventory::tests::real_tls_fixture_enumerates_exact_ciphers_and_exhausts_selected_candidate_universe',
    'tls::certificate_details::tests::real_certificate_has_serial_public_key_signature_and_every_extension',
    'native_management_real_tests::openssl_npn_advertisements_complete_transport_without_application_data',
    'native_management_real_tests::tds_wrapped_real_tls_preserves_fresh_identity_metadata_and_certificate_verification',
    'native_mqtt::tests::real_mqtt_tls_preserves_secure_transport_and_closes_the_ephemeral_subscription',
    'native_tls_params::tests::real_tls_peer_parameters_distinguish_dhe_ecdhe_and_tls13_without_application_requests',
    'native_ftp::tests::ftp_anonymous_system_fallback_uses_real_explicit_and_implicit_tls_without_data_operations',
    'native_iphttps::tests::iphttps_real_tls_uses_fixed_fallback_or_exact_scope_and_sends_no_ipv6_or_proxy_data',
    'native_vpn_init::tests::vpn_init_real_tls_keeps_selected_scope_and_stops_before_auth_reply_or_connect',
    'native_xmpp::tests::xmpp_starttls_restarts_the_stream_on_the_original_socket_without_authentication',
    'native_sstp::tests::sstp_real_https_stage_uses_fresh_ids_and_never_sends_tunnel_or_authentication_data',
    'native_https_redirect::tests::same_port_redirect_verifies_real_pinned_tls_without_following_location',
    'native_alpn::tests::alpn_enumeration_decodes_real_tls12_and_tls13_without_sending_application_data',
    'native_certificate::tests::observed_peer_certificate_populates_analysis_without_additional_handshake_or_application_data',
    'native_coap::tests::coaps_resource_discovery_uses_a_real_pinned_dtls_handshake',
    'native_discovery_tests::tls_profiles_negotiate_only_the_requested_version',
    'native_discovery_tests::starttls_and_tls_service_identification_use_real_handshakes',
    'native_memcached::tests::memcached_tls_block_reads_preserve_separate_record_boundaries_without_authentication',
    'native_nntp::tests::nntp_real_starttls_refreshes_capabilities_and_stops_before_authentication',
    'native_rdp::tests::rdp_target_metadata_uses_real_tls_on_the_original_x224_connection_and_stops_before_type3',
    'tls::trust_tests::tls_unexpected_transport_eof_is_an_error_instead_of_a_clean_message_boundary',
    'tls::trust_tests::assessment_ca_verifies_dns_and_ip_without_changing_system_trust',
)
LOCAL_DESKTOP_TESTS = (
    'remote_desktop::rdp::tests::real_private_xrdp_logon_pixels_are_captured_without_credentials_or_input',
    'remote_desktop::rdp::tests::real_private_xvfb_display_artifacts_are_removed_after_success_cancellation_and_failure',
    'remote_desktop::rdp::tests::real_private_vnc_framebuffer_pixels_come_from_the_system_server',
)
LOCAL_RMI_TESTS = (
    'native_rmi::tests::real_java_registry_returns_names_without_any_object_lookup_or_deserialization',
    'native_jdwp::tests::real_java_debug_endpoint_returns_capabilities_without_application_inspection',
)
LOCAL_SMB_TESTS = (
    'native_smb_services::tests::private_signed_samba_service_inventory',
    'native_smb_accounts::tests::private_signed_samba_account_inventory',
    'native_smb_server::service_fixture::private_signed_samba_server_inventory',
    'native_smb_inventory::service_fixture::private_signed_samba_share_and_directory_inventory',
    'native_smb::real_tests::real_private_samba_validates_smb_matrix_and_legacy_os_over_direct_and_netbios_transports',
    'native_smb_ntlm::tests::real_samba_yields_type2_names_on_the_negotiated_socket_without_credentials_or_tree_requests',
)
LOCAL_SSH_TESTS = (
    'native_ssh_hostkey::tests::ssh_hostkey_matches_real_daemon_fingerprint_and_stops_before_user_authentication',
    'native_ssh_userauth::tests::wrong_host_key_pin_stops_before_any_user_authentication_message',
    'native_ssh_userauth::tests::real_ssh_daemon_returns_fresh_methods_and_unsigned_public_key_decline_without_signed_login',
)
LOCAL_WEBDAV_TESTS = (
    'native_webdav::real_tests::real_apache_dav_lists_only_selected_metadata_without_get_or_mutation',
)
LOCAL_IPP_TESTS = (
    'native_ipp_jobs::real_tests::real_cups_scheduler_returns_job_state_metadata_without_print_or_document_operations',
)

LOCAL_AUTOINDEX_TESTS = (
    'fingerprint::observe::directory_real_tests::real_autoindex_uses_one_selected_get_and_never_fetches_advertised_files',
)

LOCAL_SNMP_TESTS = (
    'native_management_real_tests::actual_snmp_agent_reuses_fresh_audit_socket_and_retains_typed_partial_views',
)
LOCAL_MQTT_TESTS = (
    'native_management_real_tests::actual_mqtt_broker_exposes_only_fixed_system_version_and_acknowledges_cleanup',
)


LOCAL_MYSQL_TESTS = (
    'native_management_real_tests::actual_mysql_session_collects_five_fixed_metadata_queries_after_fresh_authentication',
)

def run_command(command, *, cwd, output, timeout, env=None):
    """Own the whole stage process group so interruption cannot orphan a build."""
    process = subprocess.Popen(command, cwd=cwd, env=env, stdout=output,
                               stderr=subprocess.STDOUT, start_new_session=os.name == 'posix')
    try:
        return process.wait(timeout=timeout)
    except BaseException:
        try:
            if os.name == 'posix':
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
        finally:
            # The leader may exit while a compiler or fixture still ignores TERM.
            try:
                if os.name == 'posix':
                    os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        raise


def interrupted(_signal, _frame):
    raise KeyboardInterrupt


def main():
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--desktop', action='store_true', help='Include private real RDP/VNC captures; requires xrdp, FreeRDP, Xvfb, Xtightvnc and X11 tools')
    parser.add_argument('--tls', action='store_true', help='Include only the explicit local TLS/DTLS fixture tests; requires OpenSSL and Python')
    parser.add_argument('--ssh', action='store_true', help='Include the explicit local SSH daemon fixture; requires sshd and ssh-keygen')
    parser.add_argument('--rmi', action='store_true', help='Include the explicit local JRMP/JDWP fixtures; requires Java source launcher')
    parser.add_argument('--smb', action='store_true', help='Include the explicit local Samba fixture; requires Linux procfs and smbd')
    parser.add_argument('--webdav', action='store_true', help='Include the explicit non-root Linux Apache DAV fixture; requires Apache and DAV modules')
    parser.add_argument('--ipp', action='store_true', help='Include the explicit non-root Linux CUPS fixture; uses only temporary scheduler state')
    parser.add_argument('--saved-analysis-browser', action='store_true', help='Include the fully mocked saved-analysis browser fixture; requires local Playwright and Chromium')
    parser.add_argument('--autoindex', action='store_true', help='Include the isolated single-process HTTP autoindex fixture; requires local /usr/sbin/nginx')
    parser.add_argument('--snmp', action='store_true', help='Include isolated local Linux SNMP agent fixture; requires /usr/sbin/snmpd')
    parser.add_argument('--mysql', action='store_true', help='Include an isolated private MariaDB server fixture; requires mariadbd, mariadb-install-db and mysql')
    parser.add_argument('--mqtt', action='store_true', help='Include isolated local MQTT broker fixture; requires /usr/sbin/mosquitto')
    parser.add_argument('--no-release', action='store_true', help='Skip the release build and release API smoke test')
    parser.add_argument('--target-dir', type=Path, help='Cargo release target directory (uses the ordinary Cargo target directory when omitted)')
    parser.add_argument('--logs', type=Path, default=ROOT / 'target/native-validation', help='Directory for per-stage validation logs')
    args = parser.parse_args()
    args.logs = args.logs.resolve()
    args.logs.mkdir(parents=True, exist_ok=True)

    def stage(name, command, timeout=300, env=None):
        log = args.logs / f'{name}.log'
        print(f'Running {name}', flush=True)
        try:
            with log.open('w', encoding='utf-8') as output:
                returncode = run_command(command, cwd=ROOT, env=env, output=output,
                                         timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SystemExit(f'{name} could not complete: {error}. Log: {log}') from error
        text = log.read_text(encoding='utf-8', errors='replace')
        if returncode:
            print(text, file=sys.stderr)
            raise SystemExit(f'{name} failed ({returncode}). Log: {log}')
        summary = next((line for line in reversed(text.splitlines()) if 'test result:' in line), None)
        print(f'Passed {name}' + (f': {summary}' if summary else ''), flush=True)
        return text

    stage('format', ['cargo', 'fmt', '--check'])
    stage('runner-contract', [sys.executable, 'tests/native_validation_runner_test.py'], timeout=30)
    stage('work-plan-contract', [sys.executable, 'tests/native_work_plan_test.py'], timeout=30)
    stage('rust-tests', ['cargo', 'test', '--offline', '--locked', '--bin', 'cumo'])
    stage('clippy', ['cargo', 'clippy', '--offline', '--locked', '--all-targets', '--', '-D', 'warnings'])
    for contract in ('ui', 'analysis', 'ad_analysis', 'surface'):
        stage(f'{contract}-contract', ['node', f'tests/{contract}_contract.cjs'], timeout=60)
    if args.saved_analysis_browser:
        stage('saved-analysis-browser', ['node', 'tests/native_saved_analysis_browser.cjs'], timeout=120)
        stage('evidence-browser', ['node', 'tests/evidence_browser.cjs'], timeout=120)
        stage('target-planner-browser', ['node', 'tests/native_target_planner_browser.cjs'], timeout=120)
        stage('geolocation-browser', ['node', 'tests/native_geo_export_browser.cjs'], timeout=120)
        stage('inventory-options-browser', ['node', 'tests/native_inventory_options_browser.cjs'], timeout=120)
    if args.desktop or args.tls or args.ssh or args.rmi or args.smb or args.webdav or args.ipp or args.autoindex or args.snmp or args.mqtt or args.mysql:
        build = stage('local-test-build', ['cargo', 'test', '--offline', '--locked', '--bin', 'cumo', '--no-run', '--message-format=json'])
        executables = set()
        for line in build.splitlines():
            try:
                artifact = json.loads(line)
            except json.JSONDecodeError:
                continue
            if artifact.get('reason') == 'compiler-artifact' and artifact.get('target', {}).get('name') == 'cumo' and artifact.get('profile', {}).get('test') and artifact.get('executable'):
                executables.add(artifact['executable'])
        if len(executables) != 1:
            raise SystemExit('Could not identify one compiled local test executable')
        selected_tests = (LOCAL_DESKTOP_TESTS if args.desktop else ()) + (LOCAL_TLS_TESTS if args.tls else ()) + (LOCAL_SSH_TESTS if args.ssh else ()) + (LOCAL_RMI_TESTS if args.rmi else ()) + (LOCAL_SMB_TESTS if args.smb else ()) + (LOCAL_WEBDAV_TESTS if args.webdav else ()) + (LOCAL_IPP_TESTS if args.ipp else ()) + (LOCAL_AUTOINDEX_TESTS if args.autoindex else ()) + (LOCAL_SNMP_TESTS if args.snmp else ()) + (LOCAL_MQTT_TESTS if args.mqtt else ()) + (LOCAL_MYSQL_TESTS if args.mysql else ())
        # Foreground daemons reserve ephemeral ports before launch. Serialize
        # this one combined fixture batch to avoid port handoff and startup/CPU
        # races; ordinary Rust tests remain parallel.
        tests = stage('local-handshakes' if args.ssh or args.rmi or args.smb or args.webdav or args.ipp or args.autoindex or args.snmp or args.mqtt or args.mysql else 'local-tls', [next(iter(executables)), '--ignored', '--exact', '--test-threads=1', *selected_tests], timeout=120)
        if not re.search(rf'test result: ok\. {len(selected_tests)} passed; 0 failed;', tests):
            raise SystemExit('The complete explicit local handshake fixture set did not execute')
    if not args.no_release:
        command = ['cargo', 'build', '--offline', '--locked', '--release', '--bin', 'cumo']
        if args.target_dir:
            command.extend(['--target-dir', str(args.target_dir.resolve())])
        stage('release-build', command, timeout=1800)
        target = args.target_dir or Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target'))
        binary = (target / 'release' / ('cumo.exe' if os.name == 'nt' else 'cumo')).resolve()
        stage('release-api', [sys.executable, 'tests/native_discovery_cli_smoke.py'],
              timeout=60, env={**os.environ, 'CUMO_TEST_BINARY': str(binary)})
        if args.saved_analysis_browser:
            stage('operations-browser', ['node', 'tests/operations_browser.cjs'], timeout=120,
                  env={**os.environ, 'CUMO_TEST_BINARY': str(binary)})
    print(f'Native validation batch passed. Stage logs: {args.logs}', flush=True)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130)
