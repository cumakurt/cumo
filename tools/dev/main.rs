// SPDX-License-Identifier: AGPL-3.0-only
#![recursion_limit = "256"]
//! Offline development commands and private fixtures for Cumo.
mod arp_lab;
mod bench_state;
mod catalog;
mod generate;
mod installer;
mod nuclei_smoke;
mod ordered;
mod process;
mod session_smoke;
mod smb_kdc;
mod smb_peer;
mod smoke;
mod tds_peer;
mod tls_peer;
mod util;
mod validate;
mod web_smoke;
mod work_plan;
use std::path::Path;
fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "help".into());
    let args = args.collect::<Vec<_>>();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    match command.as_str() {
        "bench-state" => bench_state::run(&args),
        "process-contract" => process::contract(),
        "fixture-arp" => arp_lab::run(&args),
        "nuclei-smoke" => nuclei_smoke::run(&args),
        "installer-test" => installer::run(root),
        "installer-fixture" => installer::mock(&args),
        "validate-scanners" if args.is_empty() => validate::scanners(root),
        "validate-native" => validate::run(root, &args),
        "smoke" => smoke::run(root, &args),
        "fixture-tds" => tds_peer::run(),
        "fixture-smb" => smb_peer::run(&args),
        "fixture-tls" => tls_peer::run(args.first().ok_or("Fixture mode required")?, &args[1..])
            .map_err(|e| e.to_string()),
        "generate-brute-cohort" => catalog::brute(root, args.iter().any(|a| a == "--check")),
        "build-behavior-inventory" => {
            let source = option(&args, "--source").ok_or("--source is required")?;
            let output = option(&args, "--output")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| root.join("resources/native-behavior-inventory.json"));
            catalog::inventory(
                root,
                Path::new(source),
                &output,
                args.iter().any(|a| a == "--check"),
            )
        }
        "build-work-plan" => {
            let output = option(&args, "--output")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| root.join("tasks/native-remaining-work-plan.md"));
            work_plan::generate(root, &output, option(&args, "--ledger").map(Path::new))
        }
        "generate-poc-rules" => generate::poc(root, args.iter().any(|a| a == "--check")),
        "help" | "--help" | "-h" => {
            println!(
                r#"Cumo Rust development tools (local repository only)
Usage: cargo run --offline --bin cumo-dev -- COMMAND [OPTIONS]

  generate-poc-rules [--check]       Generate/verify 1096 typed rule definitions
  generate-brute-cohort [--check]    Generate/verify credential specs and bindings
  build-behavior-inventory --source DIR [--output FILE] [--check]
                                   Read the reviewed 619 scripts as inert metadata
  build-work-plan [--output FILE] [--ledger FILE]
                                   Preserve manual checks and notes atomically
  bench-state [--services N[,N...]] [--samples N] [--warmups N]
                                   Synthetic workspace state/persistence timings
    --services  sizes to measure (default 1000,5000,10000; repeatable)
    --samples   timed samples after warmups (default 20)
    --warmups   untimed warmups before samples (default 3)
                                   Builds fixed hosts/ports and one task with N
                                   services and findings. Prints one JSON object
                                   per metric with median/p95 milliseconds and
                                   byte sizes. No network access; temp removed.
  validate-scanners                 Check local Web/SMB/Network fixtures and AD evidence handling
  validate-native [OPTIONS]          Run Rust, UI and optional private fixture gates
    --no-release --target-dir DIR --logs DIR
    --tls --desktop --ssh --rmi --smb --webdav --ipp --autoindex --snmp --mqtt --mysql
    --saved-analysis-browser
  smoke [all|native_discovery|auxiliary_discovery|scan_selection|task_log|
         web_findings|credential|web_scanner|web_sessions] [--binary FILE]
                                   Compiled CLI contracts; no scan workers
  installer-test                    Eight offline installer/update regressions
  process-contract                  Validation CLI SIGTERM/process-group regression
  nuclei-smoke ENGINE [--loopback]   Real engine CLI and local template validation
  fixture-arp TEST_EXECUTABLE        ARP responder in a private user/network namespace
  fixture-smb [--serve] [--server-admin]
                                   Private temporary signed Samba service
  fixture-tls MODE [ARGS]            Independent OpenSSL wire fixture (test harness)
  fixture-tds                       Independent TLS/TDS wire fixture (test harness)

Optional fixtures require their named system tools. CUMO_DEV_BINARY locates this
binary from ignored Rust tests; build it before running those tests. CUMO_TEST_BINARY
selects the product binary for CLI smoke checks. Installer command doubles are
private to installer-test. No command installs a Python interpreter."#
            );
            Ok(())
        }
        _ => Err(format!("Unknown development command: {command}")),
    }
}
fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2).find(|a| a[0] == key).map(|a| a[1].as_str())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(
            if process::INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst) {
                130
            } else {
                1
            },
        );
    }
}
