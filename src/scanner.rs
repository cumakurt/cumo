// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::*,
    store::{Store, now},
};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
pub type SharedStore = Arc<Mutex<Store>>;

/// Upper bound on simultaneous running/paused scan workers inside one workspace.
pub const MAX_ACTIVE_TASKS: usize = 8;
/// Caller-visible and queued-request deadline. A lookup already running cannot be
/// interrupted because `getaddrinfo` is blocking, but expired queued work is
/// discarded before it starts so unrelated names keep their own budget.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

fn lock_store(store: &SharedStore) -> Result<MutexGuard<'_, Store>, String> {
    store
        .lock()
        .map_err(|_| "Workspace lock was poisoned by an internal panic; restart Cumo".into())
}

type ResolvedHosts = Vec<(String, IpAddr)>;

/// Deduplicate resolved addresses while putting IPv4 before IPv6.
///
/// Resolver order is preserved within each family so callers still probe the
/// preferred OS answer first. Duplicates (a common `getaddrinfo` result) are
/// dropped to bound the number of verification attempts.
fn order_candidates(addresses: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut seen = std::collections::HashSet::new();
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for address in addresses {
        if !seen.insert(address) {
            continue;
        }
        if address.is_ipv4() {
            ipv4.push(address);
        } else {
            ipv6.push(address);
        }
    }
    ipv4.extend(ipv6);
    ipv4
}

type DnsRequest = (
    String,
    u16,
    Instant,
    std::sync::mpsc::Sender<Result<Vec<IpAddr>, String>>,
);
#[derive(Clone)]
struct Resolver(std::sync::mpsc::SyncSender<DnsRequest>);

/// Process-wide DNS queue. A single blocking thread is enough because
/// `getaddrinfo` serializes at the OS level anyway, and sharing it removes the
/// thread leak from starting a resolver per verification recheck.
static RESOLVER: OnceLock<Resolver> = OnceLock::new();

fn shared_resolver() -> &'static Resolver {
    RESOLVER.get_or_init(Resolver::start)
}

/// Resolve once through the existing bounded DNS queue, before untrusted capture content runs.
pub(crate) fn capture_address(host: &str, port: u16) -> Result<SocketAddr, String> {
    shared_resolver()
        .resolve(host, port)
        .map(|ip| SocketAddr::new(ip, port))
}

impl Resolver {
    fn start() -> Self {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<DnsRequest>(64);
        thread::spawn(move || {
            while let Ok((host, port, queued_at, reply)) = receiver.recv() {
                if queued_at.elapsed() >= DNS_TIMEOUT {
                    let _ = reply.send(Err(format!(
                        "DNS resolution timed out for {host} after {} seconds",
                        DNS_TIMEOUT.as_secs()
                    )));
                    continue;
                }
                let result = (host.as_str(), port)
                    .to_socket_addrs()
                    .map_err(|e| format!("Resolve {host}: {e}"))
                    .and_then(|addresses| {
                        let ordered = order_candidates(addresses.map(|a| a.ip()));
                        if ordered.is_empty() {
                            Err(format!("No IP address for {host}"))
                        } else {
                            Ok(ordered)
                        }
                    });
                if reply.send(result).is_err() {
                    eprintln!("Discarding DNS result after the task deadline");
                }
            }
        });
        Self(sender)
    }
    /// Resolve every distinct address, IPv4 candidates first.
    fn resolve_all(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![address]);
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        self.0
            .try_send((host.into(), port, Instant::now(), sender))
            .map_err(|_| {
                "DNS resolver is busy; retry later or use a literal IP address".to_string()
            })?;
        receiver.recv_timeout(DNS_TIMEOUT).map_err(|_| {
            format!(
                "DNS resolution timed out for {host} after {} seconds",
                DNS_TIMEOUT.as_secs()
            )
        })?
    }
    /// Single-address accessor retained for callers that only need the preferred
    /// candidate and for tests; production scans use `resolve_all` for fallback.
    #[cfg_attr(not(test), allow(dead_code))]
    fn resolve(&self, host: &str, port: u16) -> Result<IpAddr, String> {
        self.resolve_all(host, port)?
            .into_iter()
            .next()
            .ok_or_else(|| format!("No IP address for {host}"))
    }
}

#[cfg(test)]
pub fn assessment(host: &str, service: &Service) -> Option<Finding> {
    crate::vulnerability::analyze(host, service)
        .into_iter()
        .find(|finding| finding.rule_id.starts_with("exposure-"))
}

fn excluded_candidate_error(ip: IpAddr) -> String {
    format!(
        "Resolved address {ip} is excluded; revise the hostname target or exclusions before retrying"
    )
}

/// Keep only permitted addresses, preserving resolver order.
///
/// Returns the exclusion message class when nothing remains so
/// `resolution_failure_aborts_task` still aborts the task.
fn permitted_candidates(
    candidates: Vec<IpAddr>,
    excluded: &crate::targets::NetworkScope,
) -> Result<Vec<IpAddr>, String> {
    let Some(&first) = candidates.first() else {
        return Err("No IP address was resolved for the target".into());
    };
    let permitted: Vec<_> = candidates
        .into_iter()
        .filter(|ip| !excluded.contains(&ip.to_string()))
        .collect();
    if permitted.is_empty() {
        return Err(excluded_candidate_error(first));
    }
    Ok(permitted)
}

fn resolve_scoped(
    target: &crate::targets::Target,
    ports: &[u16],
    excluded: &crate::targets::NetworkScope,
    resolve: impl FnOnce(&str, u16) -> Result<Vec<IpAddr>, String>,
) -> Result<IpAddr, String> {
    let candidates = resolve(
        &target.host,
        target
            .port
            .unwrap_or_else(|| ports.first().copied().unwrap_or(80)),
    )?;
    select_candidate(&candidates, excluded)
}

/// Select the first permitted candidate, failing only when all are excluded.
fn select_candidate(
    candidates: &[IpAddr],
    excluded: &crate::targets::NetworkScope,
) -> Result<IpAddr, String> {
    if candidates.is_empty() {
        return Err("No IP address was resolved for the target".into());
    }
    if let Some(candidate) = candidates
        .iter()
        .find(|ip| !excluded.contains(&ip.to_string()))
    {
        return Ok(*candidate);
    }
    Err(excluded_candidate_error(candidates[0]))
}

/// An excluded resolved address fails the task. Other resolution errors skip that
/// target so one unresolvable name does not discard the rest of the scope.
fn resolution_failure_aborts_task(error: &str) -> bool {
    error.contains("is excluded")
}

fn connect_is_fatal(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("denied")
        || lower.contains("permission")
        || lower.contains("could not bind")
        || lower.contains("only supported")
        || lower.contains("too long")
        || lower.contains("invalid")
        || lower.contains("poll failed")
        || lower.contains("failed to create")
}

fn connect_is_negative(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("connection refused")
        || lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("no route to host")
        // Bound connect finished with SO_ERROR (refused/reset/unreachable), not a bind failure.
        || lower.contains("interface-bound connect failed")
}

/// A discovery-proven open port whose verification connect did not complete.
///
/// The endpoint reached analysis because discovery recorded a completed TCP
/// handshake. On a busy or power-saving wireless link a second connect can still
/// be lost, so dropping the service would hide a true open port behind an empty
/// inventory. The row keeps the handshake evidence and states plainly that the
/// service identity was not verified.
fn unverified_open_service(port: u16) -> Service {
    Service {
        port,
        protocol: "TCP".into(),
        name: service_name(port).into(),
        evidence:
            "TCP handshake completed during discovery; the follow-up verification connect did not complete"
                .into(),
        basis: "Open port confirmed by a completed discovery handshake; service identity not verified"
            .into(),
        web_pages: Vec::new(),
        web_probe_error: Some(
            "Banner, fingerprint and content checks are unassessed because the verification connect failed"
                .into(),
        ),
        desktop_captures: Vec::new(),
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: Vec::new(),
    }
}

fn probe(
    address: std::net::SocketAddr,
    host: &str,
    timeout: Duration,
    interface: &str,
    proxy: &str,
    active: &mut dyn FnMut() -> bool,
) -> Result<Option<Service>, String> {
    let mut stream = match crate::net_policy::tcp_connect(address, timeout, interface) {
        Ok(stream) => stream,
        Err(e) if connect_is_fatal(&e) => {
            let lower = e.to_ascii_lowercase();
            return Err(
                if lower.contains("denied") || lower.contains("permission") {
                    format!("Network access denied: {e}")
                } else {
                    e
                },
            );
        }
        Err(_) if interface.is_empty() => return Ok(None),
        Err(e) if connect_is_negative(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let port = address.port();
    let mut service = Service {
        port,
        protocol: "TCP".into(),
        name: service_name(port).into(),
        evidence: "TCP connection established".into(),
        basis: "Port convention; protocol not verified".into(),
        web_pages: Vec::new(),
        web_probe_error: None,
        desktop_captures: Vec::new(),
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: Vec::new(),
    };
    let mut buffer = [0u8; 4096];
    match stream.read(&mut buffer) {
        Ok(n) if n > 0 => {
            let detected = crate::service_detect::greeting(&buffer[..n]);
            if let Some(name) = &detected.service_name {
                service.name = name.clone();
                service.basis = "Validated port-independent protocol greeting".into();
            }
            service.fingerprint = detected;
            let text = String::from_utf8_lossy(&buffer[..n])
                .chars()
                .filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t')
                .take(2048)
                .collect::<String>();
            if text.starts_with("HTTP/") {
                service.name = "HTTP".into();
                service.basis = "Observed HTTP response".into();
            } else if text.starts_with("SSH-") {
                service.name = "SSH".into();
                service.basis = "Observed SSH identification banner".into();
            }
            service.evidence = if service.fingerprint.service_name.as_deref() == Some("MySQL") {
                "Validated MySQL protocol greeting; challenge/session bytes were discarded".into()
            } else {
                text
            };
        }
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionReset
            ) => {}
        Err(e) => service.evidence = format!("TCP connection established; banner unavailable: {e}"),
    }
    // Release the passive connection before TLS probes; some appliances serialize handshakes.
    drop(stream);
    detect_required_services(
        &mut service,
        address,
        host,
        timeout,
        interface,
        proxy,
        active,
    );
    service.fingerprint.resolved_address = Some(address.ip().to_string());
    Ok(Some(service))
}

/// Identification is an invariant of every TCP scan, independent of assessment flags.
/// Only the selected endpoint is contacted; URL targets retain their explicit scheme.
fn detect_required_services(
    service: &mut Service,
    address: SocketAddr,
    host: &str,
    timeout: Duration,
    interface: &str,
    proxy: &str,
    active: &mut dyn FnMut() -> bool,
) {
    if !active() {
        return;
    }
    crate::web::discover(service, address, host, timeout, proxy);
    if !active() || !service.web_pages.is_empty() {
        return;
    }
    let Ok(target) = crate::targets::Target::parse(host) else {
        return;
    };
    if target.scheme.is_some() {
        return;
    }
    let detected = crate::service_probe::desktop(
        address,
        &target.host,
        interface,
        timeout,
        &service.fingerprint,
        active,
    );
    let confirmed = detected
        .service_detection
        .as_ref()
        .is_some_and(|d| d.status == "confirmed" && matches!(d.protocol.as_str(), "RDP" | "VNC"));
    crate::service_detect::merge(&mut service.fingerprint, detected);
    if confirmed && let Some(name) = &service.fingerprint.service_name {
        service.name = name.clone();
        service.basis = "Validated remote desktop protocol response".into();
    }
}

fn needs_nvd_catalog(task: &Task) -> bool {
    task.assessments && task.safe_discovery.is_none()
}

pub fn start_scheduler(store: SharedStore) {
    thread::spawn(move || {
        let workspace_id = match lock_store(&store) {
            Ok(db) => db.admission_key(),
            Err(error) => {
                eprintln!("Scheduler stopped: {error}");
                return;
            }
        };
        let resolver = Arc::new(shared_resolver().clone());
        loop {
            let next = {
                let mut db = match lock_store(&store) {
                    Ok(db) => db,
                    Err(error) => {
                        eprintln!("Scheduler stopped: {error}");
                        return;
                    }
                };
                if db.is_shutting_down() {
                    drop(db);
                    crate::scan_runtime::admission::release_workspace(&workspace_id);
                    return;
                }
                if db.detection_busy || db.active_tasks.len() >= MAX_ACTIVE_TASKS {
                    // No admission attempt this tick; do not keep a fair-queue
                    // entry that could block other workspaces.
                    crate::scan_runtime::admission::withdraw(&workspace_id);
                    None
                } else {
                    let next = db
                        .workspace
                        .tasks
                        .iter()
                        .find(|t| {
                            t.status == "queued"
                                && !db.active_tasks.contains(&t.id)
                                && (!db.workspace.assurance.policy.enabled
                                    || crate::operations::in_window(
                                        now(),
                                        db.workspace.assurance.policy.window_start,
                                        db.workspace.assurance.policy.window_end,
                                    ))
                                && !db
                                    .workspace
                                    .operations
                                    .verifications
                                    .iter()
                                    .any(|v| v.status == "running")
                                && t.scheduled_at <= now()
                                && (t.nuclei.is_none() || !db.nuclei.running())
                        })
                        .map(|t| t.id.clone());
                    if let Some(id) = next {
                        // Reserve the process-wide worker slot before persisting
                        // "running" so a task can never be marked running without a
                        // worker. The slot is held by the spawned worker guard.
                        let permit = crate::scan_runtime::admission::try_admit(&workspace_id);
                        if let Some(permit) = permit {
                            let result = db.change(|db| {
                                let task =
                                    db.workspace.tasks.iter_mut().find(|t| t.id == id).unwrap();
                                task.status = "running".into();
                                db.event(format!("Scan started: {id}"));
                                Ok(())
                            });
                            if let Err(error) = result {
                                eprintln!("Start scan: {error}");
                                // Persist failure must be durable; do not leave memory-only
                                // "failed" while disk still says queued, and do not clear
                                // passwords unless the failed state is saved.
                                let mark = db.change(|db| {
                                    if let Some(task) =
                                        db.workspace.tasks.iter_mut().find(|t| t.id == id)
                                        && task.status == "queued"
                                    {
                                        task.status = "failed".into();
                                        task.audit.passwords.clear();
                                        task.error = Some(format!(
                                            "Could not persist task startup: {error}"
                                        ));
                                        db.event(format!(
                                            "Task {id}: could not persist startup · {error}"
                                        ));
                                    }
                                    Ok(())
                                });
                                if let Err(persist_error) = mark {
                                    eprintln!(
                                        "Could not persist failed startup for {id}: {persist_error}"
                                    );
                                }
                            }
                            if db
                                .workspace
                                .tasks
                                .iter()
                                .find(|t| t.id == id)
                                .is_some_and(|t| t.status != "running")
                            {
                                None
                            } else {
                                db.active_tasks.insert(id.clone());
                                Some((id, permit))
                            }
                        } else {
                            // Not admitted this tick; leave the task queued.
                            None
                        }
                    } else {
                        crate::scan_runtime::admission::withdraw(&workspace_id);
                        None
                    }
                }
            };
            if let Some((id, permit)) = next {
                let thread_store = store.clone();
                let thread_id = id.clone();
                let thread_resolver = resolver.clone();
                let spawn = thread::Builder::new()
                    .name(format!("scan-{id}"))
                    .spawn(move || {
                        run_task(thread_store, thread_id, &thread_resolver, Some(permit))
                    });
                if let Err(error) = spawn {
                    // A failed spawn drops the closure and its admission permit.
                    record_spawn_failure(&store, &id, &error);
                }
            }
            thread::sleep(Duration::from_millis(500));
        }
    });
}

fn record_spawn_failure(store: &SharedStore, id: &str, error: &std::io::Error) {
    let Ok(mut db) = lock_store(store) else {
        return;
    };
    db.active_tasks.remove(id);
    let result = db.change(|db| {
        if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
            task.status = "failed".into();
            task.audit.passwords.clear();
            task.error = Some(format!("Could not start scan worker: {error}"));
        }
        db.event(format!("Task {id}: could not start scan worker · {error}"));
        Ok(())
    });
    if let Err(persist_error) = result {
        eprintln!("Could not persist worker startup failure for {id}: {persist_error}");
    }
}

struct OpenPort {
    host: String,
    ip: IpAddr,
    port: u16,
    tcp_stack: Option<crate::advanced::TcpStackObservation>,
}

fn wait_until_runnable(store: &SharedStore, id: &str) -> bool {
    loop {
        let Ok(mut db) = lock_store(store) else {
            return false;
        };
        if db.workspace.assurance.policy.enabled
            && !crate::operations::in_window(
                now(),
                db.workspace.assurance.policy.window_start,
                db.workspace.assurance.policy.window_end,
            )
        {
            if let Some(t) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
                t.status = "failed".into();
                t.audit.passwords.clear();
                t.append_mode = false;
                t.finished_at = Some(now());
                t.phase = "finished".into();
                t.error = Some(
                    "Central policy UTC window closed; remaining probes were not started".into(),
                );
                let status = t.status.clone();
                db.event(format!("Scan {status}: {id}"));
            }
            if let Err(error) = db.save() {
                eprintln!("Could not persist policy-window failure for {id}: {error}");
            }
            return false;
        }
        let status = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .map(|task| task.status.clone());
        drop(db);
        match status.as_deref() {
            Some("paused") => thread::sleep(Duration::from_millis(100)),
            Some("running") => return true,
            _ => return false,
        }
    }
}

fn set_discovery(
    store: &SharedStore,
    id: &str,
    mode: &str,
    settings: &Settings,
) -> Result<(), String> {
    let mut db = lock_store(store)?;
    if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
        task.discovery_mode = mode.into();
        task.phase = format!("discovery · {mode}");
        task.random_scan_ip = settings.random_scan_ip;
        task.deep_analysis = settings.deep_analysis;
    }
    if let Some(run) = db.workspace.assurance.coverage.get_mut(id) {
        run.mode = mode.into();
    }
    Ok(())
}

fn set_checked(store: &SharedStore, id: &str, checked: usize) -> Result<(), String> {
    let mut db = lock_store(store)?;
    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
        return Ok(());
    };
    let previous = task.checked;
    // Liveness retries and repeated rounds can report more units than the task
    // planned, which surfaced as >100 % progress. Clamp to the planned count when
    // it is known; a task without a plan keeps the raw count.
    task.checked = if task.total > 0 {
        checked.min(task.total)
    } else {
        checked
    };
    let checked = task.checked;
    db.task_progress(id);
    let snapshot = if previous / 1024 != checked / 1024 {
        db.prepare_progress()?
    } else {
        None
    };
    drop(db);
    if let Some(snapshot) = snapshot {
        snapshot.commit()?;
    }
    Ok(())
}

fn add_checked(store: &SharedStore, id: &str) -> Result<(), String> {
    add_checked_count(store, id, 1)
}
fn add_checked_count(store: &SharedStore, id: &str, count: usize) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    let mut db = lock_store(store)?;
    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
        return Ok(());
    };
    let previous = task.checked;
    let next = task.checked.saturating_add(count);
    // Clamp to the planned unit count so progress cannot exceed 100 %.
    task.checked = if task.total > 0 {
        next.min(task.total)
    } else {
        next
    };
    let persist = previous / 1024 != task.checked / 1024;
    db.task_progress(id);
    let snapshot = if persist {
        db.prepare_progress()?
    } else {
        None
    };
    drop(db);
    if let Some(snapshot) = snapshot {
        snapshot.commit()?;
    }
    Ok(())
}

fn note_fallback(store: &SharedStore, id: &str, message: &str) -> Result<(), String> {
    let mut db = lock_store(store)?;
    if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
        task.discovery_mode = "socket".into();
        task.phase = "socket discovery".into();
        task.checked = 0;
    }
    if let Some(run) = db.workspace.assurance.coverage.get_mut(id) {
        run.mode = "socket".into();
    }
    db.event(format!("Task {id}: {message}; continuing in socket mode"));
    Ok(())
}

fn endpoints_for(
    hosts: &[(String, IpAddr)],
    found: &[(Ipv4Addr, u16)],
    ports: &[u16],
    fingerprints: &crate::pcap_scan::TcpStackFingerprints,
) -> Vec<OpenPort> {
    let mut hits = std::collections::BTreeMap::<Ipv4Addr, Vec<u16>>::new();
    for &(address, port) in found {
        hits.entry(address).or_default().push(port);
    }
    let allowed = ports
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let mut open = Vec::new();
    for (host, ip) in hosts {
        let IpAddr::V4(address) = *ip else {
            continue;
        };
        let override_port = crate::targets::explicit_port(host);
        for port in hits.get(&address).into_iter().flatten() {
            if override_port.map_or_else(|| allowed.contains(port), |selected| selected == *port) {
                open.push(OpenPort {
                    host: host.clone(),
                    ip: *ip,
                    port: *port,
                    tcp_stack: fingerprints.get(&(address, *port)).cloned(),
                });
            }
        }
    }
    open.sort_by(|left, right| left.host.cmp(&right.host).then(left.port.cmp(&right.port)));
    open
}

/// Strict host gate: ICMP-first, then open TCP only. Parallel workers keep large
/// scopes fast; refused/ARP never invent inventory entries.
fn confirm_alive_hosts(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    ports: &[u16],
    settings: &Settings,
    options: &crate::advanced::Options,
) -> Result<Vec<(String, IpAddr)>, String> {
    if !options.host_liveness {
        return Ok(hosts.to_vec());
    }
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    {
        let mut db = lock_store(store)?;
        if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
            task.phase = "host liveness".into();
        }
        db.event(format!(
            "Task {id}: host liveness started for {} targets",
            hosts.len()
        ));
    }
    let allow_icmp = !lock_store(store)?.workspace.assurance.policy.enabled;
    // Liveness pays for a cold neighbor-cache resolution in addition to the echo
    // round trip, so allow more than one connection timeout per attempt.
    let timeout = Duration::from_millis(settings.timeout_ms.saturating_mul(2).clamp(500, 2000));
    let total = hosts.len();
    let done = AtomicUsize::new(0);
    // A single wide burst can lose ICMP replies and handshakes on wireless links.
    // Probe every host once with bounded concurrency, then retry only the hosts that
    // were not confirmed with a smaller worker pool and the same probe methods. Empty
    // addresses cost one short read timeout per pass; live hosts are not skipped.
    let (mut alive, on_link) = liveness_pass(
        store, id, hosts, ports, settings, allow_icmp, timeout, 32, total, &done,
    )?;
    let mut confirmed: std::collections::BTreeSet<String> =
        alive.iter().map(|(host, _)| host.clone()).collect();
    let neighbors: std::collections::BTreeSet<String> =
        on_link.iter().map(|(host, _)| host.clone()).collect();
    let retry_timeout = timeout.min(Duration::from_millis(1000));
    // Wi-Fi clients sleep and let their neighbor entry expire, so a retry round must
    // not depend on a fresh ARP row: the first rounds probe every host that is still
    // unconfirmed. Only later rounds narrow to hosts with neighbor evidence, so a
    // silent subnet does not pay for unbounded retries.
    for round in 0..LIVENESS_RETRY_ROUNDS {
        // Neighbor-cache hints may justify additional retries, never exclusion or
        // positive classification.
        let pending = liveness_retry_hosts(hosts, &confirmed, retry_gate(round, &neighbors));
        if pending.is_empty() {
            break;
        }
        lock_store(store)?.event(format!(
            "Task {id}: retrying {} unconfirmed hosts with reduced concurrency",
            pending.len()
        ));
        let (found, _) = liveness_pass(
            store,
            id,
            &pending,
            ports,
            settings,
            allow_icmp,
            retry_timeout,
            16,
            total,
            &done,
        )?;
        for (host, _) in &found {
            confirmed.insert(host.clone());
        }
        alive.extend(found);
    }
    alive.sort_by(|left, right| left.0.cmp(&right.0));
    let skipped = total.saturating_sub(alive.len());
    lock_store(store)?.event(format!(
        "Task {id}: host liveness confirmed {} hosts · skipped {skipped} unconfirmed",
        alive.len()
    ));
    lock_store(store)?.save()?;
    Ok(alive)
}

fn liveness_retry_hosts(
    hosts: &[(String, IpAddr)],
    confirmed: &std::collections::BTreeSet<String>,
    neighbors: Option<&std::collections::BTreeSet<String>>,
) -> ResolvedHosts {
    hosts
        .iter()
        .filter(|(host, _)| {
            !confirmed.contains(host) && neighbors.is_none_or(|neighbors| neighbors.contains(host))
        })
        .cloned()
        .collect()
}

/// Total liveness attempts after the first pass.
const LIVENESS_RETRY_ROUNDS: usize = 3;
/// Rounds that retry every unconfirmed host regardless of neighbor evidence.
///
/// A sleeping wireless client stops answering echo and lets its ARP entry expire,
/// so gating the second attempt on a cached neighbor row would drop exactly the
/// hosts that need the retry.
const LIVENESS_BROAD_RETRY_ROUNDS: usize = 2;

/// Neighbor evidence narrows retries only after the broad rounds.
fn retry_gate(
    round: usize,
    neighbors: &std::collections::BTreeSet<String>,
) -> Option<&std::collections::BTreeSet<String>> {
    (round >= LIVENESS_BROAD_RETRY_ROUNDS).then_some(neighbors)
}

#[allow(clippy::too_many_arguments)]
fn liveness_pass(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    probe_ports: &[u16],
    settings: &Settings,
    allow_icmp: bool,
    timeout: Duration,
    workers: usize,
    total: usize,
    done: &AtomicUsize,
) -> Result<(ResolvedHosts, ResolvedHosts), String> {
    if hosts.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let index = AtomicUsize::new(0);
    let alive = Mutex::new(Vec::new());
    let on_link = Mutex::new(Vec::new());
    let failure = Mutex::new(None::<String>);
    thread::scope(|scope| {
        for _ in 0..workers.max(1).min(hosts.len()) {
            let index = &index;
            let alive = &alive;
            let on_link = &on_link;
            let failure = &failure;
            let pacing = crate::scan_runtime::live::current();
            scope.spawn(move || {
                let _pacing = crate::scan_runtime::live::enter(pacing);
                loop {
                    if !wait_until_runnable(store, id) || failure.lock().unwrap().is_some() {
                        return;
                    }
                    let current = index.fetch_add(1, Ordering::Relaxed);
                    let Some((host, ip)) = hosts.get(current) else {
                        return;
                    };
                    // Neighbor/ARP evidence is collected later and never substitutes
                    // for a correlated ICMP echo or a completed TCP handshake.
                    let explicit_port = crate::targets::explicit_port(host).map(|port| [port]);
                    let host_ports = explicit_port
                        .as_ref()
                        .map_or(probe_ports, |ports| ports.as_slice());
                    let (report, probed) = crate::advanced::check_host_on(
                        *ip,
                        host_ports,
                        timeout,
                        allow_icmp,
                        &settings.network_interface,
                    );
                    if let Err(error) = add_checked_count(store, id, probed) {
                        *failure.lock().unwrap() = Some(error);
                        return;
                    }
                    let confirmed = report.outcome == "alive";
                    // A resolved kernel neighbor row means the address answered ARP
                    // on-link even if both echo requests were lost. It remains
                    // evidence only; the host is retried rather than admitted.
                    let has_neighbor = report
                        .arp
                        .as_ref()
                        .is_some_and(|arp| arp.status == "unknown");
                    let outcome = report.outcome.clone();
                    // Stop can land between the probe and the commit. Persist an alive
                    // asset only when this host will actually be scanned.
                    let runnable = wait_until_runnable(store, id);
                    let mut included = false;
                    match lock_store(store) {
                        Ok(mut db) => {
                            if let Some(task) =
                                db.workspace.tasks.iter_mut().find(|task| task.id == id)
                            {
                                // Only confirmed hosts become assets, and only while running.
                                if confirmed && runnable && task.status == "running" {
                                    included = true;
                                    let discovery = crate::advanced::Report {
                                        address: Some(ip.to_string()),
                                        ping: report.icmp.clone(),
                                        liveness: Some(report),
                                        udp: Vec::new(),
                                        os_fingerprint: None,
                                        network_path: None,
                                        neighbor: None,
                                        host_checks: Vec::new(),
                                        identity_evidence: Vec::new(),
                                    };
                                    if let Some(asset) =
                                        task.assets.iter_mut().find(|asset| asset.host == *host)
                                    {
                                        asset.discovery.address = discovery.address.clone();
                                        if asset.discovery.ping.is_none() {
                                            asset.discovery.ping = discovery.ping.clone();
                                        }
                                        asset.discovery.liveness = discovery.liveness.clone();
                                    } else {
                                        task.assets.push(Asset {
                                            host: host.clone(),
                                            services: vec![],
                                            notes: String::new(),
                                            tags: String::new(),
                                            discovery,
                                        });
                                        task.assets
                                            .sort_by(|left, right| left.host.cmp(&right.host));
                                    }
                                }
                            }
                            db.event(format!("Task {id}: host liveness for {host} · {outcome}"));
                            let finished = done.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(task) =
                                db.workspace.tasks.iter_mut().find(|task| task.id == id)
                                && task.status == "running"
                            {
                                task.phase = if finished <= total {
                                    format!("host liveness · {finished}/{total}")
                                } else {
                                    format!(
                                        "host liveness · retry verification {}",
                                        finished - total
                                    )
                                };
                            }
                            let snapshot = if finished.is_multiple_of(32) {
                                db.prepare_progress()
                            } else {
                                Ok(None)
                            };
                            drop(db);
                            if let Err(error) = snapshot.and_then(|snapshot| {
                                snapshot.map_or(Ok(()), |snapshot| snapshot.commit())
                            }) {
                                *failure.lock().unwrap() = Some(error);
                                return;
                            }
                        }
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    if included {
                        alive.lock().unwrap().push((host.clone(), *ip));
                    } else if has_neighbor {
                        on_link.lock().unwrap().push((host.clone(), *ip));
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    Ok((alive.into_inner().unwrap(), on_link.into_inner().unwrap()))
}

fn discover_open(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    ports: &[u16],
    settings: &Settings,
    interface: &str,
    os_fingerprinting: bool,
) -> Result<Vec<OpenPort>, String> {
    let progress_base = lock_store(store)?
        .workspace
        .tasks
        .iter()
        .find(|task| task.id == id)
        .map_or(0, |task| task.checked);
    let preflight =
        crate::scan_runtime::preflight(settings, hosts.iter().any(|(_, ip)| ip.is_ipv6()));
    let mode = preflight.effective_mode.as_str();
    set_discovery(store, id, mode, settings)?;
    if mode == "socket" {
        if preflight.requested_mode != "socket" {
            note_fallback(store, id, &preflight.warnings.join("; "))?;
            set_checked(store, id, progress_base)?;
        }
        return socket_discover(store, id, hosts, ports, settings, interface);
    }
    let plans: Vec<_> = hosts
        .iter()
        .map(|(host, _)| crate::targets::explicit_port(host).map(|port| [port]))
        .collect();
    let views = hosts
        .iter()
        .zip(&plans)
        .map(|((host, ip), plan)| match ip {
            IpAddr::V4(address) => Ok((*address, plan.as_ref().map_or(ports, |p| p.as_slice()))),
            _ => Err(format!("Pcap discovery supports IPv4 targets: {host}")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let tail = Duration::from_millis(settings.timeout_ms.clamp(200, 2000));
    // Scan hosts in bounded batches so discovered endpoints reach the
    // workspace (and the UI) during discovery instead of only after every host
    // and port has finished. 16 hosts keep a /24 at roughly 8 s per batch at
    // the default rate without changing the aggregate scan semantics.
    const PCAP_BATCH_HOSTS: usize = 16;
    let mut found = Vec::new();
    let mut fingerprints = crate::pcap_scan::TcpStackFingerprints::new();
    let mut outcomes = crate::pcap_scan::PortOutcomes::new();
    let mut sent_base = 0usize;
    let mut unavailable = None;
    let mut complete = true;
    for chunk in views.chunks(PCAP_BATCH_HOSTS) {
        if !wait_until_runnable(store, id) {
            complete = false;
            break;
        }
        let chunk_ports = chunk.iter().map(|(_, plan)| plan.len()).sum::<usize>();
        let result = crate::pcap_scan::syn_scan_with_fingerprints(
            chunk,
            settings.scan_rate,
            tail,
            || wait_until_runnable(store, id),
            |sent| set_checked(store, id, progress_base + sent_base + sent),
        );
        match result {
            Ok(discovery) => {
                // Surface this batch immediately, before the next batch starts.
                let batch_open =
                    endpoints_for(hosts, &discovery.open, ports, &discovery.fingerprints);
                {
                    let mut db = lock_store(store)?;
                    for endpoint in &batch_open {
                        record_open_endpoint(
                            &mut db,
                            id,
                            &endpoint.host,
                            endpoint.ip,
                            endpoint.port,
                        );
                    }
                }
                found.extend(discovery.open);
                fingerprints.extend(discovery.fingerprints);
                outcomes.extend(discovery.outcomes);
            }
            Err(crate::pcap_scan::SynScanError::Unavailable(message)) => {
                unavailable = Some(message);
                break;
            }
            Err(crate::pcap_scan::SynScanError::Failed(message)) => return Err(message),
        }
        sent_base += chunk_ports;
    }
    if let Some(message) = unavailable {
        note_fallback(store, id, &message)?;
        set_checked(store, id, progress_base)?;
        return socket_discover(store, id, hosts, ports, settings, interface);
    }
    if !complete {
        // A stop between batches keeps the endpoints already discovered.
        let open = endpoints_for(hosts, &found, ports, &fingerprints);
        return Ok(open);
    }
    let open = endpoints_for(hosts, &found, ports, &fingerprints);
    let complete = wait_until_runnable(store, id);
    let hits = found.into_iter().collect::<std::collections::BTreeSet<_>>();
    let mut db = lock_store(store)?;
    if os_fingerprinting {
        for (host, address) in hosts {
            if let IpAddr::V4(address) = address {
                let observations = fingerprints
                    .iter()
                    .filter(|((target, _), _)| target == address)
                    .map(|(_, observation)| observation.clone())
                    .collect::<Vec<_>>();
                if let Some(os_fingerprint) = crate::advanced::infer_os(&observations)
                    && let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id)
                {
                    if let Some(asset) = task.assets.iter_mut().find(|asset| asset.host == *host) {
                        asset.discovery.os_fingerprint = Some(os_fingerprint);
                    } else {
                        let mut discovery = crate::advanced::Report {
                            address: Some(address.to_string()),
                            ..Default::default()
                        };
                        discovery.os_fingerprint = Some(os_fingerprint);
                        task.assets.push(Asset {
                            host: host.clone(),
                            services: Vec::new(),
                            notes: String::new(),
                            tags: String::new(),
                            discovery,
                        });
                        task.assets
                            .sort_by(|left, right| left.host.cmp(&right.host));
                    }
                }
            }
        }
    }
    if complete {
        'hosts: for (host, ip) in hosts {
            let plan = crate::targets::explicit_port(host)
                .map_or_else(|| ports.to_vec(), |port| vec![port]);
            for port in plan {
                if db
                    .workspace
                    .assurance
                    .coverage
                    .get(id)
                    .is_some_and(|run| run.recorded >= crate::coverage::MAX_RECORDS)
                {
                    if let Some(run) = db.workspace.assurance.coverage.get_mut(id) {
                        run.truncated = true;
                    }
                    break 'hosts;
                }
                let probe = match ip {
                    IpAddr::V4(ip) => outcomes.get(&(*ip, port)).cloned(),
                    _ => None,
                }
                .unwrap_or(crate::scan_runtime::Probe {
                    state: if hits.contains(&(
                        match ip {
                            IpAddr::V4(ip) => *ip,
                            _ => unreachable!(),
                        },
                        port,
                    )) {
                        "open"
                    } else {
                        "no_response"
                    }
                    .into(),
                    reason: "no_correlated_reply_after_bounded_retry".into(),
                    attempts: 2,
                    rtt_ms: None,
                });
                crate::coverage::record_probe(
                    &mut db.workspace,
                    id,
                    host,
                    &ip.to_string(),
                    port,
                    probe,
                );
            }
        }
    } else {
        for endpoint in &open {
            crate::coverage::record(
                &mut db.workspace,
                id,
                &endpoint.host,
                &endpoint.ip.to_string(),
                endpoint.port,
                "responded",
            );
        }
    }
    if complete {
        for endpoint in &open {
            record_open_endpoint(&mut db, id, &endpoint.host, endpoint.ip, endpoint.port);
        }
    }
    Ok(open)
}

struct DiscoveryCadence {
    next: Mutex<(std::time::Instant, Duration, usize)>,
    floor: Duration,
}
impl DiscoveryCadence {
    fn new(rate: u32) -> Self {
        let floor = Duration::from_nanos(1_000_000_000 / u64::from(rate.max(1)));
        Self {
            next: Mutex::new((std::time::Instant::now(), floor, 0)),
            floor,
        }
    }
    fn feedback(&self, responded: bool) {
        let mut state = self.next.lock().unwrap();
        if !responded {
            state.1 = (state.1 * 2).min(self.floor * 8);
            state.2 = 0;
        } else {
            state.2 += 1;
            if state.2 >= 32 {
                state.1 = (state.1 * 7 / 8).max(self.floor);
                state.2 = 0;
            }
        }
    }
    fn rate(&self) -> u32 {
        (1_000_000_000 / self.next.lock().unwrap().1.as_nanos().max(1)) as u32
    }
    fn wait(&self, active: impl Fn() -> bool) -> bool {
        loop {
            if !active() {
                return false;
            }
            let delay = {
                let mut state = self.next.lock().unwrap();
                let now = std::time::Instant::now();
                if now >= state.0 {
                    state.0 = now + state.1;
                    return true;
                }
                state
                    .0
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(50))
            };
            thread::sleep(delay);
        }
    }
}
fn socket_discover(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    ports: &[u16],
    settings: &Settings,
    interface: &str,
) -> Result<Vec<OpenPort>, String> {
    let plans: Vec<_> = hosts
        .iter()
        .map(|(host, ip)| {
            let override_port = crate::targets::explicit_port(host).map(|p| [p]);
            let seed = match ip {
                IpAddr::V4(address) => u32::from(*address),
                IpAddr::V6(address) => (u128::from(*address) ^ (u128::from(*address) >> 64)) as u32,
            };
            let length = override_port.as_ref().map_or(ports.len(), |_| 1);
            (
                override_port,
                crate::pcap_scan::PortOrder::new(length, seed),
            )
        })
        .collect();
    let mut offsets = vec![0usize];
    for plan in &plans {
        offsets.push(offsets.last().copied().unwrap() + plan.0.as_ref().map_or(ports.len(), |_| 1));
    }
    let total = *offsets.last().unwrap();
    let cadence = if crate::scan_runtime::live::current().is_some() {
        None
    } else {
        Some(DiscoveryCadence::new(settings.scan_rate))
    };
    let timings = Mutex::new(vec![
        crate::scan_runtime::Timing::new(Duration::from_millis(
            settings.timeout_ms
        ));
        hosts.len()
    ]);
    let index = AtomicUsize::new(0);
    let open = Mutex::new(Vec::new());
    let failure = Mutex::new(None::<String>);
    let pacing = crate::scan_runtime::live::current();
    let workers = AtomicUsize::new(0);
    struct WorkerGuard<'a>(&'a AtomicUsize);
    impl Drop for WorkerGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }
    let worker = || {
        let _worker = WorkerGuard(&workers);
        let _pacing = crate::scan_runtime::live::enter(pacing.clone());
        loop {
            if pacing
                .as_ref()
                .is_some_and(|control| workers.load(Ordering::Acquire) > control.concurrency())
            {
                return;
            }
            if !wait_until_runnable(store, id) || failure.lock().unwrap().is_some() {
                return;
            }
            let current = index.fetch_add(1, Ordering::Relaxed);
            if current >= total {
                return;
            }
            let host_index = offsets.partition_point(|offset| *offset <= current) - 1;
            let (host, ip) = &hosts[host_index];
            let (override_port, order) = &plans[host_index];
            let selected = override_port.as_ref().map_or(ports, |p| p.as_slice());
            let port = selected[order.index(current - offsets[host_index])];
            if let Some(cadence) = &cadence
                && !cadence.wait(|| wait_until_runnable(store, id))
            {
                return;
            }
            let address = SocketAddr::new(*ip, port);
            let mut attempt = 1;
            let timeout = timings.lock().unwrap()[host_index].timeout();
            let started = std::time::Instant::now();
            let mut result = crate::net_policy::tcp_connect(address, timeout, interface);
            let timed_out = |error: &str| {
                let lower = error.to_ascii_lowercase();
                lower.contains("timed out")
                    || lower.contains("timeout")
                    || lower.contains("temporarily unavailable")
            };
            if result.as_ref().is_err_and(|error| timed_out(error))
                && wait_until_runnable(store, id)
            {
                timings.lock().unwrap()[host_index].loss();
                if let Some(cadence) = &cadence {
                    cadence.feedback(false);
                }
                if let Some(cadence) = &cadence
                    && !cadence.wait(|| wait_until_runnable(store, id))
                {
                    return;
                }
                attempt = 2;
                result = crate::net_policy::tcp_connect(
                    address,
                    Duration::from_millis(settings.timeout_ms),
                    interface,
                );
            }
            let elapsed = started.elapsed();
            let reason = match &result {
                Ok(_) => "tcp_handshake_completed".to_string(),
                Err(error) if error.to_ascii_lowercase().contains("connection refused") => {
                    "tcp_connection_refused".into()
                }
                Err(error) if timed_out(error) => "timeout_after_bounded_retry".into(),
                Err(error) => {
                    format!("connect: {}", error.chars().take(130).collect::<String>())
                }
            };
            if result.is_ok() || reason == "tcp_connection_refused" {
                timings.lock().unwrap()[host_index].reply(elapsed, attempt > 1);
                if attempt == 1
                    && let Some(cadence) = &cadence
                {
                    cadence.feedback(true);
                }
            }
            let outcome = match result {
                Ok(_) => {
                    open.lock().unwrap().push(OpenPort {
                        host: host.clone(),
                        ip: *ip,
                        port,
                        tcp_stack: None,
                    });
                    "responded"
                }
                Err(error) if connect_is_fatal(&error) => {
                    let lower = error.to_ascii_lowercase();
                    *failure.lock().unwrap() = Some(
                        if lower.contains("denied") || lower.contains("permission") {
                            format!("Network access denied: {error}")
                        } else {
                            error
                        },
                    );
                    "error"
                }
                Err(error) if connect_is_negative(&error) => {
                    if error.to_ascii_lowercase().contains("connection refused") {
                        "refused"
                    } else {
                        "no_response"
                    }
                }
                Err(_) => "error",
            };
            match lock_store(store) {
                Ok(mut db) => {
                    crate::coverage::record_probe(
                        &mut db.workspace,
                        id,
                        host,
                        &ip.to_string(),
                        port,
                        crate::scan_runtime::Probe {
                            state: match outcome {
                                "responded" => "open",
                                "refused" => "closed",
                                "no_response" => "no_response",
                                _ => "error",
                            }
                            .into(),
                            reason,
                            attempts: attempt,
                            rtt_ms: (attempt == 1
                                && (outcome == "responded" || outcome == "refused"))
                                .then_some(elapsed.as_secs_f64() * 1000.0),
                        },
                    );
                    if outcome == "responded" {
                        record_open_endpoint(&mut db, id, host, *ip, port);
                    }
                }
                Err(error) => {
                    *failure.lock().unwrap() = Some(error);
                    return;
                }
            }
            if let Err(error) = add_checked(store, id) {
                *failure.lock().unwrap() = Some(error);
                return;
            }
        }
    };
    thread::scope(|scope| {
        let mut handles = Vec::new();
        while index.load(Ordering::Relaxed) < total || workers.load(Ordering::Acquire) > 0 {
            if failure.lock().unwrap().is_some() || !wait_until_runnable(store, id) {
                break;
            }
            let desired = pacing
                .as_ref()
                .map_or(settings.socket_concurrency, |control| control.concurrency())
                .clamp(1, 1024)
                .min(total);
            while workers.load(Ordering::Acquire) < desired && index.load(Ordering::Relaxed) < total
            {
                workers.fetch_add(1, Ordering::Release);
                match thread::Builder::new()
                    .name("scan-socket".into())
                    .spawn_scoped(scope, worker)
                {
                    Ok(handle) => handles.push(handle),
                    Err(error) => {
                        workers.fetch_sub(1, Ordering::Release);
                        *failure.lock().unwrap() = Some(format!("Start socket worker: {error}"));
                        if let Some(control) = &pacing {
                            control.signal("failed");
                        }
                        break;
                    }
                }
            }
            let mut slot = 0;
            while slot < handles.len() {
                if handles[slot].is_finished() {
                    if handles.swap_remove(slot).join().is_err() {
                        *failure.lock().unwrap() =
                            Some("A socket worker exited unexpectedly".into());
                        if let Some(control) = &pacing {
                            control.signal("failed");
                        }
                    }
                } else {
                    slot += 1;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    if let Some(cadence) = &cadence {
        lock_store(store)?.event(format!("Task {id}: adaptive socket cadence finished at {} connection starts/second; configured ceiling {}",cadence.rate(),settings.scan_rate));
    }
    let mut open = open.into_inner().unwrap();
    open.sort_by(|left, right| left.host.cmp(&right.host).then(left.port.cmp(&right.port)));
    Ok(open)
}

#[allow(clippy::too_many_arguments)]
fn analyze_open(
    store: &SharedStore,
    id: &str,
    open: &[OpenPort],
    settings: &Settings,
    task: &Task,
    custom_rules: &[crate::vulnerability::ExposureRule],
    vulnerability_intel: &crate::nvd_mirror::Snapshot,
    osv_cache: &std::path::Path,
) -> Result<(), String> {
    let assessments = task.assessments;
    let rule_ids: Option<&[String]> = None;
    if open.is_empty() {
        return Ok(());
    }
    let phase_name = if settings.deep_analysis {
        "service analysis"
    } else {
        "open ports"
    };
    {
        let mut db = lock_store(store)?;
        if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
            task.phase = format!("{phase_name} · 0/{}", open.len());
        }
    }
    let index = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let failure = Mutex::new(None::<String>);
    thread::scope(|scope| {
        for _ in 0..settings.workers.max(1) {
            let index = &index;
            let done = &done;
            let failure = &failure;
            let pacing = crate::scan_runtime::live::current();
            scope.spawn(move || {
                let _pacing = crate::scan_runtime::live::enter(pacing);
                loop {
                    if !wait_until_runnable(store, id) || failure.lock().unwrap().is_some() {
                        return;
                    }
                    let current = index.fetch_add(1, Ordering::Relaxed);
                    let Some(endpoint) = open.get(current) else {
                        return;
                    };
                    let address = SocketAddr::new(endpoint.ip, endpoint.port);
                    // Assets are the canonical record for a confirmed live target. The
                    // discovery phase normally registers the endpoint already; this
                    // idempotent call also covers resumed, appended and direct-analysis
                    // paths so findings and captures always reference an existing asset.
                    if let Ok(mut db) = lock_store(store) {
                        record_open_endpoint(&mut db, id, &endpoint.host, endpoint.ip, endpoint.port);
                    }
                    let target =
                        crate::targets::Target::parse(&endpoint.host).expect("validated target");
                    let mut service = match probe(
                        address,
                        &endpoint.host,
                        Duration::from_millis(settings.timeout_ms),
                        &task.network_interface,
                        &task.http_proxy,
                        &mut || wait_until_runnable(store, id),
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    };
                    // `endpoint` is here because discovery already completed a TCP
                    // handshake, so a lost verification connect must not delete a
                    // proven open port.
                    if service.is_none() {
                        service = Some(unverified_open_service(endpoint.port));
                    }
                    // Screenshot first when a web application is detected, before fingerprint work.
                    if let Some(service) = service.as_mut()
                        && settings.deep_analysis
                        && !service.web_pages.is_empty()
                    {
                        if let Err(error) =
                            upsert_service(store, id, &endpoint.host, service.clone())
                        {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                        if let Err(error) = crate::web::capture_service_pages(
                            store,
                            id,
                            &endpoint.host,
                            service.port,
                        ) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                        if let Ok(db) = lock_store(store)
                            && let Some(pages) = db
                                .workspace
                                .tasks
                                .iter()
                                .find(|task| task.id == id)
                                .and_then(|task| {
                                    task.assets
                                        .iter()
                                        .find(|asset| asset.host == endpoint.host)
                                        .and_then(|asset| {
                                            asset
                                                .services
                                                .iter()
                                                .find(|entry| entry.port == service.port)
                                        })
                                })
                                .map(|entry| entry.web_pages.clone())
                        {
                            service.web_pages = pages;
                        }
                    }
                    if let Some(service) = service.as_mut()
                        && settings.deep_analysis
                    {
                        if task.advanced.extended_checks
                            && target.scheme.is_none()
                            && service.web_pages.is_empty()
                            && !(task.advanced.exclude_printers
                                && crate::net_policy::is_printer_port(service.port))
                        {
                            let detected = crate::service_probe::run(
                                address,
                                &target.host,
                                &task.network_interface,
                                Duration::from_millis(settings.timeout_ms),
                                &service.fingerprint,
                                || wait_until_runnable(store, id),
                            );
                            crate::service_detect::merge(&mut service.fingerprint, detected);
                            if let Some(name) = &service.fingerprint.service_name {
                                service.name = name.clone();
                                service.basis = "Validated native protocol identification".into();
                            }
                        }
                        let greeting = service.fingerprint.clone();
                        service.fingerprint = crate::fingerprint::enrich_on(
                            &endpoint.host,
                            address,
                            service,
                            &task.network_interface,
                        );
                        crate::service_detect::merge(&mut service.fingerprint, greeting);
                        service.fingerprint.resolved_address=Some(address.ip().to_string());
                        if let Some(certificate) = &service.fingerprint.certificate {
                            let row = crate::native_certificate::metadata(certificate);
                            service.fingerprint.protocol_checks.retain(|prior| prior.id != row.id);
                            service.fingerprint.protocol_checks.push(row);
                            if !task.advanced.known_tls_fingerprints.is_empty() {
                                let row = crate::native_known_keys::assess(certificate,&task.advanced.known_tls_fingerprints);
                                service.fingerprint.protocol_checks.retain(|prior|prior.id!=row.id);
                                service.fingerprint.protocol_checks.push(row);
                            }
                        }

                        if task.advanced.extended_checks
                            && let Some(row) = crate::native_address::assess(address.ip())
                        {
                            service.fingerprint.protocol_checks.push(row);
                        }
                        if task.advanced.os_fingerprinting
                            && let Some(stack) = &endpoint.tcp_stack
                        {
                            service.fingerprint.tcp_stack = Some(stack.clone());
                            if service.fingerprint.operating_system.is_none()
                                && let Some(guess) =
                                    crate::advanced::infer_os(std::slice::from_ref(stack))
                            {
                                service.fingerprint.operating_system = Some(format!(
                                    "{} (low-confidence network-stack estimate)",
                                    guess.family
                                ));
                                service.fingerprint.os_confidence = "unverified_hint".into();
                                service.fingerprint.evidence.extend(guess.evidence);
                            }
                        }
                        if let Some(name) = &service.fingerprint.service_name {
                            service.name = name.clone();
                        }
                        crate::identification::apply_options(
                            &mut service.fingerprint,
                            &task.advanced,
                        );
                        let printer_skip = task.advanced.exclude_printers
                            && (crate::net_policy::is_printer_port(service.port)
                                || crate::net_policy::is_printer_device(
                                    service.fingerprint.device_class.as_deref(),
                                    &service.name,
                                ));
                        if printer_skip {
                            service.basis = format!(
                                "{}; printer exclusion skipped deep exposure probes",
                                service.basis
                            );
                        }
                        if assessments && !printer_skip && task.advanced.web_scanner.enabled {
                            if let Ok(mut db) = lock_store(store)
                                && let Some(running) = db.workspace.tasks.iter_mut().find(|candidate| candidate.id == id) {
                                running.phase = format!("web scan · {}:{}", endpoint.host, address.port());
                            }
                            service.fingerprint.web_scans.clear();
                            let mut schemes = std::collections::BTreeSet::new();
                            for page in &service.web_pages {
                                if !schemes.insert(page.scheme.clone()) || !wait_until_runnable(store,id) {continue;}
                                if !task.advanced.web_scanner.sessions.is_empty() && target.scheme.as_deref()!=Some(&page.scheme) {continue;}
                                let registry=match lock_store(store) {Ok(db)=>db.web_sessions.clone(),Err(_)=>{eprintln!("Native web session context unavailable: workspace lock failed");break;}};
                                let reports=crate::web_scanner::run_contexts(
                                    crate::web_scanner::RunRequest {endpoint:crate::native_wire::Endpoint {address, host:&target.host, interface:&task.network_interface, tls:page.scheme=="https"},seed:&target.path,restricted:target.scheme.is_some(),proxy:&task.http_proxy,config:&task.advanced.web_scanner},
                                    &registry,&|source|crate::web_sessions::binding_live(store,source),&mut ||wait_until_runnable(store,id),
                                );
                                service.fingerprint.web_scans.extend(reports);
                            }
                        }
                        if assessments && !printer_skip && wait_until_runnable(store, id) {
                            let mut config = crate::safe_scan::Config::default();
                            if let Some(protocol) =
                                crate::service_detect::assessment_hint(&service.name)
                            {
                                config.port_hints.insert(service.port, protocol);
                            }
                            let hint = crate::safe_scan::hint(service.port, &config);
                            if target.scheme.is_none()
                                && hint != crate::safe_scan::Protocol::Unknown
                            {
                                let mut native = crate::safe_scan::Native::new(
                                    address,
                                    &endpoint.host,
                                    &task.network_interface,
                                );
                                let mut observation =
                                    crate::safe_scan::assess(service.port, &config, &mut native);
                                observation.resolved_address = endpoint.ip.to_string();
                                service.fingerprint.safe_observation = Some(observation);
                            }
                            if task.advanced.extended_checks
                                && task.http_proxy.is_empty()
                                && (service.web_pages.iter().any(|page| page.scheme == "https")
                                    || service.fingerprint.certificate.is_some()
                                    || service
                                        .fingerprint
                                        .service_detection
                                        .as_ref()
                                        .is_some_and(|value| value.transport == "tls"))
                            {
                                let tls_rows = crate::protocol_checks::tls(
                                    address,
                                    &target.host,
                                    &task.network_interface,
                                    Duration::from_millis(settings.timeout_ms),
                                    || wait_until_runnable(store, id),
                                );
                                service.fingerprint.protocol_checks.extend(tls_rows);
                                service.fingerprint.protocol_checks.extend(crate::native_cipher_inventory::probe_on(
                                    crate::native_wire::Endpoint { address, host:&target.host,interface:&task.network_interface,tls:true },
                                    Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                ));
                                service
                                    .fingerprint
                                    .protocol_checks
                                    .push(crate::native_alpn::run(
                                        address,
                                        &target.host,
                                        &task.network_interface,
                                        Duration::from_millis(settings.timeout_ms),
                                        || wait_until_runnable(store, id),
                                    ));
                                service.fingerprint.protocol_checks.push(crate::native_npn::run(
                                    crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: true },
                                    Duration::from_millis(settings.timeout_ms), &mut || wait_until_runnable(store,id),
                                ));
                                if crate::native_sslv2::applicable(service, &task.http_proxy) {
                                    let row = crate::native_sslv2::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: true,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-sslv2",
                                            "SSLv2 hello assessment",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(row);
                                    let row = crate::native_sslv2_drown::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: true,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-sslv2-drown",
                                            "SSLv2 DROWN-related weak cipher advertisement",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                // Same selected-TLS applicability as the SSLv2 hello check:
                                // observed implicit TLS or successful HTTPS, no configured
                                // proxy. Each legacy-TLS observation is recorded separately.
                                if crate::native_sslv2::applicable(service, &task.http_proxy) {
                                    let row = crate::native_sslv3_cbc::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: true,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-sslv3-cbc",
                                            "SSLv3 CBC offer and selection assessment",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                if crate::native_sslv2::applicable(service, &task.http_proxy) {
                                    let row = crate::native_heartbleed::run(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: true },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ).unwrap_or_else(|error| crate::native_wire::failed("native-ssl-heartbleed", "TLS heartbeat over-read assessment", error));
                                    service.fingerprint.protocol_checks.push(row);
                                    let row = crate::native_ticketbleed::run(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: true },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ).unwrap_or_else(|error| crate::native_wire::failed("native-tls-ticketbleed", "Ticketbleed assessment", error));
                                    service.fingerprint.protocol_checks.push(row);
                                    let row = crate::native_ccs_injection::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: true,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-ccs-injection",
                                            "Early ChangeCipherSpec acceptance assessment",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(row);
                                }
                            }
                            if task.advanced.extended_checks
                                && task.http_proxy.is_empty()
                                && let Some(scheme) = service
                                    .web_pages
                                    .first()
                                    .map(|page| page.scheme.clone())
                                    .or_else(|| {
                                        service
                                            .fingerprint
                                            .service_detection
                                            .as_ref()
                                            .filter(|value| {
                                                value.status == "confirmed"
                                                    && value.protocol == "HTTP"
                                            })
                                            .map(|value| {
                                                if value.transport == "tls" {
                                                    "https"
                                                } else {
                                                    "http"
                                                }
                                                .into()
                                            })
                                    })
                            {
                                let mut rows = crate::native_http::run(
                                    address,
                                    &endpoint.host,
                                    &scheme,
                                    &task.network_interface,
                                    Duration::from_millis(settings.timeout_ms),
                                    !task.advanced.exclude_printers,
                                    || wait_until_runnable(store, id),
                                );
                                if task.advanced.http_readonly_vulnerability_checks {
                                    rows.extend(crate::native_http_readonly_vulns::run(
                                        crate::native_wire::Endpoint{address,host:&target.host,interface:&task.network_interface,tls:scheme=="https"},
                                        Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                    ));
                                    rows.extend(crate::native_http_elasticsearch_version::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: scheme == "https",
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                let http_endpoint = crate::native_wire::Endpoint {
                                    address,
                                    host: &target.host,
                                    interface: &task.network_interface,
                                    tls: scheme == "https",
                                };
                                if task.advanced.http_put_probe {
                                    rows.extend(crate::native_http_put::run(
                                        http_endpoint,
                                        &task.advanced.http_put_path,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                if task.advanced.http_mutation_checks {
                                    rows.extend(crate::native_http_wp_rest_date::run(
                                        http_endpoint,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                    rows.extend(crate::native_http_struts_content_type::run(
                                        http_endpoint,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                if task.advanced.fuzz_checks {
                                    rows.extend(crate::native_fuzz_checks::run_http(
                                        http_endpoint,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                if task.advanced.exploit_checks {
                                    rows.extend(crate::native_exploit_http::run(
                                        http_endpoint,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                if task.advanced.intrusive_mutation {
                                    rows.extend(crate::native_http_rfi_spider::run(
                                        http_endpoint,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                    rows.extend(crate::native_http_sql_injection::run(
                                        http_endpoint,
                                        &task.advanced.http_sql_injection_path,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                if task.advanced.disruption_checks {
                                    rows.extend(crate::native_http_slowloris_check::run(
                                        http_endpoint,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                if task.advanced.secret_extraction {
                                    rows.extend(crate::native_http_domino_enum_passwords::run(
                                        http_endpoint,
                                        &task.audit,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    ));
                                }
                                rows.extend(crate::native_http_legacy::run(
                                    crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                    &task.advanced.http_metadata_paths, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                ));
                                rows.extend(crate::native_http_resources::complete_with_vhosts(
                                    crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                    &task.advanced.http_metadata_paths, &task.advanced.http_virtual_hosts, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                ));
                                if task.advanced.extended_checks {
                                    let capability = crate::native_http2::probe(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                        Duration::from_millis(settings.timeout_ms),
                                        || wait_until_runnable(store, id),
                                    );
                                    rows.push(crate::native_http2::observation(&capability));
                                }
                                rows.extend(crate::native_http_resources::run(
                                    crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                    &task.advanced.http_metadata_paths, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                ));
                                rows.extend(crate::native_http_fetch::run(
                                    crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                    &task.advanced.http_metadata_paths, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                ));
                                if target.scheme.is_some() {
                                    rows.extend(crate::native_redirect_query::run(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                        &target.path, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                    ));
                                }
                                if crate::native_flume::applicable(service.port, &target.path) {
                                    rows.extend(crate::native_flume::run(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                        Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                    ));
                                }
                                for inspect in [crate::native_drupal_manifest::run, crate::native_obix_about::run, crate::native_sap_navigation::run] {
                                    rows.extend(inspect(
                                        crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:scheme=="https"},
                                        &task.advanced.http_metadata_paths,Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                    ));
                                }
                                rows.extend(crate::native_dicomweb::run(
                                    crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:scheme=="https"},
                                    Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                ));
                                rows.extend(crate::native_aspnet_trace::run(
                                    crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:scheme=="https"},
                                    Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                ));
                                rows.extend(crate::native_http_trace::run(
                                    crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:scheme=="https"},
                                    Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                ));
                                rows.extend(crate::native_http_waf::run(
                                    crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:scheme=="https"},
                                    Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                ));
                                rows.extend(crate::native_http_vhosts::run(
                                    crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: scheme == "https" },
                                    &task.advanced.http_virtual_hosts, &task.exclusions, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                ));
                                service.fingerprint.protocol_checks.append(&mut rows);
                                if target.scheme.is_none() && scheme == "https" {
                                    let row = crate::native_sstp::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &endpoint.host,
                                            interface: &task.network_interface,
                                            tls: true,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-sstp-discover",
                                            "SSTP HTTPS-layer acceptance assessment",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                if scheme == "https"
                                    && (target.scheme.is_none()
                                        || (target.scheme.as_deref() == Some("https")
                                            && crate::native_iphttps::selected(&target.path)))
                                {
                                    let row = crate::native_iphttps::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: true,
                                        },
                                        target.scheme.as_ref().map(|_| target.path.as_str()),
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-iphttps-discover",
                                            "IP-HTTPS-compatible HTTP-layer advertisements",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                // Some application servers share their HTTP listener with T3.
                                if target.scheme.is_none() && matches!(address.port(), 7001..=7003)
                                {
                                    let mut rows = crate::native_inventory::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: scheme == "https",
                                        },
                                        "T3",
                                        Duration::from_millis(settings.timeout_ms),
                                        || wait_until_runnable(store, id),
                                    );
                                    service.fingerprint.protocol_checks.append(&mut rows);
                                }
                            }
                            if task.advanced.extended_checks
                                && target.scheme.is_none()
                                && service.web_pages.is_empty()
                            {
                                let secure = service
                                    .fingerprint
                                    .service_detection
                                    .as_ref()
                                    .is_some_and(|value| value.transport == "tls");
                                let mut inventory_rows = crate::native_inventory::run_configured(
                                    crate::native_wire::Endpoint {
                                        address,
                                        host: &target.host,
                                        interface: &task.network_interface,
                                        tls: secure,
                                    },
                                    service.fingerprint.service_name.as_deref().unwrap_or(""),
                                    &task.advanced, &crate::model::parse_ports(&task.ports).unwrap_or_default(), &task.audit,
                                    Duration::from_millis(settings.timeout_ms),
                                    || wait_until_runnable(store, id),
                                );
                                if service.fingerprint.service_name.is_none()
                                    && let Some(protocol) =
                                        crate::native_inventory::confirmed_protocol(&inventory_rows)
                                {
                                    service.fingerprint.service_name = Some(protocol.into());
                                    service.name = protocol.into();
                                    service.basis = "Validated native protocol assessment".into();
                                }
                                if let Some(transport) = crate::native_inventory::confirmed_transport(&inventory_rows)
                                    && let Some(protocol) = crate::native_inventory::confirmed_protocol(&inventory_rows) {
                                    let detection = service.fingerprint.service_detection.get_or_insert_default();
                                    detection.protocol = protocol.into();
                                    detection.transport = transport.into();
                                    detection.status = "confirmed".into();
                                    detection.evidence = "A live native application response validated the protocol and pinned transport; details are retained in protocol assessments".into();
                                }
                                service
                                    .fingerprint
                                    .protocol_checks
                                    .append(&mut inventory_rows);
                                // Owned copy: later native checks may refine the service name.
                                let mut identified = service
                                    .fingerprint
                                    .service_name
                                    .clone()
                                    .unwrap_or_else(|| service.name.clone());
                                if task.advanced.mms_identify
                                    && service.port == 102
                                    && service.fingerprint.service_name.is_none()
                                    && !service.fingerprint.protocol_checks.iter().any(|r|r.id=="native-s7-info" && r.status=="observed") {
                                    let row = crate::native_mms::run(
                                        crate::native_wire::Endpoint{address,host:&target.host,interface:&task.network_interface,tls:secure},
                                        Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                    );
                                    if row.status == "observed" {
                                        // A positive bounded association/Identify is validated protocol
                                        // evidence and overrides the unclassified port-102 hint.
                                        service.fingerprint.service_name = Some("MMS".into());
                                        service.name = "MMS".into();
                                        service.basis = "Validated native MMS association/Identify advertisement".into();
                                        let detection = service.fingerprint.service_detection.get_or_insert_default();
                                        detection.protocol = "MMS".into();
                                        detection.transport = if secure { "tls" } else { "tcp" }.into();
                                        detection.status = "confirmed".into();
                                        detection.evidence = "A live bounded MMS association and Identify response validated the protocol; details are retained in protocol assessments".into();
                                        identified = "MMS".into();
                                    }
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                if matches!(identified.to_ascii_uppercase().as_str(),"DNS"|"DNS-TLS") || service.port == 53 {
                                    let mut rows = crate::native_dns_cache::run(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: secure },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    );
                                    service.fingerprint.protocol_checks.append(&mut rows);
                                }
                                if (identified.eq_ignore_ascii_case("DNS") || service.port == 53)
                                    && !task.advanced.dns_zone.is_empty()
                                {
                                    let mut rows = crate::native_dns_zone::run(
                                        crate::native_wire::Endpoint {
                                            address, host: &target.host,
                                            interface: &task.network_interface, tls: secure,
                                        },
                                        &task.advanced.dns_zone,
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    );
                                    service.fingerprint.protocol_checks.append(&mut rows);
                                }
                                if matches!(identified.to_ascii_uppercase().as_str(),"LDAP"|"LDAPS") && !task.advanced.ldap_search_base.is_empty() {
                                    let row=crate::native_ldap_search::run(
                                        crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: secure || identified.eq_ignore_ascii_case("LDAPS") || matches!(service.port,636|3269) },
                                        &task.advanced.ldap_search_base, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                    );
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                if matches!(identified.to_ascii_uppercase().as_str(),"SOCKS"|"SOCKS5") && !task.advanced.socks_echo_target.is_empty() {
                                    let row=crate::native_socks_echo::run(
                                        crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:secure},
                                        &task.advanced.socks_echo_target, &task.exclusions, Duration::from_millis(settings.timeout_ms), &mut ||wait_until_runnable(store,id),
                                    );
                                    service.fingerprint.protocol_checks.push(row);
                                }
                                if task.advanced.afp_guest_inventory && identified.eq_ignore_ascii_case("AFP")
                                    && let Some(status) = service.fingerprint.protocol_checks.iter().find(|r|r.id == "native-afp-server-info")
                                {
                                    let endpoint = crate::native_wire::Endpoint { address, host: &target.host, interface: &task.network_interface, tls: secure };
                                    let volumes = crate::native_afp_volumes::run(
                                        endpoint,
                                        status, Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store,id),
                                    );
                                    let listing = crate::native_afp_ls::run(
                                        endpoint,
                                        status, Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store,id),
                                    );
                                    service.fingerprint.protocol_checks.push(volumes);
                                    service.fingerprint.protocol_checks.push(listing);
                                }
                                if identified.eq_ignore_ascii_case("SSH")
                                    || (service.fingerprint.service_name.is_none()
                                        && service.port == 22)
                                {
                                    let mut rows = crate::native_ssh::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: secure,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        || wait_until_runnable(store, id),
                                    );
                                    service.fingerprint.protocol_checks.append(&mut rows);
                                    let hostkey = crate::native_ssh_hostkey::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: secure,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-ssh-hostkey",
                                            "SSH server host-key fingerprint and possession proof",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(hostkey);
                                    service.fingerprint.protocol_checks.extend(crate::native_ssh_userauth::run(
                                        crate::native_wire::Endpoint {address,host:&target.host,interface:&task.network_interface,tls:secure},
                                        &task.advanced.ssh_userauth_username,&task.advanced.ssh_userauth_public_key,&task.advanced.ssh_userauth_hostkey,
                                        Duration::from_millis(settings.timeout_ms),&mut ||wait_until_runnable(store,id),
                                    ));
                                    if task.advanced.execution_checks
                                        && !task.advanced.execution_command.is_empty()
                                    {
                                        service.fingerprint.protocol_checks.extend(
                                            crate::native_ssh_run::run(
                                                crate::native_wire::Endpoint {
                                                    address,
                                                    host: &target.host,
                                                    interface: &task.network_interface,
                                                    tls: secure,
                                                },
                                                &task.audit,
                                                &task.advanced.execution_command,
                                                &task.advanced.ssh_userauth_hostkey,
                                                Duration::from_millis(settings.timeout_ms),
                                                &mut || wait_until_runnable(store, id),
                                            ),
                                        );
                                    }
                                    let legacy = crate::native_ssh1::run(
                                        crate::native_wire::Endpoint {
                                            address,
                                            host: &target.host,
                                            interface: &task.network_interface,
                                            tls: secure,
                                        },
                                        Duration::from_millis(settings.timeout_ms),
                                        &mut || wait_until_runnable(store, id),
                                    )
                                    .unwrap_or_else(|error| {
                                        crate::native_wire::failed(
                                            "native-sshv1",
                                            "Legacy SSH protocol assessment",
                                            error,
                                        )
                                    });
                                    service.fingerprint.protocol_checks.push(legacy);
                                }
                                if service
                                    .fingerprint
                                    .service_detection
                                    .as_ref()
                                    .is_none_or(|value| value.transport != "tls")
                                {
                                    let mut rows = crate::native_starttls::run(
                                        address,
                                        &service.name,
                                        &target.host,
                                        &task.network_interface,
                                        Duration::from_millis(settings.timeout_ms),
                                        || wait_until_runnable(store, id),
                                    );
                                    service.fingerprint.protocol_checks.append(&mut rows);
                                }
                                let mut rows = crate::native_datastore::run(
                                    address,
                                    &task.network_interface,
                                    Duration::from_millis(settings.timeout_ms),
                                    service
                                        .fingerprint
                                        .service_detection
                                        .as_ref()
                                        .filter(|value| value.status == "confirmed")
                                        .map_or("", |value| value.protocol.as_str()),
                                    &target.host,
                                    service.fingerprint.service_detection.as_ref().is_some_and(
                                        |value| {
                                            value.transport == "tls" && value.status == "confirmed"
                                        },
                                    ),
                                    || wait_until_runnable(store, id),
                                );
                                service.fingerprint.protocol_checks.append(&mut rows);
                            }
                            if target.scheme.is_none() {
                                crate::web::probe_exposures(
                                    service,
                                    address,
                                    &target.host,
                                    Duration::from_millis(settings.timeout_ms),
                                    rule_ids,
                                    &task.http_proxy,
                                );
                            }
                        }
                    }

                    if task.advanced.extended_checks && task.http_proxy.is_empty()
                        && let Some(service) = service.as_mut()
                        && !(task.advanced.exclude_printers && crate::net_policy::is_printer_port(service.port)) {
                        let Ok(target) = crate::targets::Target::parse(&endpoint.host) else { continue; };
                        let tls = target.scheme.as_deref() == Some("https")
                            || service.fingerprint.service_detection.as_ref().is_some_and(|d| d.transport == "tls" && d.status == "confirmed")
                            || service.web_pages.iter().any(|p| p.scheme == "https")
                            || matches!(service.port, 2281) || (task.advanced.sap_control && service.port >= 50000 && service.port % 100 == 14);
                        for result in crate::auxiliary_discovery::run(crate::native_wire::Endpoint {
                            address: SocketAddr::new(endpoint.ip, service.port), host: &target.host,
                            interface: &task.network_interface, tls,
                        }, &target, &task.advanced, Duration::from_millis(settings.timeout_ms),
                            &mut || wait_until_runnable(store, id)) {
                            result.apply(&mut service.fingerprint);
                        }
                        if let Some(name) = &service.fingerprint.service_name { service.name = name.clone(); }
                        crate::identification::fuse_identity(&mut service.fingerprint);
                    }

                    let mut osv_findings = Vec::new();
                    let mut osv_error = None;
                    if assessments && let Some(service) = service.as_ref() {
                        let printer_skip = task.advanced.exclude_printers
                            && (crate::net_policy::is_printer_port(service.port)
                                || crate::net_policy::is_printer_device(
                                    service.fingerprint.device_class.as_deref(),
                                    &service.name,
                                ));
                        if !printer_skip
                            && !crate::osv::packages_from_fingerprint(&service.fingerprint)
                                .is_empty()
                        {
                            let mut budget =
                                crate::osv::QueryBudget::new(osv_cache.to_path_buf(), 8);
                            match crate::osv::analyze(&endpoint.host, service, &mut budget) {
                                Ok(mut findings) => {
                                    crate::epss::apply_epss_all(
                                        &mut findings,
                                        &vulnerability_intel.epss_scores,
                                    );
                                    osv_findings = findings;
                                }
                                Err(error) => osv_error = Some(error),
                            }
                        }
                    }
                    // Network work (including vendor catalog probes) runs before the
                    // workspace lock is taken, so pacing/peer waits never serialize
                    // other workers or API access. Results are merged afterwards.
                    let mut vendor_observation = None;
                    if assessments
                        && let Some(service) = service.as_ref()
                    {
                        let printer_skip = task.advanced.exclude_printers
                            && (crate::net_policy::is_printer_port(service.port)
                                || crate::net_policy::is_printer_device(
                                    service.fingerprint.device_class.as_deref(),
                                    &service.name,
                                ));
                        if !printer_skip && crate::vendor_catalog::probe::eligible(service) {
                            let tls = service
                                .web_pages
                                .iter()
                                .any(|page| page.scheme == "https")
                                || (service.name.eq_ignore_ascii_case("HTTPS"))
                                || matches!(service.port, 443 | 8443 | 9443);
                            vendor_observation = crate::vendor_catalog::probe::run(
                                crate::native_wire::Endpoint {
                                    address,
                                    host: &endpoint.host,
                                    interface: &task.network_interface,
                                    tls,
                                },
                                service,
                                settings.timeout_ms,
                                &mut || wait_until_runnable(store, id),
                            );
                        }
                    }
                    let mut db = match lock_store(store) {
                        Ok(db) => db,
                        Err(error) => {
                            if let Ok(mut failure) = failure.lock() {
                                *failure = Some(error);
                            }
                            return;
                        }
                    };
                    let detectors_complete = osv_error.is_none();
                    if let Some(error) = osv_error {
                        db.event(format!("Task {id}: OSV package lookup skipped: {error}"));
                    }
                    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id)
                    else {
                        return;
                    };
                    let finished = done.fetch_add(1, Ordering::Relaxed) + 1;
                    // Stop/failed must not keep mutating assets or findings. A pause
                    // keeps the already-collected endpoint result instead of discarding
                    // transport work that completed before the pause took effect.
                    if !matches!(task.status.as_str(), "running" | "paused") {
                        return;
                    }
                    task.phase = format!("{phase_name} · {finished}/{}", open.len());
                    if let Some(mut service) = service {
                        let port = service.port;
                        let printer_skip = task.advanced.exclude_printers
                            && (crate::net_policy::is_printer_port(port)
                                || crate::net_policy::is_printer_device(
                                    service.fingerprint.device_class.as_deref(),
                                    &service.name,
                                ));
                        if assessments && !printer_skip {
                            // Corroborate an already named application version through
                            // catalog digests that were collected outside the lock.
                            let mut vendor_hashes = std::collections::BTreeMap::new();
                            if let Some(observation) = vendor_observation {
                                vendor_hashes = observation.hashes;
                                if !service
                                    .fingerprint
                                    .protocol_checks
                                    .iter()
                                    .any(|row| row.id == crate::vendor_catalog::probe::ROW_ID)
                                {
                                    service.fingerprint.protocol_checks.push(observation.row);
                                }
                            }
                            let regenerated = {
                                let (mut next, evaluated) = crate::vulnerability::analyze_mandatory_recorded(
                                    &endpoint.host, &service, custom_rules,
                                );
                                service.fingerprint.rule_evaluations = evaluated;
                                next.extend(vulnerability_intel.analyze(&endpoint.host, &service));
                                next.extend(crate::vendor_catalog::analyze_observed(
                                    &endpoint.host,
                                    &service,
                                    &vendor_hashes,
                                ));
                                next.extend(osv_findings);
                                next.extend(crate::safe_scan::findings(&endpoint.host, &service));
                                next.extend(crate::protocol_checks::findings(
                                    &endpoint.host,
                                    &service,
                                ));
                                next.extend(crate::web_scanner::findings(&endpoint.host, &service));
                                merge_cve_findings(next)
                            };
                            if task.append_mode {
                                crate::scan_reconcile::merge_append_findings(
                                    &mut task.findings,
                                    &endpoint.host,
                                    port,
                                    regenerated,
                                    detectors_complete,
                                );
                            } else {
                                task.findings.extend(regenerated);
                            }
                        }
                        crate::protocol_checks::bound(&mut service.fingerprint.protocol_checks);
                        if let Some(asset) = task
                            .assets
                            .iter_mut()
                            .find(|asset| asset.host == endpoint.host)
                        {
                            merge_service_discovery_metadata(&mut service, &asset.discovery);
                            if let Some(existing) =
                                asset.services.iter_mut().find(|entry| entry.port == port)
                            {
                                let prior_pages = existing.web_pages.clone();
                                let prior_captures = existing.desktop_captures.clone();
                                crate::web_scanner::retain_previous(&mut service.fingerprint.web_scans,&existing.fingerprint.web_scans);
                                *existing = service;
                                merge_web_page_screenshots(&mut existing.web_pages, &prior_pages);
                                for capture in prior_captures {
                                    if !existing.desktop_captures.iter().any(|current| current.kind == capture.kind) {
                                        existing.desktop_captures.push(capture);
                                    }
                                }
                            } else {
                                asset.services.push(service);
                            }
                            asset.services.sort_by_key(|service| service.port);
                        } else {
                            task.assets.push(Asset {
                                host: endpoint.host.clone(),
                                services: vec![service],
                                notes: String::new(),
                                tags: String::new(),
                                discovery: Default::default(),
                            });
                            task.assets
                                .sort_by(|left, right| left.host.cmp(&right.host));
                        }
                    }
                    db.task_progress(id);
                    let snapshot = if finished.is_multiple_of(32) {
                        db.prepare_progress()
                    } else { Ok(None) };
                    drop(db);
                    if let Err(error) = snapshot.and_then(|snapshot| snapshot.map_or(Ok(()), |snapshot| snapshot.commit())) {
                        *failure.lock().unwrap() = Some(error);
                        return;
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    if task.audit.enabled {
        audit_discovered_services(store, id, &task.audit)?;
    }
    if settings.deep_analysis && wait_until_runnable(store, id) {
        let endpoints = open
            .iter()
            .map(|endpoint| {
                (
                    (endpoint.host.clone(), endpoint.port),
                    SocketAddr::new(endpoint.ip, endpoint.port),
                )
            })
            .collect();
        crate::desktop_capture::capture_services(
            store,
            id,
            &endpoints,
            Duration::from_secs(12),
            &mut || wait_until_runnable(store, id),
        )?;
    }
    Ok(())
}

fn merge_service_discovery_metadata(service: &mut Service, discovery: &crate::advanced::Report) {
    let Some(row) = service
        .fingerprint
        .protocol_checks
        .iter_mut()
        .find(|row| row.id == "native-mssql-instance-inventory")
    else {
        return;
    };
    let values: Vec<_> = discovery
        .udp
        .iter()
        .filter(|observation| {
            observation.port == 1434
                && observation.status == "responded"
                && observation.protocol.contains("SQL")
        })
        .flat_map(|observation| &observation.records)
        .filter(|record| {
            record.name.starts_with("instance_") && record.name.ends_with("_advertisement")
        })
        .take(16)
        .map(|record| {
            if record.value.len() > 480 {
                format!(
                    "{} (full value in asset discovery)",
                    record.value.chars().take(450).collect::<String>()
                )
            } else {
                record.value.clone()
            }
        })
        .collect();
    if !values.is_empty() {
        row.details.insert(
            "Selected-peer SQL Browser advertisements (unverified)".into(),
            values,
        );
    }
}

/// Surface an open endpoint as soon as discovery finds it.
///
/// Analysis runs only after discovery completes; without this placeholder the
/// operator sees an empty asset list for the whole discovery phase. Analysis
/// later replaces the placeholder service through the normal upsert path.
fn record_open_endpoint(db: &mut Store, id: &str, host: &str, ip: IpAddr, port: u16) {
    let Some(task) = db
        .workspace
        .tasks
        .iter_mut()
        .find(|task| task.id == id && matches!(task.status.as_str(), "running" | "paused"))
    else {
        return;
    };
    let asset = match task.assets.iter_mut().find(|asset| asset.host == host) {
        Some(asset) => asset,
        None => {
            task.assets.push(Asset {
                host: host.into(),
                services: Vec::new(),
                notes: String::new(),
                tags: String::new(),
                discovery: crate::advanced::Report {
                    address: Some(ip.to_string()),
                    ..Default::default()
                },
            });
            task.assets
                .sort_by(|left, right| left.host.cmp(&right.host));
            task.assets
                .iter_mut()
                .find(|asset| asset.host == host)
                .expect("just inserted asset")
        }
    };
    if asset.services.iter().any(|service| service.port == port) {
        return;
    }
    asset.services.push(Service {
        port,
        protocol: "tcp".into(),
        name: "unknown".into(),
        evidence: "TCP connection accepted; service not yet identified".into(),
        basis: "Open TCP port".into(),
        web_pages: Vec::new(),
        desktop_captures: Vec::new(),
        web_probe_error: None,
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: Vec::new(),
    });
    asset.services.sort_by_key(|service| service.port);
}

/// Collapse duplicate CVE findings for one endpoint.
///
/// NVD version matching, the vendor catalog and OSV can all report the same
/// CVE for one service. Keeping every engine's row inflates the report with
/// identical vulnerabilities; the strongest row wins and references,
/// description and exploit metadata are merged.
pub(crate) fn merge_cve_findings(findings: Vec<Finding>) -> Vec<Finding> {
    fn severity_rank(severity: &str) -> u8 {
        match severity {
            "critical" => 5,
            "high" => 4,
            "medium" => 3,
            "low" => 2,
            _ => 1,
        }
    }
    fn confidence_rank(confidence: &str) -> u8 {
        let lower = confidence.to_ascii_lowercase();
        if lower.contains("verified") || lower.contains("confirmed") {
            3
        } else if lower.contains("candidate") {
            1
        } else {
            2
        }
    }
    fn type_rank(finding: &Finding) -> u8 {
        match finding.finding_type.as_str() {
            "version_match_candidate" => 3,
            "vendor_version_candidate" => 2,
            _ => 1,
        }
    }
    fn rank(finding: &Finding) -> (u8, u8, u8, f32) {
        (
            severity_rank(&finding.severity),
            confidence_rank(&finding.confidence),
            type_rank(finding),
            finding.cvss_score.unwrap_or(0.0),
        )
    }
    fn absorb(target: &mut Finding, other: Finding) {
        for reference in other.references {
            if target.references.len() < 8 && !target.references.contains(&reference) {
                target.references.push(reference);
            }
        }
        if target.description.as_deref().is_none_or(str::is_empty)
            && let Some(description) = other.description
            && !description.is_empty()
        {
            target.description = Some(description);
        }
        target.known_exploited |= other.known_exploited;
        if target.cvss_score.is_none() {
            target.cvss_score = other.cvss_score;
        }
        if target.epss_score.is_none() {
            target.epss_score = other.epss_score;
            target.epss_percentile = other.epss_percentile;
        }
    }
    let mut merged: Vec<Finding> = Vec::new();
    let mut positions: std::collections::BTreeMap<(String, u16, String), usize> =
        std::collections::BTreeMap::new();
    for finding in findings {
        let Some(vulnerability_id) = finding.vulnerability_id.clone() else {
            merged.push(finding);
            continue;
        };
        let key = (finding.host.clone(), finding.port, vulnerability_id);
        if let Some(&index) = positions.get(&key) {
            let existing = &mut merged[index];
            if rank(&finding) > rank(existing) {
                let mut replacement = finding;
                absorb(&mut replacement, existing.clone());
                *existing = replacement;
            } else {
                absorb(existing, finding);
            }
            continue;
        }
        positions.insert(key, merged.len());
        merged.push(finding);
    }
    merged
}

fn upsert_service(
    store: &SharedStore,
    id: &str,
    host: &str,
    mut service: Service,
) -> Result<(), String> {
    crate::protocol_checks::bound(&mut service.fingerprint.protocol_checks);
    let mut db = lock_store(store)?;
    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
        return Ok(());
    };
    // A paused task still accepts an endpoint result that was already collected;
    // pausing must not discard completed work or duplicate it on resume.
    if !matches!(task.status.as_str(), "running" | "paused") {
        return Ok(());
    }
    let port = service.port;
    if let Some(asset) = task.assets.iter_mut().find(|asset| asset.host == host) {
        merge_service_discovery_metadata(&mut service, &asset.discovery);
        if let Some(existing) = asset.services.iter_mut().find(|entry| entry.port == port) {
            // Keep screenshots already written by a concurrent capture.
            let prior_pages = existing.web_pages.clone();
            let prior_captures = existing.desktop_captures.clone();
            crate::web_scanner::retain_previous(
                &mut service.fingerprint.web_scans,
                &existing.fingerprint.web_scans,
            );
            *existing = service;
            merge_web_page_screenshots(&mut existing.web_pages, &prior_pages);
            for capture in prior_captures {
                if !existing
                    .desktop_captures
                    .iter()
                    .any(|current| current.kind == capture.kind)
                {
                    existing.desktop_captures.push(capture);
                }
            }
        } else {
            asset.services.push(service);
            asset.services.sort_by_key(|entry| entry.port);
        }
    } else {
        task.assets.push(Asset {
            host: host.into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        task.assets
            .sort_by(|left, right| left.host.cmp(&right.host));
    }
    // Discovery upserts are high-frequency progress: use the coalesced writer so
    // each service does not serialize the whole workspace under the lock.
    let snapshot = db.prepare_progress()?;
    drop(db);
    if let Some(snapshot) = snapshot {
        snapshot.commit()?;
    }
    Ok(())
}

fn audit_discovered_udp_snmp(
    store: &SharedStore,
    id: &str,
    host: &str,
    pinned: IpAddr,
    probes: &[crate::advanced::UdpObservation],
    config: &crate::auth::AuditConfig,
    dictionaries: &std::collections::BTreeMap<String, String>,
) -> Result<(), String> {
    if !config.enabled
        || (!config.protocols.is_empty()
            && !config.protocols.iter().any(|protocol| protocol == "snmp"))
    {
        return Ok(());
    }
    for probe in probes {
        let Some(service) = crate::auth::snmp_udp_service(probe) else {
            continue;
        };
        if !wait_until_runnable(store, id) {
            return Ok(());
        }
        let control = || wait_until_runnable(store, id);
        let progress = |attempt, _protocol: &str| {
            if let Ok(mut db) = lock_store(store)
                && let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id)
            {
                task.phase = format!(
                    "SNMP credential audit · {host}:{} · attempt {attempt}/{}",
                    probe.port, config.max_attempts
                );
                db.task_progress(id);
            }
        };
        let (report, mut rows) = crate::auth::audit_service_with_evidence(
            host,
            &service,
            config,
            dictionaries,
            &control,
            &progress,
        );
        let (secret_extraction, udp_enabled, extended_checks, timeout_ms) = {
            let db = lock_store(store)?;
            let task = db
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .ok_or_else(|| format!("Task {id} missing during SNMP secret extraction"))?;
            (
                task.advanced.secret_extraction,
                task.advanced.udp,
                task.advanced.extended_checks,
                db.workspace.settings.timeout_ms,
            )
        };
        // SNMP secret modules require explicit udp + secret_extraction at the call site
        // (global secret_extraction validate already demands tcp+extended_checks).
        if secret_extraction
            && udp_enabled
            && extended_checks
            && let Some(matched) = report.matches.iter().find(|m| m.protocol == "snmp")
            && let Some(community) = config.passwords.get(matched.password_index)
        {
            // Stay on the already exclusion-checked discovery address; never
            // re-resolve `host` (DNS may return a different, excluded peer).
            let peer = SocketAddr::new(pinned, probe.port);
            let timeout = Duration::from_millis(timeout_ms);
            let mut active = || wait_until_runnable(store, id);
            rows.extend(crate::native_snmp_hh3c_logins::run(
                peer,
                community,
                timeout,
                &mut active,
            ));
            rows.extend(crate::native_snmp_ios_config::run(
                peer,
                community,
                timeout,
                &mut active,
            ));
        }
        let mut db = lock_store(store)?;
        if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id)
            && task.status == "running"
            && let Some(saved) = task
                .assets
                .iter_mut()
                .find(|asset| asset.host == host)
                .and_then(|asset| {
                    asset
                        .discovery
                        .udp
                        .iter_mut()
                        .find(|udp| udp.port == probe.port)
                })
        {
            saved
                .records
                .retain(|record| !matches!(record.kind.as_str(), "SNMP audit" | "SNMP inventory"));
            let capacity = 64usize.saturating_sub(saved.records.len());
            saved
                .records
                .extend(crate::native_snmp_inventory::udp_records(
                    &rows,
                    [report.attempts, report.matches.len(), report.errors.len()],
                    capacity,
                ));
        }
        db.event(format!("Task {id}: selected UDP SNMP audit on port {} · {} attempts · {} accepted records · {} metadata results · {} errors",probe.port,report.attempts,report.matches.len(),rows.len(),report.errors.len()));
        db.save()?;
    }
    Ok(())
}

fn audit_discovered_services(
    store: &SharedStore,
    id: &str,
    config: &crate::auth::AuditConfig,
) -> Result<(), String> {
    // A password-only NetBus task already authenticated its explicitly scoped
    // inventory. Do not turn that password into unrelated generic/factory audits.
    if crate::auth::password_only_netbus(config)
        && lock_store(store)?
            .workspace
            .tasks
            .iter()
            .any(|task| task.id == id && task.advanced.netbus_inventory)
    {
        return Ok(());
    }
    let (assets, dictionaries, interface) = {
        let db = lock_store(store)?;
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == id)
            .ok_or("Task not found")?;
        (
            task.assets.clone(),
            db.workspace.dictionary_overrides.clone(),
            task.network_interface.clone(),
        )
    };
    lock_store(store)?.event(format!("Task {id}: credential auditing started"));
    for asset in assets {
        let snmp_udp_ports = asset
            .discovery
            .udp
            .iter()
            .filter_map(crate::auth::snmp_udp_service)
            .map(|service| service.port)
            .collect::<std::collections::BTreeSet<_>>();
        let tcp_config = crate::auth::without_snmp(config);
        let hints = crate::factory_credentials::host_hints(&asset.services);
        for mut service in asset.services {
            if !wait_until_runnable(store, id) {
                return Ok(());
            }
            if !crate::auth::supports_service(&service) {
                continue;
            }
            let control = || wait_until_runnable(store, id);
            let progress = |attempt, protocol: &str| {
                if let Ok(mut db) = lock_store(store)
                    && let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id)
                {
                    task.phase = format!(
                        "Credential audit · {}:{} · {protocol} · attempt {attempt}/{}",
                        asset.host, service.port, config.max_attempts
                    );
                    db.task_progress(id);
                }
            };
            // Host hints only select default-credential profiles. Stored port fingerprints
            // retain their own evidence and are never rewritten from sibling ports.
            service.fingerprint.technologies.extend(hints.clone());
            let (mut report, inventory_checks) = crate::auth::audit_service_with_evidence(
                &asset.host,
                &service,
                if snmp_udp_ports.contains(&service.port) {
                    &tcp_config
                } else {
                    config
                },
                &dictionaries,
                &control,
                &progress,
            );
            for matched in &mut report.matches {
                if !matches!(
                    matched.protocol.as_str(),
                    "http-basic" | "https-basic" | "http-form" | "https-form"
                ) {
                    continue;
                }
                let Some(password) = crate::auth::matched_password(config, matched, &dictionaries)
                else {
                    continue;
                };
                let scheme = if matched.protocol.starts_with("https") {
                    "https"
                } else {
                    "http"
                };
                let path = config.http_path.as_str();
                let Some(address) = service
                    .fingerprint
                    .resolved_address
                    .as_deref()
                    .and_then(|value| value.parse::<IpAddr>().ok())
                else {
                    report.errors.push(
                        "Authenticated follow-up skipped: no pinned discovery address was retained"
                            .into(),
                    );
                    continue;
                };
                let target = crate::targets::Target::parse(&asset.host)?;
                let (pages, cookie_names) = crate::web::authenticated_followup_cancellable(
                    crate::native_wire::Endpoint {
                        address: SocketAddr::new(address, service.port),
                        host: &target.host,
                        interface: &interface,
                        tls: scheme == "https",
                    },
                    path,
                    &matched.username,
                    &password,
                    &matched.protocol,
                    &config.form_username_field,
                    &config.form_password_field,
                    Duration::from_secs(5),
                    &mut || wait_until_runnable(store, id),
                );
                matched.cookie_names = cookie_names;
                if pages.is_empty() {
                    continue;
                }
                let mut db = lock_store(store)?;
                if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id)
                    && task.status == "running"
                    && let Some(saved) = task
                        .assets
                        .iter_mut()
                        .find(|a| a.host == asset.host)
                        .and_then(|a| a.services.iter_mut().find(|s| s.port == service.port))
                {
                    for page in pages {
                        if saved.web_pages.len() >= crate::web::MAX_WEB_PAGES {
                            break;
                        }
                        if !saved
                            .web_pages
                            .iter()
                            .any(|existing| existing.url == page.url)
                        {
                            saved.web_pages.push(page);
                        }
                    }
                    db.event(format!(
                        "Task {id}: authenticated web follow-up on port {} · cookie names recorded without values",
                        service.port
                    ));
                    db.save()?;
                }
            }
            let mut db = lock_store(store)?;
            if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id)
                && task.status != "running"
            {
                continue;
            }
            db.event(format!(
                "Task {id}: credential audit on port {} · {} attempts · {} matches · {} errors",
                service.port,
                report.attempts,
                report.matches.len(),
                report.errors.len()
            ));
            if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id)
                && let Some(saved) = task
                    .assets
                    .iter_mut()
                    .find(|a| a.host == asset.host)
                    .and_then(|a| a.services.iter_mut().find(|s| s.port == service.port))
            {
                let brute_rows = if task.advanced.brute_force {
                    crate::native_brute::rows_from_audit_report(
                        saved
                            .fingerprint
                            .service_name
                            .as_deref()
                            .unwrap_or(saved.name.as_str()),
                        saved.port,
                        &report,
                    )
                } else {
                    Vec::new()
                };
                saved.audit = report;
                for row in inventory_checks.into_iter().chain(brute_rows) {
                    if let Some(previous) = saved
                        .fingerprint
                        .protocol_checks
                        .iter_mut()
                        .find(|old| old.id == row.id)
                    {
                        *previous = row;
                    } else {
                        saved.fingerprint.protocol_checks.push(row);
                    }
                }
                crate::protocol_checks::bound(&mut saved.fingerprint.protocol_checks);
            }
            db.save()?;
        }
        // Secret modules must use the pinned discovery address; skip when absent
        // rather than re-resolving a hostname that may land on an excluded peer.
        if let Some(pinned) = asset
            .discovery
            .address
            .as_deref()
            .and_then(|address| address.parse::<IpAddr>().ok())
        {
            audit_discovered_udp_snmp(
                store,
                id,
                &asset.host,
                pinned,
                &asset.discovery.udp,
                config,
                &dictionaries,
            )?;
        }
    }
    Ok(())
}

// Failed neighbor/path attempts describe coverage, not discovered hosts.
fn record_network_observations(
    task: &mut Task,
    host: &str,
    ip: IpAddr,
    neighbor: Option<crate::neighbor_discovery::Observation>,
    path: Option<crate::network_path::Report>,
) {
    let existing = task.assets.iter().position(|asset| asset.host == host);
    let responded = neighbor
        .as_ref()
        .is_some_and(|row| row.status == "confirmed")
        || path.as_ref().is_some_and(|row| row.status == "complete");
    if existing.is_none() && !responded {
        return;
    }
    let position = existing.unwrap_or_else(|| {
        task.assets.push(Asset {
            host: host.into(),
            services: vec![],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        task.assets.len() - 1
    });
    let report = &mut task.assets[position].discovery;
    report.address = Some(ip.to_string());
    report.neighbor = neighbor;
    report.network_path = path;
}

fn discover_network(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    settings: &Settings,
    options: &crate::advanced::Options,
) -> Result<(), String> {
    if !options.trace_route && !options.local_neighbor {
        return Ok(());
    }
    let index = AtomicUsize::new(0);
    let failure = Mutex::new(None::<String>);
    thread::scope(|scope| {
        for _ in 0..settings.workers.clamp(1, 4).min(hosts.len()) {
            let index = &index;
            let failure = &failure;
            let pacing = crate::scan_runtime::live::current();
            scope.spawn(move || {
                let _pacing = crate::scan_runtime::live::enter(pacing);
                while wait_until_runnable(store, id) && failure.lock().unwrap().is_none() {
                    let Some((host, ip)) = hosts.get(index.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    let timeout = Duration::from_millis(settings.timeout_ms.min(1000));
                    let neighbor = options.local_neighbor.then(|| {
                        crate::neighbor_discovery::probe(
                            *ip,
                            timeout,
                            &settings.network_interface,
                            || wait_until_runnable(store, id),
                        )
                    });
                    let path = if options.trace_route && wait_until_runnable(store, id) {
                        Some(crate::network_path::trace(
                            *ip,
                            options.trace_port,
                            options.trace_hops,
                            timeout,
                            &settings.network_interface,
                            || wait_until_runnable(store, id),
                        ))
                    } else {
                        None
                    };
                    let result = (|| -> Result<(), String> {
                        let mut db = lock_store(store)?;
                        let Some(task) = db
                            .workspace
                            .tasks
                            .iter_mut()
                            .find(|task| task.id == id && task.status == "running")
                        else {
                            return Ok(());
                        };
                        record_network_observations(task, host, *ip, neighbor, path);
                        task.checked = (task.checked
                            + usize::from(options.local_neighbor)
                            + if options.trace_route {
                                usize::from(options.trace_hops)
                            } else {
                                0
                            })
                        .min(task.total);
                        task.phase = "network path and neighbor evidence".into();
                        let snapshot = db.prepare_progress()?;
                        drop(db);
                        if let Some(snapshot) = snapshot {
                            snapshot.commit()?;
                        }
                        Ok(())
                    })();
                    if let Err(error) = result {
                        *failure.lock().unwrap() = Some(error);
                        break;
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    Ok(())
}

fn retain_datagram(
    rows: &mut Vec<crate::advanced::UdpObservation>,
    observation: crate::advanced::UdpObservation,
) {
    if let Some(prior) = rows.iter_mut().find(|p| p.port == observation.port) {
        if prior.status != "responded"
            || prior.protocol.to_ascii_lowercase().contains("unverified")
            || observation.status == "responded"
        {
            *prior = observation;
        }
    } else {
        rows.push(observation);
    }
}

/// A datagram confirms a host only when a protocol classifier correlated it.
/// Opaque replies stay visible as `unknown` observations but never create assets.
fn udp_confirms_host(probe: &crate::advanced::UdpObservation) -> bool {
    probe.status == "responded"
        && !probe.protocol.to_ascii_lowercase().contains("unverified")
        && probe.protocol != "UDP"
}

fn report_has_host_response(report: &crate::advanced::Report) -> bool {
    report
        .ping
        .as_ref()
        .is_some_and(|ping| ping.status == "responded")
        || report.udp.iter().any(udp_confirms_host)
}

fn discover_advanced(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    settings: &Settings,
    options: &crate::advanced::Options,
) -> Result<(), String> {
    let ports = crate::advanced::ports(options)?;
    if ports.is_empty()
        && !options.icmp_ping
        && !options.netbios
        && !options.llmnr
        && !options.arp_discovery
        && !options.local_broadcast_discovery
        && !options.external_service_queries
    {
        return Ok(());
    }
    {
        let mut db = lock_store(store)?;
        if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
            task.phase = "advanced discovery".into();
            if !options.tcp {
                task.discovery_mode = "UDP/ICMP".into();
            }
        }
    }
    if options.local_broadcast_discovery && wait_until_runnable(store, id) {
        let interface = settings.network_interface.clone();
        let window = Duration::from_millis(settings.timeout_ms.min(800));
        let mut rows = crate::native_local_broadcast::discover(&interface, window, &mut || {
            wait_until_runnable(store, id)
        });
        if !options.wake_on_lan_mac.is_empty() {
            let mut scope = crate::native_broadcast_scope::Scope {
                interface: &interface,
                window,
                active: &mut || wait_until_runnable(store, id),
            };
            let broadcast: Option<std::net::Ipv4Addr> = options.wake_on_lan_broadcast.parse().ok();
            rows.extend(crate::native_broadcast_wake_on_lan::discover(
                &mut scope,
                &options.wake_on_lan_mac,
                broadcast,
            ));
        }
        if options.disruption_checks {
            rows.push(crate::native_disruption_extended::run_avahi_dos_live());
            rows.push(crate::native_disruption_extended::run_ipv6_ra_flood());
        }
        let mut db = lock_store(store)?;
        if let Some(task) = db
            .workspace
            .tasks
            .iter_mut()
            .find(|task| task.id == id && task.status == "running")
        {
            let host = format!("local-link:{interface}");
            let position = task
                .assets
                .iter()
                .position(|asset| asset.host == host)
                .unwrap_or_else(|| {
                    task.assets.push(Asset {
                        host: host.clone(),
                        services: vec![],
                        notes: String::new(),
                        tags: "local-broadcast-discovery".into(),
                        discovery: Default::default(),
                    });
                    task.assets.len() - 1
                });
            let asset = &mut task.assets[position];
            asset.discovery.host_checks.extend(rows);
            crate::protocol_checks::bound(&mut asset.discovery.host_checks);
            task.checked = (task.checked + 1).min(task.total);
            db.event(format!(
                "Task {id}: local broadcast discovery on {interface} (advertisements only)"
            ));
            db.save()?;
        }
    }
    let cadence = lock_store(store)?
        .workspace
        .assurance
        .policy
        .enabled
        .then(|| DiscoveryCadence::new(settings.scan_rate));
    let index = AtomicUsize::new(0);
    let failure = Mutex::new(None::<String>);
    thread::scope(|scope| {
        for _ in 0..settings.workers.min(16) {
            let cadence = &cadence;
            let index = &index;
            let failure = &failure;
            let ports = &ports;
            let pacing = crate::scan_runtime::live::current();
            scope.spawn(move || {
                let _pacing = crate::scan_runtime::live::enter(pacing);
                loop {
                    if !wait_until_runnable(store, id) || failure.lock().unwrap().is_some() {
                        return;
                    }
                    let Some((host, ip)) = hosts.get(index.fetch_add(1, Ordering::Relaxed)) else {
                        return;
                    };
                    let timeout = Duration::from_millis(settings.timeout_ms.min(3000));
                    let prior = {
                        let db = match lock_store(store) {
                            Ok(db) => db,
                            Err(error) => {
                                if let Ok(mut failure) = failure.lock() {
                                    *failure = Some(error);
                                }
                                return;
                            }
                        };
                        db.workspace
                            .tasks
                            .iter()
                            .find(|task| task.id == id)
                            .and_then(|task| {
                                task.assets
                                    .iter()
                                    .find(|asset| asset.host == *host)
                                    .map(|asset| asset.discovery.clone())
                            })
                    };
                    let mut report = crate::advanced::Report {
                        address: Some(ip.to_string()),
                        liveness: prior.as_ref().and_then(|d| d.liveness.clone()),
                        ping: prior.as_ref().and_then(|d| d.ping.clone()),
                        udp: Vec::new(),
                        os_fingerprint: prior.as_ref().and_then(|d| d.os_fingerprint.clone()),
                        network_path: prior.as_ref().and_then(|d| d.network_path.clone()),
                        neighbor: prior.as_ref().and_then(|d| d.neighbor.clone()),
                        identity_evidence: prior.as_ref().map(|d| d.identity_evidence.clone()).unwrap_or_default(),
                        host_checks: prior.as_ref().map(|d| d.host_checks.clone()).unwrap_or_default(),
                    };
                    if options.icmp_ping {
                        if report.ping.is_none() {
                            report.ping = Some(crate::advanced::ping(*ip, timeout));
                        }
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    for port in ports {
                        if !wait_until_runnable(store, id) {
                            break;
                        }
                        if let Some(cadence)=cadence && !cadence.wait(||wait_until_runnable(store,id)){break;}
                        let address = SocketAddr::new(*ip, *port);
                        let _operation = match crate::scan_runtime::live::operation() { Ok(operation)=>operation,Err(_)=>return };
                        let observation = crate::native_udp::probe_on(
                            crate::native_wire::Endpoint { address, host, interface: &settings.network_interface, tls: false },
                            options, timeout, &mut || wait_until_runnable(store, id),
                        );
                        report.udp.push(observation);
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    if options.netbios {
                        if !wait_until_runnable(store, id) {
                            return;
                        }
                        if !report.udp.iter().any(|p| p.port == 137 && p.status == "responded" && p.protocol.contains("NetBIOS"))
                            && let Some(observation) = crate::advanced::netbios_probe_on(*ip, timeout, &settings.network_interface, &mut || wait_until_runnable(store, id)) {
                            retain_datagram(&mut report.udp, observation);
                        }
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    if options.llmnr {
                        if !wait_until_runnable(store, id) {
                            return;
                        }
                        if !report.udp.iter().any(|p| p.port == 5355 && p.status == "responded" && p.protocol == "LLMNR")
                            && let Some(observation) = crate::advanced::llmnr_probe_on(*ip, timeout, &settings.network_interface, &mut || wait_until_runnable(store, id)) {
                            retain_datagram(&mut report.udp, observation);
                        }
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    let mut unicast_rows = Vec::new();
                    if options.arp_discovery && wait_until_runnable(store, id) {
                        unicast_rows.push(crate::native_arp::run(*ip, &settings.network_interface, timeout, &mut || wait_until_runnable(store, id)));
                        if let Err(error) = add_checked(store, id) { *failure.lock().unwrap() = Some(error); return; }
                    }
                    let confirmed = !options.host_liveness || prior.as_ref().and_then(|p|p.liveness.as_ref()).is_some_and(|l|l.outcome == "alive") || report_has_host_response(&report);
                    if options.extended_checks && confirmed && wait_until_runnable(store, id) {
                        let endpoint = crate::native_wire::Endpoint {
                            address: SocketAddr::new(*ip, 0),
                            host,
                            interface: &settings.network_interface,
                            tls: false,
                        };
                        unicast_rows.extend(crate::native_unicast_safe::probe_on(
                            endpoint,
                            timeout,
                            &mut || wait_until_runnable(store, id),
                        ));
                    }
                    if options.external_service_queries && wait_until_runnable(store, id) {
                        unicast_rows.extend(crate::native_external::probe_host(
                            *ip,
                            host,
                            options,
                            timeout,
                            &mut || wait_until_runnable(store, id),
                        ));
                    }
                    for identity in report.udp.iter().filter_map(crate::native_netbios::identity) {
                        if !report.identity_evidence.iter().any(|old| old.source == identity.source && old.hostname == identity.hostname && old.mac_address == identity.mac_address) { report.identity_evidence.push(identity); }
                    }
                    report.identity_evidence.truncate(16);
                    let responded = report.udp.iter().filter(|probe| udp_confirms_host(probe)).count();
                    let unknown = report.udp.iter().filter(|probe| probe.status == "unknown").count();
                    let ping_status = report.ping.as_ref().map(|ping| ping.status.as_str()).unwrap_or("not requested");
                    let log = format!("Task {id}: advanced probes for {host} · {responded} UDP replies · {unknown} unknown · ICMP {ping_status}");
                    let mut db = match lock_store(store) {
                        Ok(db) => db,
                        Err(error) => {
                            if let Ok(mut failure) = failure.lock() {
                                *failure = Some(error);
                            }
                            return;
                        }
                    };
                    if !db.workspace.tasks.iter().any(|task|task.id == id && matches!(task.status.as_str(), "running" | "paused")) { return; }
                    crate::coverage::record_udp(&mut db.workspace, id, host, &ip.to_string(), &report.udp);
                    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
                        return;
                    };
                    // Stop/fail can win after the last probe; never invent assets after the gate.
                    if !matches!(task.status.as_str(), "running" | "paused") {
                        return;
                    }
                    task.phase = "advanced discovery".into();
                    if !options.tcp {
                        task.discovery_mode = "UDP/ICMP".into();
                    }
                    if let Some(asset) = task.assets.iter_mut().find(|a| a.host == *host) {
                        if report.liveness.is_none() {
                            report.liveness = asset.discovery.liveness.clone();
                        }
                        if report.ping.is_none() {
                            report.ping = asset.discovery.ping.clone();
                        }
                        asset.discovery = report;
                        asset.discovery.host_checks.extend(unicast_rows);
                        crate::protocol_checks::bound(&mut asset.discovery.host_checks);
                    } else if report_has_host_response(&report) || unicast_rows.iter().any(crate::native_unicast_safe::confirms_target) {
                        report.host_checks.extend(unicast_rows);
                        crate::protocol_checks::bound(&mut report.host_checks);
                        task.assets.push(Asset {
                            host: host.clone(), services: vec![], notes: String::new(),
                            tags: String::new(), discovery: report,
                        });
                    }
                    db.event(log);
                    let snapshot = match db.prepare_progress() {
                        Ok(snapshot) => snapshot,
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    };
                    drop(db);
                    if let Some(snapshot) = snapshot
                        && let Err(error) = snapshot.commit()
                    {
                        *failure.lock().unwrap() = Some(error);
                        return;
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    Ok(())
}

/// Preserve screenshot metadata already written by a concurrent capture path.
fn merge_web_page_screenshots(pages: &mut [WebPage], prior: &[WebPage]) {
    for page in pages {
        if page.screenshot.is_none()
            && let Some(prior_page) = prior.iter().find(|entry| entry.url == page.url)
        {
            page.screenshot = prior_page.screenshot.clone();
            page.screenshot_error = prior_page.screenshot_error.clone();
            if page.title.is_empty() {
                page.title = prior_page.title.clone();
            }
        }
    }
}

/// Ensures `active_tasks` and the process-wide admission slot are cleared even
/// when `run_task` returns early.
struct ActiveTaskGuard {
    store: SharedStore,
    id: String,
    /// Released last, after the workspace bookkeeping above.
    admission: Option<crate::scan_runtime::admission::Permit>,
}

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        let _admission = self.admission.take();
        let Ok(mut db) = lock_store(&self.store) else {
            return;
        };
        db.active_tasks.remove(&self.id);
        if let Some(control) = db.scan_controls.get(&self.id) {
            control.signal("finished");
        }
        let needs_fail = db.workspace.tasks.iter().any(|task| {
            task.id == self.id && ["running", "paused"].contains(&task.status.as_str())
        });
        if !needs_fail || db.is_shutting_down() {
            return;
        }
        if let Some(task) = db
            .workspace
            .tasks
            .iter_mut()
            .find(|task| task.id == self.id)
        {
            task.status = "failed".into();
            task.audit.passwords.clear();
            task.append_mode = false;
            task.finished_at = Some(now());
            task.phase = "finished".into();
            if task.error.is_none() {
                task.error = Some("Scan worker exited before results were finalized".into());
            }
            let status = task.status.clone();
            db.event(format!("Scan {status}: {}", self.id));
        }
        if let Err(error) = db.save() {
            eprintln!("Could not persist failed scan {}: {error}", self.id);
        }
    }
}

fn analyze_safe(
    store: &SharedStore,
    id: &str,
    open: &[OpenPort],
    hosts: &[(String, IpAddr)],
    task: &Task,
    config: &crate::safe_scan::Config,
    catalog: &crate::nvd_mirror::Snapshot,
) -> Result<(), String> {
    for (index, endpoint) in open.iter().enumerate() {
        if !wait_until_runnable(store, id) {
            return Ok(());
        }
        // Register the live endpoint in Assets before any findings or captures are
        // produced for it. Discovery normally did this already; the call is
        // idempotent and keeps direct/resumed analyses consistent.
        if let Ok(mut db) = lock_store(store) {
            record_open_endpoint(&mut db, id, &endpoint.host, endpoint.ip, endpoint.port);
        }
        thread::sleep(Duration::from_millis(250));
        let mut service = crate::safe_scan::service(
            SocketAddr::new(endpoint.ip, endpoint.port),
            &endpoint.host,
            config,
            &task.network_interface,
        );
        detect_required_services(
            &mut service,
            SocketAddr::new(endpoint.ip, endpoint.port),
            &endpoint.host,
            Duration::from_millis(600),
            &task.network_interface,
            &task.http_proxy,
            &mut || wait_until_runnable(store, id),
        );
        let mut findings = crate::safe_scan::findings(&endpoint.host, &service);
        findings.extend(catalog.analyze(&endpoint.host, &service));
        findings.extend(crate::vendor_catalog::analyze(&endpoint.host, &service));
        upsert_service(store, id, &endpoint.host, service)?;
        let mut db = lock_store(store)?;
        if let Some(t) = db.workspace.tasks.iter_mut().find(|t| t.id == id)
            && t.status == "running"
        {
            crate::scan_reconcile::merge_append_findings(
                &mut t.findings,
                &endpoint.host,
                endpoint.port,
                findings,
                true,
            );
            t.phase = format!(
                "Read-only protocol assessment · {}/{}",
                index + 1,
                open.len()
            );
        }
        db.save()?;
    }
    if config.sql_browser {
        for (host, ip) in hosts {
            if !wait_until_runnable(store, id) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
            let result =
                crate::safe_scan::sql_browser(SocketAddr::new(*ip, 1434), &task.network_interface);
            let observation = result.unwrap_or_else(|_| crate::advanced::UdpObservation {
                port: 1434,
                status: "unknown".into(),
                protocol: "SQL Browser".into(),
                evidence: "No valid bounded SQL Browser response; not assessed".into(),
                records: vec![],
            });
            let mut db = lock_store(store)?;
            if let Some(t) = db.workspace.tasks.iter_mut().find(|t| t.id == id)
                && t.status == "running"
            {
                let asset = if let Some(index) = t.assets.iter().position(|a| &a.host == host) {
                    &mut t.assets[index]
                } else {
                    t.assets.push(Asset {
                        host: host.clone(),
                        services: vec![],
                        notes: String::new(),
                        tags: String::new(),
                        discovery: Default::default(),
                    });
                    t.assets.last_mut().unwrap()
                };
                asset.discovery.address = Some(ip.to_string());
                asset.discovery.udp.retain(|p| p.port != 1434);
                asset.discovery.udp.push(observation.clone());
                for service in &mut asset.services {
                    if let Some(o) = &mut service.fingerprint.safe_observation {
                        for check in &mut o.checks {
                            if check.id == "sql_browser" {
                                check.status = if observation.status == "responded" {
                                    "observed"
                                } else {
                                    "not_assessed"
                                }
                                .into();
                                check.evidence = observation.evidence.clone();
                            }
                        }
                    }
                }
                t.checked = t.checked.saturating_add(1).min(t.total);
            }
            db.save()?;
        }
    }
    Ok(())
}

fn run_task(
    store: SharedStore,
    id: String,
    resolver: &Resolver,
    admission: Option<crate::scan_runtime::admission::Permit>,
) {
    let _guard = ActiveTaskGuard {
        store: store.clone(),
        id: id.clone(),
        admission,
    };
    let (task, mut settings, vulnerability_intel) = {
        let db = match lock_store(&store) {
            Ok(db) => db,
            Err(error) => {
                eprintln!("Could not start scan: {error}");
                return;
            }
        };
        (
            db.workspace
                .tasks
                .iter()
                .find(|t| t.id == id)
                .unwrap()
                .clone(),
            db.workspace.settings.clone(),
            match db.nvd_mirror.snapshot(
                db.workspace.vulnerability_intel.clone(),
                db.workspace.kev_ids.clone(),
                db.workspace.epss_scores.clone(),
            ) {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    eprintln!("Could not snapshot vulnerability catalog: {error}");
                    return;
                }
            },
        )
    };
    settings.deep_analysis = true;
    settings.network_interface = task.network_interface.clone();
    settings.http_proxy = task.http_proxy.clone();
    // The immutable task snapshot is authoritative even during restore/recovery.
    let safe_profile = task.safe_discovery.clone();
    if safe_profile.is_some() {
        settings.scan_mode = "socket".into();
        settings.socket_concurrency = settings.socket_concurrency.min(16);
        settings.workers = settings.workers.min(2);
        settings.scan_rate = settings.scan_rate.min(100);
        settings.timeout_ms = settings.timeout_ms.clamp(200, 1000);
    }
    let custom_rules = &task.custom_rule_snapshot;
    let result = (|| -> Result<(), String> {
        {
            let mut db = lock_store(&store)?;
            crate::scan_policy::task(&db.workspace.assurance.policy, &task, Some(now()))?;
            if db.workspace.assurance.policy.enabled {
                settings.scan_mode = "socket".into();
                settings.scan_rate = settings
                    .scan_rate
                    .min(db.workspace.assurance.policy.max_rate);
                settings.socket_concurrency = settings
                    .socket_concurrency
                    .min(db.workspace.assurance.policy.max_concurrency);
                settings.workers = settings
                    .workers
                    .min(db.workspace.assurance.policy.max_concurrency);
            }
            crate::coverage::begin(&mut db.workspace, &id);
        }
        let control = {
            let mut db = lock_store(&store)?;
            let default = crate::scan_runtime::live::Tuning {
                // A full-site Web scan spends most of its wall time on renderer
                // discovery and probe families. Ten starts per second made a local
                // full-profile scan take hours; keep a polite but usable default.
                operations_per_second: if task.web_scan {
                    100
                } else {
                    settings.scan_rate
                },
                concurrency: if task.web_scan {
                    8
                } else {
                    settings.socket_concurrency
                },
            };
            let latest = db
                .workspace
                .tasks
                .iter()
                .find(|candidate| candidate.id == id)
                .ok_or("Task not found")?;
            let mut tuning = latest.scan_tuning.unwrap_or(default);
            let status = latest.status.clone();
            let ceiling = crate::scan_runtime::live::limits(&task, &db.workspace.assurance.policy);
            tuning.operations_per_second = tuning
                .operations_per_second
                .min(ceiling.operations_per_second);
            tuning.concurrency = tuning.concurrency.min(ceiling.concurrency);
            tuning.validate()?;
            let control = crate::scan_runtime::live::Controller::new(tuning);
            control.signal(&status);
            db.scan_controls.insert(id.clone(), control.clone());
            control
        };
        let _pacing = crate::scan_runtime::live::enter(Some(control));
        if needs_nvd_catalog(&task) && !lock_store(&store)?.nvd_mirror.scan_ready() {
            lock_store(&store)?.event(format!("Task {id}: NVD cache is loading in the background; available catalog snapshot used, CVE coverage may be incomplete"));
        }
        if task.assessments {
            lock_store(&store)?.event(format!("Task {id}: NVD catalog snapshot: {} source CVEs; complete: {}; last successful update: {}. Version-based matches remain candidates.", vulnerability_intel.source_cves, vulnerability_intel.catalog_complete, vulnerability_intel.last_success.map(|t|t.to_string()).unwrap_or_else(|| "never".into())));
        }
        // Rebuild only for scope/port expansion. Credential requirements were
        // enforced when the task was accepted, and passwords are deliberately not
        // persisted (`AuditConfig::passwords` is `skip_serializing`), so re-running
        // credential validation here would reject every credential-gated inventory
        // at scan start. `preview_task_endpoints` performs the same scope and limit
        // checks without re-validating secrets that no longer exist.
        let request = NewTask {
            web_scan: task.web_scan,
            ad_discovery: false,
            safe_discovery: None,
            nuclei: Some(false),
            name: task.name.clone(),
            targets: task.targets.clone(),
            exclusions: task.exclusions.clone(),
            ports: task.ports.clone(),
            scheduled_at: 0,
            assessments: task.assessments,
            rule_ids: None,
            advanced: task.advanced.clone(),
            audit: Default::default(),
        };
        // Tasks created before the mandatory catalog mode keep their saved IDs, but new
        // and rerun scans always evaluate every validated passive workspace rule.
        let (hosts, ports) = preview_task_endpoints(&request)?;
        let mut resolved_hosts = Vec::new();
        let excluded = crate::targets::NetworkScope::from_exclusions(&task.exclusions)?;
        lock_store(&store)?.event(format!(
            "Task {id}: target resolution started for {} targets",
            hosts.len()
        ));
        for host in hosts {
            // Resolve once per target, never once per port. DNS uses the OS resolver.
            if !wait_until_runnable(&store, &id) {
                return Ok(());
            }
            let target = crate::targets::Target::parse(&host)?;
            let resolved = resolve_scoped(&target, &ports, &excluded, |host, port| {
                resolver.resolve_all(host, port)
            });
            let ip = match resolved {
                Ok(ip) => ip,
                Err(error) => {
                    let mut db = lock_store(&store)?;
                    if let Some(run) = db.workspace.assurance.coverage.get_mut(&id) {
                        run.resolution_errors.insert(host.clone(), error.clone());
                    }
                    db.event(format!(
                        "Task {id}: target {host} was not resolved: {error}"
                    ));
                    if resolution_failure_aborts_task(&error) {
                        return Err(error);
                    }
                    continue;
                }
            };
            resolved_hosts.push((host, ip));
        }
        if resolved_hosts.is_empty() {
            return Err("No targets remained after address resolution".into());
        }
        if settings.random_scan_ip {
            randomize_hosts(&mut resolved_hosts);
        }
        if !settings.deep_analysis {
            let audit_note = if task.audit.enabled {
                " A credential audit still runs when its task option is enabled."
            } else {
                ""
            };
            lock_store(&store)?.event(format!(
                "Deep analysis is off; open ports are recorded without fingerprint, exposure checks or web capture.{audit_note}"
            ));
        }
        let scan_hosts = confirm_alive_hosts(
            &store,
            &id,
            &resolved_hosts,
            &ports,
            &settings,
            &task.advanced,
        )?;
        // Neighbor and traceroute probes run only for hosts that passed the
        // strict liveness gate, so unconfirmed addresses are not inventoried.
        discover_network(&store, &id, &scan_hosts, &settings, &task.advanced)?;
        if !wait_until_runnable(&store, &id) {
            return Ok(());
        }
        lock_store(&store)?.event(format!("Task {id}: target discovery started"));
        let open = if task.advanced.tcp {
            discover_open(
                &store,
                &id,
                &scan_hosts,
                &ports,
                &settings,
                &task.network_interface,
                task.advanced.os_fingerprinting,
            )?
        } else {
            Vec::new()
        };
        lock_store(&store)?.event(format!(
            "Task {id}: TCP discovery recorded {} open services",
            open.len()
        ));
        if safe_profile.is_none() {
            discover_advanced(&store, &id, &resolved_hosts, &settings, &task.advanced)?;
        }
        if !wait_until_runnable(&store, &id) {
            return Ok(());
        }
        lock_store(&store)?.event(format!(
            "Task {id}: mandatory evidence analysis started for {} services",
            open.len()
        ));
        let osv_cache = lock_store(&store)?
            .path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("osv-cache");
        if let Some(config) = &safe_profile {
            analyze_safe(
                &store,
                &id,
                &open,
                &scan_hosts,
                &task,
                config,
                &vulnerability_intel,
            )?;
        } else {
            analyze_open(
                &store,
                &id,
                &open,
                &settings,
                &task,
                custom_rules,
                &vulnerability_intel,
                &osv_cache,
            )?;
        }
        if task.append_mode && task.advanced.tcp {
            let scanned: Vec<String> = scan_hosts.iter().map(|(host, _)| host.clone()).collect();
            let mut db = lock_store(&store)?;
            let refused = {
                let run = db.workspace.assurance.coverage.get(&id);
                crate::scan_reconcile::append_refused_endpoints(run)
            };
            if let Some(active) = db.workspace.tasks.iter_mut().find(|entry| entry.id == id)
                && active.status == "running"
            {
                crate::scan_reconcile::retire_closed_append_endpoints(active, &refused, &scanned);
                db.save()?;
            }
        }
        let finding_count = lock_store(&store)?
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == id)
            .map_or(0, |t| t.findings.len());
        lock_store(&store)?.event(format!(
            "Task {id}: evidence analysis recorded {finding_count} findings"
        ));
        if wait_until_runnable(&store, &id) {
            if safe_profile.is_none()
                && settings.deep_analysis
                && !lock_store(&store)?.workspace.assurance.policy.enabled
            {
                crate::web::capture_task(&store, &id)?;
            } else if lock_store(&store)?.workspace.assurance.policy.enabled {
                let mut db = lock_store(&store)?;
                if let Some(t) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
                    for p in t
                        .assets
                        .iter_mut()
                        .flat_map(|a| &mut a.services)
                        .flat_map(|s| &mut s.web_pages)
                    {
                        p.screenshot_error = Some(
                            "Browser capture disabled by the enforced central network policy"
                                .into(),
                        );
                    }
                }
            }
        }
        if safe_profile.is_none() && wait_until_runnable(&store, &id) {
            // Nuclei is an optional post-processing stage. Its configuration,
            // binary-ownership or template problems are recorded on the task and
            // shown in the live log, but they must not discard a completed
            // discovery that already produced assets and findings.
            if let Err(error) = crate::nuclei::scan_task(&store, &id)
                && let Ok(mut db) = lock_store(&store)
            {
                let message = format!("Task {id}: Nuclei unavailable · {error}");
                let _ = db.change(|db| {
                    db.event(message);
                    Ok(())
                });
            }
        }
        Ok(())
    })();
    let mut db = match lock_store(&store) {
        Ok(db) => db,
        Err(error) => {
            eprintln!("Could not finalize scan {id}: {error}");
            return;
        }
    };
    // active_tasks is cleared by ActiveTaskGuard::drop after this function returns.
    // Finalize inside `change` so a failed snapshot write rolls back coverage and the
    // operations ingest side effects together with the task status. Otherwise a failed
    // save would leave `processed`/queued deliveries holding a "completed" signature
    // while disk recorded "failed", and the next operations tick would ingest the scan
    // a second time.
    let finalize = db.change(|db| {
        let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) else {
            return Ok(());
        };
        // A pause is not completion. Leave the task paused so resume can finish the
        // remaining work instead of finalizing coverage and operations prematurely.
        if task.status == "paused" {
            return Ok(());
        }
        if !["stopped", "failed"].contains(&task.status.as_str()) {
            task.status = if result.is_ok() {
                "completed"
            } else {
                "failed"
            }
            .into();
        }
        // The enqueue-time total is an estimate: it includes probes for hosts later
        // skipped by the liveness gate, while retry probes can exceed it. A finished
        // task must report its performed probe count rather than a stale bar.
        if task.status == "completed" {
            task.total = task.checked;
        }
        task.audit.passwords.clear();
        task.append_mode = false;
        task.finished_at = Some(now());
        task.phase = if task.status == "stopped" {
            "stopped"
        } else {
            "finished"
        }
        .into();
        if let Err(error) = result {
            task.error = Some(error);
        }
        // Producers (NVD, vendor catalog, OSV) can independently emit the same
        // CVE. Collapse them once at finalization even when they were assembled
        // in separate passes.
        task.findings = merge_cve_findings(std::mem::take(&mut task.findings));
        let status = task.status.clone();
        db.event(format!("Scan {status}: {id}"));
        crate::coverage::finish(&mut db.workspace, &id);
        crate::operations::completed(&mut db.workspace, &id);
        Ok(())
    });
    if let Err(error) = finalize {
        eprintln!("Save scan results: {error}");
        // `change` already restored the pre-finalize snapshot. Record the failure with a
        // second atomic attempt so disk does not retain a prior completed/running snapshot.
        let fallback = db.change(|db| {
            if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
                task.status = "failed".into();
                task.audit.passwords.clear();
                task.append_mode = false;
                task.finished_at = Some(now());
                task.phase = "finished".into();
                task.error = Some(format!(
                    "Results are in memory but could not be saved: {error}"
                ));
            }
            Ok(())
        });
        if let Err(retry) = fallback {
            eprintln!("Could not persist failed scan {id} after save error: {retry}");
        }
    }
}

/// Fisher–Yates over resolved targets. A zero seed is treated as one so the sequence moves.
pub(crate) fn shuffle_hosts(hosts: &mut [(String, IpAddr)], mut state: u64) {
    if hosts.len() < 2 {
        return;
    }
    if state == 0 {
        state = 1;
    }
    for index in (1..hosts.len()).rev() {
        state = state
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0xC0A0_5CA1_5CA1_5CA1);
        let swap = (state as usize) % (index + 1);
        hosts.swap(index, swap);
    }
}

fn randomize_hosts(hosts: &mut [(String, IpAddr)]) {
    let mut bytes = [0u8; 8];
    let seed = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map(|()| u64::from_le_bytes(bytes))
        .unwrap_or_else(|_| now().wrapping_mul(0x9E37_79B9_7F4A_7C15));
    shuffle_hosts(hosts, seed);
}

/// Immutable transport/scope binding for a fresh verification. Recheck must use
/// the configuration recorded with the task instead of re-resolving the hostname
/// with empty interface/proxy values or ignoring original exclusions.
pub struct VerificationBinding {
    pub host: String,
    pub port: u16,
    pub interface: String,
    pub proxy: String,
    pub exclusions: String,
}

impl VerificationBinding {
    pub fn from_task(task: &Task, host: &str, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            interface: task.network_interface.clone(),
            proxy: task.http_proxy.clone(),
            exclusions: task.exclusions.clone(),
        }
    }
}

/// Try each candidate address in order and stop at the first usable connection.
///
/// The recorded host string is passed through unchanged so SNI and the HTTP
/// Host header keep referring to the original target, not the resolved address.
fn probe_first_candidate(
    candidates: Vec<IpAddr>,
    host: &str,
    port: u16,
    interface: &str,
    proxy: &str,
) -> Result<Option<(Service, SocketAddr)>, String> {
    for ip in candidates {
        let address = SocketAddr::new(ip, port);
        if let Some(mut service) = probe(
            address,
            host,
            Duration::from_secs(2),
            interface,
            proxy,
            &mut || true,
        )? {
            service.fingerprint = crate::fingerprint::enrich(host, address, &service);
            return Ok(Some((service, address)));
        }
    }
    Ok(None)
}

/// Explicit operations check: one recorded host/port, no authentication or screenshots.
pub fn verify_endpoint(
    binding: &VerificationBinding,
    rule: &crate::vulnerability::ExposureRule,
) -> Result<(bool, String), String> {
    let host = binding.host.as_str();
    let port = binding.port;
    if matches!(
        rule.matcher,
        crate::vulnerability::Matcher::HttpExposure { .. }
            | crate::vulnerability::Matcher::TcpExposure { .. }
    ) && !crate::vulnerability::catalog()
        .iter()
        .any(|r| r.id == rule.id)
    {
        return Err(
            "This custom active probe has no supported single-rule verification transport".into(),
        );
    }
    let target = crate::targets::Target::parse(host)?;
    let excluded = crate::targets::NetworkScope::from_exclusions(&binding.exclusions)?;
    let candidates = shared_resolver().resolve_all(&target.host, port)?;
    let permitted = permitted_candidates(candidates, &excluded)?;
    let Some((mut service, address)) =
        probe_first_candidate(permitted, host, port, &binding.interface, &binding.proxy)?
    else {
        return Err("Service did not accept a connection; absence is inconclusive".into());
    };
    let selected = vec![rule.id.clone()];
    crate::web::probe_exposures(
        &mut service,
        address,
        &target.host,
        Duration::from_secs(2),
        Some(&selected),
        &binding.proxy,
    );
    verification_evidence(host, &service, rule)
}
fn verification_evidence(
    host: &str,
    service: &Service,
    rule: &crate::vulnerability::ExposureRule,
) -> Result<(bool, String), String> {
    let matched = crate::vulnerability::verify_rule(host, service, rule);
    if let Some(finding) = matched.first() {
        Ok((true, finding.evidence.clone()))
    } else if !service.fingerprint.errors.is_empty() || service.web_probe_error.is_some() {
        Err("Some endpoint evidence could not be collected; verification is inconclusive".into())
    } else {
        Ok((
            false,
            format!(
                "Rule {} did not match freshly collected service evidence. This is not automatic remediation confirmation. {}",
                rule.id,
                service.evidence.chars().take(2000).collect::<String>()
            ),
        ))
    }
}

pub fn verify_version_candidate(
    store: &SharedStore,
    finding: &Finding,
) -> Result<(bool, String), String> {
    let target = crate::targets::Target::parse(&finding.host)?;
    let candidates = shared_resolver().resolve_all(&target.host, finding.port)?;
    let Some((service, _)) =
        probe_first_candidate(candidates, &finding.host, finding.port, "", "")?
    else {
        return Err("Service unavailable; version verification is inconclusive".into());
    };
    if service.fingerprint.product.is_none()
        || service.fingerprint.version.is_none()
        || !service.fingerprint.errors.is_empty()
    {
        return Err("Current product/version could not be established; candidate verification is inconclusive".into());
    }
    let snapshot = {
        let db = lock_store(store)?;
        db.nvd_mirror.snapshot(
            db.workspace.vulnerability_intel.clone(),
            db.workspace.kev_ids.clone(),
            db.workspace.epss_scores.clone(),
        )?
    };
    let found = snapshot
        .analyze(&finding.host, &service)
        .into_iter()
        .find(|f| f.rule_id == finding.rule_id);
    if let Some(f) = found {
        Ok((true, f.evidence))
    } else {
        Ok((false,"Freshly observed product/version does not match this CVE candidate in the current intelligence snapshot. Vendor backports and applicability still require review; no automatic resolution was applied.".into()))
    }
}

/// Recheck one vendor-catalog candidate without starting a scan.
///
/// The recorded location is re-fingerprinted and the catalog is evaluated again,
/// including bounded digest corroboration. A passing recheck never rewrites the
/// original evidence; the caller appends an outcome event.
pub fn verify_vendor_candidate(
    _store: &SharedStore,
    finding: &Finding,
) -> Result<(bool, String), String> {
    let target = crate::targets::Target::parse(&finding.host)?;
    let candidates = shared_resolver().resolve_all(&target.host, finding.port)?;
    let Some((service, address)) =
        probe_first_candidate(candidates, &finding.host, finding.port, "", "")?
    else {
        return Err("Service unavailable; candidate verification is inconclusive".into());
    };
    if service
        .fingerprint
        .errors
        .iter()
        .any(|error| !error.starts_with("No supported product signature"))
    {
        return Err(
            "Current product/version could not be established; candidate verification is inconclusive"
                .into(),
        );
    }
    let mut hashes = std::collections::BTreeMap::new();
    if crate::vendor_catalog::probe::eligible(&service) {
        let tls = service.web_pages.iter().any(|page| page.scheme == "https")
            || matches!(finding.port, 443 | 8443 | 9443);
        if let Some(observation) = crate::vendor_catalog::probe::run(
            crate::native_wire::Endpoint {
                address,
                host: &target.host,
                interface: "",
                tls,
            },
            &service,
            2000,
            &mut || true,
        ) {
            hashes = observation.hashes;
        }
    }
    let found = crate::vendor_catalog::analyze_observed(&finding.host, &service, &hashes)
        .into_iter()
        .find(|candidate| candidate.rule_id == finding.rule_id);
    if let Some(candidate) = found {
        Ok((true, candidate.evidence))
    } else {
        Ok((false, "Freshly observed application version does not match this vendor catalog candidate. Version tables, vendor backports and applicability still require review; no automatic resolution was applied.".into()))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn recorded_progress_never_exceeds_the_planned_unit_count() {
        use std::sync::{Arc, Mutex};
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-progress-clamp"));
        let store: super::SharedStore =
            Arc::new(Mutex::new(crate::store::Store::open(&directory).unwrap()));
        let task: crate::model::Task = serde_json::from_value(serde_json::json!({
            "id": "clamp",
            "name": "Clamp",
            "targets": "192.0.2.1",
            "exclusions": "",
            "ports": "443",
            "status": "running",
            "created_at": 0,
            "scheduled_at": 0,
            "finished_at": 0,
            "checked": 0,
            "total": 10,
            "assets": [],
            "findings": [],
        }))
        .unwrap();
        store.lock().unwrap().workspace.tasks.push(task);

        // Liveness retries can report more units than the task planned.
        super::add_checked_count(&store, "clamp", 25).unwrap();
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0].checked,
            10,
            "progress must be clamped to the planned unit count"
        );
        super::set_checked(&store, "clamp", 99).unwrap();
        assert_eq!(store.lock().unwrap().workspace.tasks[0].checked, 10);

        // A task with no known plan keeps the raw count instead of collapsing to 0.
        store.lock().unwrap().workspace.tasks[0].total = 0;
        super::set_checked(&store, "clamp", 7).unwrap();
        assert_eq!(store.lock().unwrap().workspace.tasks[0].checked, 7);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unverified_udp_datagrams_do_not_mark_a_host_alive() {
        // User-requested stricter semantics: an opaque UDP reply is retained as
        // evidence but must not create an asset or confirm liveness on its own.
        let observation = |status: &str, protocol: &str| crate::advanced::Report {
            udp: vec![crate::advanced::UdpObservation {
                port: 9999,
                status: status.into(),
                protocol: protocol.into(),
                evidence: "fixture".into(),
                records: vec![],
            }],
            ..Default::default()
        };
        assert!(!super::report_has_host_response(&observation(
            "unknown",
            "UDP (unverified)"
        )));
        assert!(!super::report_has_host_response(&observation(
            "responded",
            "UDP (unverified)"
        )));
        assert!(!super::report_has_host_response(&observation(
            "responded",
            "UDP"
        )));
        assert!(!super::report_has_host_response(&observation(
            "closed", "UDP"
        )));
        assert!(super::report_has_host_response(&observation(
            "responded",
            "DNS"
        )));
    }

    #[test]
    fn liveness_retry_does_not_drop_targets_without_neighbor_cache_entries() {
        let hosts = vec![
            ("cached".into(), "127.0.0.1".parse().unwrap()),
            ("uncached".into(), "127.0.0.2".parse().unwrap()),
            ("confirmed".into(), "127.0.0.3".parse().unwrap()),
        ];
        let confirmed = std::collections::BTreeSet::from(["confirmed".to_string()]);
        let neighbors = std::collections::BTreeSet::from(["cached".to_string()]);
        assert_eq!(
            super::liveness_retry_hosts(&hosts, &confirmed, None).len(),
            2
        );
        let later = super::liveness_retry_hosts(&hosts, &confirmed, Some(&neighbors));
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].0, "cached");
    }

    #[test]
    fn a_lost_verification_connect_keeps_a_discovery_proven_open_port() {
        // Discovery already completed a handshake for this port, so the service
        // must survive a failed follow-up connect with an honest basis instead of
        // disappearing from the inventory.
        let service = super::unverified_open_service(8008);
        assert_eq!(service.port, 8008);
        assert_eq!(service.protocol, "TCP");
        assert!(service.evidence.contains("discovery"));
        assert!(service.basis.contains("not verified"));
        assert!(service.web_pages.is_empty());
        assert!(service.web_probe_error.is_some());
        assert!(service.fingerprint.protocol_checks.is_empty());
    }

    #[test]
    fn liveness_retries_every_unconfirmed_host_before_narrowing_to_neighbors() {
        let neighbors = std::collections::BTreeSet::from(["cached".to_string()]);
        // The broad rounds must not be gated by a cached neighbor row: a sleeping
        // wireless client loses that row precisely when it needs the retry.
        assert!(super::retry_gate(0, &neighbors).is_none());
        assert!(super::retry_gate(1, &neighbors).is_none());
        // Only the final round narrows to neighbor evidence.
        assert!(super::retry_gate(2, &neighbors).is_some());
        assert_eq!(super::LIVENESS_BROAD_RETRY_ROUNDS, 2);
        const { assert!(super::LIVENESS_RETRY_ROUNDS > super::LIVENESS_BROAD_RETRY_ROUNDS) };

        let hosts = vec![("sleepy".into(), "127.0.0.4".parse().unwrap())];
        let confirmed = std::collections::BTreeSet::new();
        let broad = super::retry_gate(1, &neighbors);
        assert_eq!(
            super::liveness_retry_hosts(&hosts, &confirmed, broad).len(),
            1,
            "a host without a neighbor row must still be retried"
        );
        let narrow = super::retry_gate(2, &neighbors);
        assert!(
            super::liveness_retry_hosts(&hosts, &confirmed, narrow).is_empty(),
            "the narrowing round may skip hosts without neighbor evidence"
        );
    }

    use super::*;
    #[test]
    fn liveness_gate_scans_only_confirmed_hosts_and_honors_explicit_url_ports() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-liveness-gate"));
        let mut db = Store::open(&directory).unwrap();
        db.workspace.assurance.policy.enabled = true;
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.status = "running".into();
        task.assets.clear();
        task.findings.clear();
        task.checked = 0;
        task.total = 100;
        let id = task.id.clone();
        db.workspace.tasks.push(task);
        let store = Arc::new(Mutex::new(db));
        let settings = Settings {
            scan_mode: "socket".into(),
            timeout_ms: 100,
            deep_analysis: false,
            ..Default::default()
        };
        let host = format!("http://127.0.0.1:{port}/");
        let hosts = vec![
            (host.clone(), "127.0.0.1".parse().unwrap()),
            ("127.0.0.2".into(), "127.0.0.2".parse().unwrap()),
            ("0.0.0.0".into(), "0.0.0.0".parse().unwrap()),
        ];
        let live = confirm_alive_hosts(
            &store,
            &id,
            &hosts,
            &[closed_port],
            &settings,
            &crate::advanced::Options::default(),
        )
        .unwrap();
        assert_eq!(live, vec![(host.clone(), "127.0.0.1".parse().unwrap())]);
        let open = discover_open(&store, &id, &live, &[closed_port], &settings, "", false).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].host, host);
        assert_eq!(open[0].port, port);
        let db = store.lock().unwrap();
        let task = &db.workspace.tasks[0];
        assert_eq!(task.assets.len(), 1);
        assert_eq!(
            task.assets[0].discovery.liveness.as_ref().unwrap().outcome,
            "alive"
        );
        assert_eq!(
            task.assets[0]
                .discovery
                .liveness
                .as_ref()
                .unwrap()
                .icmp
                .as_ref()
                .unwrap()
                .status,
            "unavailable"
        );
        drop(db);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn selected_custom_port_profile_runs_during_analysis_and_survives_append_and_reload() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = stop.clone();
        let server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            let mut commands = 0;
            while !done.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
                let mut command = [0; 4];
                if stream.read_exact(&mut command).is_err() {
                    continue;
                }
                let body: &[u8] = match &command { b"ruok" => b"imok", b"envi" => b"Environment:\nzookeeper.version=3.9.3,fixture\nhost.name=fixture\nos.name=Linux\n", b"stat" => b"Zookeeper version: 3.9.3,fixture\nMode: standalone\n", _ => continue };
                stream.write_all(body).unwrap();
                commands += 1;
            }
            commands
        });
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-additional-scan"));
        let mut db = Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.targets = "127.0.0.1".into();
        task.ports = address.port().to_string();
        task.assets.clear();
        task.findings.clear();
        task.status = "running".into();
        task.assessments = false;
        task.nuclei = None;
        task.audit = Default::default();
        task.advanced = crate::advanced::Options {
            extended_checks: true,
            discovery_profile: "zookeeper".into(),
            ..Default::default()
        };
        let id = task.id.clone();
        db.workspace.tasks.push(task.clone());
        let store = Arc::new(Mutex::new(db));
        let snapshot = crate::nvd_mirror::Mirror::new(&directory)
            .snapshot(vec![], Default::default(), Default::default())
            .unwrap();
        let settings = Settings {
            workers: 1,
            timeout_ms: 250,
            ..Default::default()
        };
        let open = [OpenPort {
            host: "127.0.0.1".into(),
            ip: address.ip(),
            port: address.port(),
            tcp_stack: None,
        }];
        for _ in 0..2 {
            analyze_open(
                &store,
                &id,
                &open,
                &settings,
                &task,
                &[],
                &snapshot,
                &directory.join("osv"),
            )
            .unwrap();
            task.append_mode = true;
            let mut db = store.lock().unwrap();
            let saved = db.workspace.tasks.iter_mut().find(|t| t.id == id).unwrap();
            saved.append_mode = true;
            assert_eq!(saved.assets.len(), 1);
            assert_eq!(saved.assets[0].services.len(), 1);
            let f = &saved.assets[0].services[0].fingerprint;
            assert_eq!(f.product.as_deref(), Some("Apache ZooKeeper"));
            assert_eq!(f.version.as_deref(), Some("3.9.3"));
            assert!(
                f.identity_evidence
                    .iter()
                    .any(|i| i.source == "zookeeper-envi")
            );
        }
        stop.store(true, Ordering::Relaxed);
        assert_eq!(server.join().unwrap(), 6);
        store.lock().unwrap().save().unwrap();
        drop(store);
        let db = Store::open(&directory).unwrap();
        assert_eq!(
            db.workspace.tasks[0].assets[0].services[0]
                .fingerprint
                .version
                .as_deref(),
            Some("3.9.3")
        );
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn udp_only_responder_survives_a_failed_tcp_icmp_gate_and_silence_stays_out_of_inventory() {
        let socket =
            std::net::UdpSocket::bind("127.0.0.2:5683").expect("exclusive loopback CoAP fixture");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let responder = thread::spawn(move || {
            let mut request = [0; 8192];
            let (length, peer) = socket.recv_from(&mut request).unwrap();
            assert!(length >= 12);
            let mut reply = vec![0x68, 69, request[2], request[3]];
            reply.extend_from_slice(&request[4..12]);
            reply.extend_from_slice(b"\xc1\x28\xff</fixture>;rt=\"fixture\"");
            socket.send_to(&reply, peer).unwrap();
        });
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-udp-gate"));
        let mut db = Store::open(&directory).unwrap();
        db.workspace.settings.timeout_ms = 150;
        db.workspace.assurance.policy = crate::scan_policy::Policy {
            enabled: true,
            allowed: "127.0.0.0/8".into(),
            ports: "5683".into(),
            ..Default::default()
        };
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.targets = "127.0.0.2".into();
        task.ports = "5683".into();
        task.assets.clear();
        task.findings.clear();
        task.status = "running".into();
        task.assessments = false;
        task.nuclei = None;
        task.audit = Default::default();
        task.advanced = crate::advanced::Options {
            tcp: false,
            udp: true,
            udp_ports: "5683".into(),
            ..Default::default()
        };
        let id = task.id.clone();
        db.workspace.tasks.push(task);
        let store = Arc::new(Mutex::new(db));
        run_task(store.clone(), id.clone(), &Resolver::start(), None);
        responder.join().unwrap();
        {
            let db = store.lock().unwrap();
            let task = db.workspace.tasks.iter().find(|t| t.id == id).unwrap();
            assert_eq!(task.status, "completed", "{:?}", task.error);
            assert_eq!(task.assets.len(), 1);
            assert!(task.assets[0].services.is_empty());
            assert_eq!(task.assets[0].discovery.udp[0].protocol, "CoAP");
            assert_eq!(
                db.workspace.assurance.coverage[&id].hosts["127.0.0.2"].udp[0].status,
                "responded"
            );
        }
        // No listener remains. A refused/silent datagram cannot invent another asset.
        {
            let mut db = store.lock().unwrap();
            let task = db.workspace.tasks.iter_mut().find(|t| t.id == id).unwrap();
            task.status = "running".into();
            task.assets.clear();
        }
        run_task(store.clone(), id.clone(), &Resolver::start(), None);
        {
            let db = store.lock().unwrap();
            let task = db.workspace.tasks.iter().find(|t| t.id == id).unwrap();
            assert!(task.assets.is_empty());
            assert_ne!(
                db.workspace.assurance.coverage[&id].hosts["127.0.0.2"].udp[0].status,
                "responded"
            );
        }
        drop(store);
        let restored = Store::open(&directory).unwrap();
        assert!(restored.workspace.tasks[0].assets.is_empty());
        drop(restored);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn extended_inventory_runs_on_identified_custom_ports_and_survives_reload() {
        use std::io::{BufRead, BufReader, Write};
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-native-scan"));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = stopped.clone();
        let server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            let mut inventories = 0;
            while !finished.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                let (mut socket, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("Fixture listener: {error}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                if socket.write_all(b"@RSYNCD: 31.0\n").is_err() {
                    continue;
                }
                let mut input = BufReader::new(socket.try_clone().unwrap());
                let mut line = Vec::new();
                if input.read_until(b'\n', &mut line).is_ok() && line == b"@RSYNCD: 29.0\n" {
                    line.clear();
                    input.read_until(b'\n', &mut line).unwrap();
                    assert_eq!(line, b"\n");
                    socket
                        .write_all(b"public\tRead only\n@RSYNCD: EXIT\n")
                        .unwrap();
                    inventories += 1;
                }
            }
            inventories
        });
        let mut db = Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.targets = "127.0.0.1".into();
        task.ports = address.port().to_string();
        task.assets.clear();
        task.findings.clear();
        task.status = "running".into();
        task.advanced.extended_checks = true;
        let id = task.id.clone();
        db.workspace.tasks.push(task.clone());
        let store = Arc::new(Mutex::new(db));
        let snapshot = crate::nvd_mirror::Mirror::new(&directory)
            .snapshot(vec![], Default::default(), Default::default())
            .unwrap();
        let settings = Settings {
            workers: 1,
            deep_analysis: true,
            timeout_ms: 500,
            ..Default::default()
        };
        let result = analyze_open(
            &store,
            &id,
            &[OpenPort {
                host: "127.0.0.1".into(),
                ip: address.ip(),
                port: address.port(),
                tcp_stack: None,
            }],
            &settings,
            &task,
            &[],
            &snapshot,
            &directory.join("osv"),
        );
        stopped.store(true, Ordering::Relaxed);
        let inventories = server.join().unwrap();
        result.unwrap();
        assert_eq!(inventories, 1);
        store.lock().unwrap().save().unwrap();
        drop(store);
        let restored = Store::open(&directory).unwrap();
        let service = &restored
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .unwrap()
            .assets[0]
            .services[0];
        assert_eq!(service.name, "Rsync");
        let row = service
            .fingerprint
            .protocol_checks
            .iter()
            .find(|row| row.id == "native-rsync-modules")
            .unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Modules"], ["public\tRead only"]);
        assert!(crate::protocol_checks::validate(
            &service.fingerprint.protocol_checks
        ));
        drop(restored);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn hostname_resolution_cannot_bypass_ip_exclusions() {
        let target = crate::targets::Target::parse("server.example.test").unwrap();
        let denied =
            crate::targets::NetworkScope::from_exclusions("192.0.2.0/24 blocked.example.test")
                .unwrap();
        assert!(
            resolve_scoped(&target, &[389], &denied, |_, _| Ok(vec![
                "192.0.2.10".parse().unwrap()
            ]))
            .unwrap_err()
            .contains("excluded")
        );
        assert!(resolution_failure_aborts_task(
            "Resolved address 192.0.2.10 is excluded; revise the hostname target or exclusions before retrying"
        ));
        assert!(!resolution_failure_aborts_task(
            "Could not resolve blocked.example.test"
        ));
        assert_eq!(
            resolve_scoped(&target, &[389], &denied, |_, _| Ok(vec![
                "198.51.100.10".parse().unwrap()
            ]))
            .unwrap()
            .to_string(),
            "198.51.100.10"
        );
        assert_eq!(
            resolve_scoped(&target, &[389], &denied, |_, _| Err(
                "Synthetic DNS timeout".into()
            ))
            .unwrap_err(),
            "Synthetic DNS timeout"
        );
    }
    #[test]
    fn candidates_put_ipv4_first_and_preserve_family_order_without_duplicates() {
        let ipv6_a: IpAddr = "2001:db8::1".parse().unwrap();
        let ipv6_b: IpAddr = "2001:db8::2".parse().unwrap();
        let ipv4_a: IpAddr = "192.0.2.1".parse().unwrap();
        let ipv4_b: IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(
            order_candidates([ipv6_a, ipv4_a, ipv6_b, ipv4_a, ipv4_b, ipv6_a]),
            vec![ipv4_a, ipv4_b, ipv6_a, ipv6_b]
        );
        assert!(order_candidates(std::iter::empty()).is_empty());
    }

    #[test]
    fn excluded_first_candidate_falls_back_to_the_next_permitted_one() {
        let denied = crate::targets::NetworkScope::from_exclusions("192.0.2.0/24").unwrap();
        let candidates: Vec<IpAddr> = ["192.0.2.10", "2001:db8::10"]
            .into_iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        assert_eq!(
            select_candidate(&candidates, &denied).unwrap(),
            candidates[1]
        );
        let only_excluded = &candidates[..1];
        let error = select_candidate(only_excluded, &denied).unwrap_err();
        assert!(error.contains("is excluded"), "{error}");
        assert!(resolution_failure_aborts_task(&error));
        assert_eq!(
            select_candidate(&[], &denied).unwrap_err(),
            "No IP address was resolved for the target"
        );
        assert!(!resolution_failure_aborts_task(
            "No IP address was resolved for the target"
        ));
    }

    #[test]
    fn shared_resolver_is_one_process_wide_instance() {
        let first = shared_resolver();
        let second = shared_resolver();
        assert!(std::ptr::eq(first, second));
        // Literal addresses bypass DNS but still exercise the shared entry point.
        assert_eq!(
            first.resolve("127.0.0.1", 80).unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            first.resolve_all("127.0.0.1", 80).unwrap(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn adaptive_cadence_slows_on_loss_and_recovers_under_ceiling() {
        let cadence = DiscoveryCadence::new(1000);
        assert_eq!(cadence.rate(), 1000);
        cadence.feedback(false);
        assert_eq!(cadence.rate(), 500);
        for _ in 0..1000 {
            cadence.feedback(true);
        }
        assert!(cadence.rate() <= 1000);
        assert!(cadence.rate() > 500);
    }
    #[test]
    fn central_cadence_does_not_reserve_long_uncancellable_sleeps() {
        let cadence = DiscoveryCadence::new(1);
        assert!(cadence.wait(|| true));
        let started = std::time::Instant::now();
        assert!(!cadence.wait(|| false));
        assert!(started.elapsed() < Duration::from_millis(500));
    }
    #[test]
    fn socket_discovery_records_real_loopback_outcomes() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-coverage-loopback"));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut db = Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.targets = "127.0.0.1".into();
        task.ports = port.to_string();
        task.status = "running".into();
        task.assets.clear();
        let id = task.id.clone();
        db.workspace.tasks.push(task);
        crate::coverage::begin(&mut db.workspace, &id);
        let store = Arc::new(Mutex::new(db));
        let settings = Settings {
            scan_mode: "socket".into(),
            socket_concurrency: 1,
            timeout_ms: 100,
            ..Default::default()
        };
        assert_eq!(
            socket_discover(
                &store,
                &id,
                &[("127.0.0.1".into(), "127.0.0.1".parse().unwrap())],
                &[port],
                &settings,
                "",
            )
            .unwrap()
            .len(),
            1
        );
        let db = store.lock().unwrap();
        assert!(
            db.workspace.assurance.coverage[&id].hosts["127.0.0.1"]
                .responded
                .contains(&port)
        );
        // An open port is surfaced as a placeholder service during discovery,
        // before the analysis phase can run.
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .unwrap();
        let asset = task
            .assets
            .iter()
            .find(|asset| asset.host == "127.0.0.1")
            .expect("discovered asset is visible");
        assert!(
            asset
                .services
                .iter()
                .any(|service| service.port == port && service.basis == "Open TCP port"),
            "placeholder service is recorded during discovery"
        );
        drop(db);
        drop(store);
        drop(listener);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn found_tcp_pairs_respect_each_url_port_scope() {
        let ip = "192.0.2.1".parse::<Ipv4Addr>().unwrap();
        let hosts = vec![
            ("https://192.0.2.1:8443/app".into(), IpAddr::V4(ip)),
            ("192.0.2.1".into(), IpAddr::V4(ip)),
        ];
        let result = endpoints_for(&hosts, &[(ip, 22), (ip, 8443)], &[22], &Default::default());
        assert_eq!(result.len(), 2);
        assert!(
            result
                .iter()
                .all(|port| port.host.contains("https://") == (port.port == 8443))
        );
    }
    #[test]
    fn targeted_verification_keeps_positive_proof_and_rejects_incomplete_negatives() {
        let mut service = Service {
            port: 23,
            protocol: "TCP".into(),
            name: "Telnet".into(),
            evidence: "Connected fixture".into(),
            basis: "Port convention".into(),
            web_pages: vec![],
            web_probe_error: None,
            desktop_captures: Vec::new(),
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: vec![],
        };
        let mut rule=crate::vulnerability::catalog().iter().find(|r|matches!(&r.matcher,crate::vulnerability::Matcher::Port{ports} if ports.contains(&23))).unwrap().clone();
        service
            .fingerprint
            .errors
            .push("Unrelated protocol identification failed".into());
        assert!(
            verification_evidence("192.0.2.10", &service, &rule)
                .unwrap()
                .0
        );
        rule.matcher = crate::vulnerability::Matcher::Port { ports: vec![22] };
        assert!(verification_evidence("192.0.2.10", &service, &rule).is_err());
        service.fingerprint.errors.clear();
        assert!(
            !verification_evidence("192.0.2.10", &service, &rule)
                .unwrap()
                .0
        );
    }
    #[test]
    fn exposures_are_not_claimed_as_confirmed_cves() {
        let service = Service {
            port: 23,
            protocol: "TCP".into(),
            name: "Telnet".into(),
            evidence: String::new(),
            basis: "Port convention".into(),
            web_pages: Vec::new(),
            web_probe_error: None,
            desktop_captures: Vec::new(),
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: Vec::new(),
        };
        let finding = assessment("192.0.2.1", &service).unwrap();
        assert!(finding.evidence.contains("not a confirmed vulnerability"));
        assert_eq!(finding.severity, "info");
        assert!(
            assessment(
                "host",
                &Service {
                    port: 443,
                    ..service
                }
            )
            .is_none()
        );
    }
    #[test]
    fn random_scan_order_is_stable_for_one_seed() {
        let original: Vec<(String, IpAddr)> = (1..8)
            .map(|octet| {
                (
                    format!("192.0.2.{octet}"),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)),
                )
            })
            .collect();
        let mut shuffled = original.clone();
        shuffle_hosts(&mut shuffled, 0xC0A0_5CA1);
        let mut again = original.clone();
        shuffle_hosts(&mut again, 0xC0A0_5CA1);
        assert_eq!(shuffled, again);
        assert_ne!(shuffled, original);
        let mut ordered = original.clone();
        let before = ordered.clone();
        shuffle_hosts(&mut ordered, 1);
        assert_ne!(ordered, before);
    }

    #[test]
    fn safe_ad_discovery_does_not_wait_for_initial_nvd_download() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.assessments = true;
        task.safe_discovery = None;
        assert!(needs_nvd_catalog(&task));
        task.safe_discovery = Some(Default::default());
        assert!(!needs_nvd_catalog(&task));
        task.safe_discovery = None;
        task.assessments = false;
        assert!(!needs_nvd_catalog(&task));
    }

    #[test]
    fn active_tasks_track_multiple_concurrent_ids_up_to_cap() {
        let directory = std::env::temp_dir().join(format!(
            "cumo-active-tasks-{}-{}",
            std::process::id(),
            now()
        ));
        let mut db = Store::open(&directory).unwrap();
        assert_eq!(MAX_ACTIVE_TASKS, 8);
        for index in 0..MAX_ACTIVE_TASKS {
            assert!(db.active_tasks.insert(format!("task-{index}")));
        }
        assert_eq!(db.active_tasks.len(), MAX_ACTIVE_TASKS);
        assert!(db.has_active_scan());
        // Cap is enforced by the scheduler before insert, not by the set type.
        assert!(db.active_tasks.len() >= MAX_ACTIVE_TASKS);
        db.active_tasks.remove("task-0");
        assert_eq!(db.active_tasks.len(), MAX_ACTIVE_TASKS - 1);
        assert!(db.active_tasks.insert("task-overflow".into()));
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn admission_key_is_stable_and_unique_per_workspace() {
        let first_dir = std::env::temp_dir().join(crate::operations::id("cumo-admission-first"));
        let second_dir = std::env::temp_dir().join(crate::operations::id("cumo-admission-second"));
        let first = Store::open(&first_dir).unwrap();
        let second = Store::open(&second_dir).unwrap();
        assert_eq!(first.admission_key(), first.admission_key());
        assert_ne!(first.admission_key(), second.admission_key());
        drop((first, second));
        std::fs::remove_dir_all(first_dir).unwrap();
        std::fs::remove_dir_all(second_dir).unwrap();
    }

    #[test]
    fn active_task_guard_clears_slot_and_fails_running_task() {
        let directory = std::env::temp_dir().join(format!(
            "cumo-active-guard-{}-{}",
            std::process::id(),
            now()
        ));
        let mut db = Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        let id = task.id.clone();
        task.status = "running".into();
        db.workspace.tasks.push(task);
        db.active_tasks.insert(id.clone());
        let store = Arc::new(Mutex::new(db));
        {
            let _guard = ActiveTaskGuard {
                store: store.clone(),
                id: id.clone(),
                admission: None,
            };
        }
        let db = store.lock().unwrap();
        assert!(!db.active_tasks.contains(&id));
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .unwrap();
        assert_eq!(task.status, "failed");
        assert!(
            task.error
                .as_deref()
                .unwrap()
                .contains("before results were finalized")
        );
        drop(db);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn merge_append_findings_preserves_triage_and_nuclei() {
        let mut findings = vec![
            Finding {
                id: "keep-triage".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Old exposure".into(),
                severity: "low".into(),
                evidence: "old".into(),
                recommendation: "review".into(),
                rule_id: "exposure-http".into(),
                status: "reviewed".into(),
                history: vec![FindingEvent {
                    timestamp: 1,
                    action: "reviewed".into(),
                    status: "reviewed".into(),
                    evidence: "operator".into(),
                }],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
            Finding {
                id: "nuclei-hit".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Nuclei".into(),
                severity: "medium".into(),
                evidence: "template".into(),
                recommendation: "review".into(),
                rule_id: "nuclei-abc".into(),
                status: "accepted".into(),
                history: vec![],
                finding_type: "nuclei_template_match".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
        ];
        let regenerated = vec![Finding {
            id: "new-id".into(),
            host: "192.0.2.1".into(),
            port: 80,
            title: "New exposure".into(),
            severity: "low".into(),
            evidence: "new".into(),
            recommendation: "review".into(),
            rule_id: "exposure-http".into(),
            status: "open".into(),
            history: vec![],
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: vec![],
        }];
        let mut web = findings[0].clone();
        web.id = "keep-web".into();
        web.rule_id = "web-policy-location".into();
        web.finding_type = "web_policy_indicator".into();
        web.status = "open".into();
        findings.push(web);
        crate::scan_reconcile::merge_append_findings(
            &mut findings,
            "192.0.2.1",
            80,
            regenerated,
            true,
        );
        assert_eq!(findings.len(), 3);
        assert_eq!(
            findings
                .iter()
                .find(|finding| finding.id == "keep-web")
                .unwrap()
                .status,
            "open"
        );
        let exposure = findings
            .iter()
            .find(|finding| finding.rule_id == "exposure-http")
            .unwrap();
        assert_eq!(exposure.id, "keep-triage");
        assert_eq!(exposure.status, "reviewed");
        assert_eq!(exposure.evidence, "new");
        assert_eq!(exposure.history.len(), 1);
        let nuclei = findings
            .iter()
            .find(|finding| finding.finding_type == "nuclei_template_match")
            .unwrap();
        assert_eq!(nuclei.status, "accepted");
    }

    #[test]
    fn merge_append_findings_keeps_accepted_and_resolves_stale_open() {
        let mut findings = vec![
            Finding {
                id: "keep-accepted".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Accepted exposure".into(),
                severity: "low".into(),
                evidence: "old".into(),
                recommendation: "review".into(),
                rule_id: "exposure-gone".into(),
                status: "accepted".into(),
                history: vec![],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
            Finding {
                id: "resolve-open".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Stale open".into(),
                severity: "info".into(),
                evidence: "old".into(),
                recommendation: "review".into(),
                rule_id: "exposure-stale".into(),
                status: "open".into(),
                history: vec![],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
        ];
        crate::scan_reconcile::merge_append_findings(
            &mut findings,
            "192.0.2.1",
            80,
            Vec::new(),
            true,
        );
        assert_eq!(findings.len(), 2);
        let accepted = findings
            .iter()
            .find(|finding| finding.id == "keep-accepted")
            .unwrap();
        assert_eq!(accepted.status, "accepted");
        let resolved = findings
            .iter()
            .find(|finding| finding.id == "resolve-open")
            .unwrap();
        assert_eq!(resolved.status, "resolved");
        assert_eq!(resolved.history.last().unwrap().action, "status_changed");
        assert!(
            resolved
                .history
                .last()
                .unwrap()
                .evidence
                .contains("no longer matched")
        );
    }

    #[test]
    fn duplicate_cve_rows_from_different_engines_are_merged() {
        let cve =
            |rule: &str, severity: &str, finding_type: &str, description: Option<&str>| Finding {
                id: format!("id-{rule}"),
                host: "192.168.1.1".into(),
                port: 443,
                title: format!("{rule} title"),
                severity: severity.into(),
                evidence: format!("{rule} evidence"),
                recommendation: "upgrade".into(),
                rule_id: rule.into(),
                status: "open".into(),
                history: Vec::new(),
                finding_type: finding_type.into(),
                confidence: "candidate".into(),
                vulnerability_id: Some("CVE-2020-11022".into()),
                cvss_score: Some(6.1),
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: description.map(str::to_owned),
                http_exchange: None,
                references: vec![format!("https://example.test/{rule}")],
            };
        let merged = merge_cve_findings(vec![
            cve("osv", "info", "osv_package_candidate", Some("OSV summary")),
            cve(
                "version",
                "medium",
                "version_match_candidate",
                Some("NVD summary"),
            ),
            cve("vendor", "medium", "vendor_version_candidate", None),
        ]);
        assert_eq!(merged.len(), 1);
        let finding = &merged[0];
        assert_eq!(finding.rule_id, "version");
        assert_eq!(finding.description.as_deref(), Some("NVD summary"));
        assert_eq!(finding.references.len(), 3);
        assert_eq!(finding.severity, "medium");
    }

    #[test]
    fn retire_closed_append_endpoints_resolves_stale_open_findings() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.assets = vec![Asset {
            host: "192.0.2.1".into(),
            services: vec![
                Service {
                    port: 80,
                    protocol: "tcp".into(),
                    name: "http".into(),
                    evidence: String::new(),
                    basis: "fixture".into(),
                    web_pages: Vec::new(),
                    web_probe_error: None,
                    desktop_captures: Vec::new(),
                    fingerprint: Default::default(),
                    audit: Default::default(),
                    exposure_observations: Vec::new(),
                },
                Service {
                    port: 443,
                    protocol: "tcp".into(),
                    name: "https".into(),
                    evidence: String::new(),
                    basis: "fixture".into(),
                    web_pages: Vec::new(),
                    web_probe_error: None,
                    desktop_captures: Vec::new(),
                    fingerprint: Default::default(),
                    audit: Default::default(),
                    exposure_observations: Vec::new(),
                },
            ],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        task.findings = vec![
            Finding {
                id: "f-open".into(),
                host: "192.0.2.1".into(),
                port: 443,
                title: "Closed later".into(),
                severity: "info".into(),
                evidence: "old".into(),
                recommendation: "review".into(),
                rule_id: "exposure-https".into(),
                status: "open".into(),
                history: vec![],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
            Finding {
                id: "f-accepted".into(),
                host: "192.0.2.1".into(),
                port: 443,
                title: "Keep".into(),
                severity: "info".into(),
                evidence: "old".into(),
                recommendation: "review".into(),
                rule_id: "exposure-https-2".into(),
                status: "accepted".into(),
                history: vec![],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
            Finding {
                id: "f-alive".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Still open".into(),
                severity: "info".into(),
                evidence: "ok".into(),
                recommendation: "review".into(),
                rule_id: "exposure-http".into(),
                status: "open".into(),
                history: vec![],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            },
        ];
        let mut web = task.findings[0].clone();
        web.id = "web-no-coverage".into();
        web.finding_type = "web_policy_indicator".into();
        task.findings.push(web);
        let refused = std::collections::HashSet::from([("192.0.2.1".to_string(), 443u16)]);
        crate::scan_reconcile::retire_closed_append_endpoints(
            &mut task,
            &refused,
            &["192.0.2.1".into()],
        );
        assert_eq!(
            task.findings
                .iter()
                .find(|finding| finding.id == "web-no-coverage")
                .unwrap()
                .status,
            "open"
        );
        assert_eq!(task.assets[0].services.len(), 1);
        assert_eq!(task.assets[0].services[0].port, 80);
        let closed = task
            .findings
            .iter()
            .find(|finding| finding.id == "f-open")
            .unwrap();
        assert_eq!(closed.status, "resolved");
        assert!(closed.history.iter().any(|event| {
            event.action == "status_changed" && event.evidence.contains("append rediscovery")
        }));
        assert_eq!(
            task.findings
                .iter()
                .find(|finding| finding.id == "f-accepted")
                .unwrap()
                .status,
            "accepted"
        );
        assert_eq!(
            task.findings
                .iter()
                .find(|finding| finding.id == "f-alive")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn silent_or_incomplete_append_evidence_keeps_services_and_findings() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.assets = vec![Asset {
            host: "192.0.2.1".into(),
            services: vec![Service {
                port: 443,
                protocol: "tcp".into(),
                name: "https".into(),
                evidence: String::new(),
                basis: "fixture".into(),
                web_pages: Vec::new(),
                web_probe_error: None,
                desktop_captures: Vec::new(),
                fingerprint: Default::default(),
                audit: Default::default(),
                exposure_observations: Vec::new(),
            }],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        task.findings = vec![Finding {
            id: "f-timeout".into(),
            host: "192.0.2.1".into(),
            port: 443,
            title: "Timed out".into(),
            severity: "info".into(),
            evidence: "old".into(),
            recommendation: "review".into(),
            rule_id: "exposure-https".into(),
            status: "open".into(),
            history: vec![],
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: vec![],
        }];
        let refused = std::collections::HashSet::new();
        crate::scan_reconcile::retire_closed_append_endpoints(
            &mut task,
            &refused,
            &["192.0.2.1".into()],
        );
        assert_eq!(task.assets[0].services.len(), 1);
        assert_eq!(task.findings[0].status, "open");
        assert!(task.findings[0].history.is_empty());
    }

    #[test]
    fn failed_detector_does_not_resolve_unmatched_append_findings() {
        let mut findings = vec![Finding {
            id: "f-osv".into(),
            host: "192.0.2.1".into(),
            port: 80,
            title: "Package finding".into(),
            severity: "medium".into(),
            evidence: "old".into(),
            recommendation: "review".into(),
            rule_id: "osv-package".into(),
            status: "open".into(),
            history: vec![],
            finding_type: "vulnerability".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: vec![],
        }];
        crate::scan_reconcile::merge_append_findings(
            &mut findings,
            "192.0.2.1",
            80,
            Vec::new(),
            false,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, "open");
        assert!(findings[0].history.is_empty());
    }

    #[test]
    fn merge_web_page_screenshots_keeps_prior_capture() {
        let prior = vec![WebPage {
            url: "https://192.0.2.1/".into(),
            scheme: "https".into(),
            status_code: 200,
            content_type: "text/html".into(),
            title: "Captured".into(),
            screenshot: Some("shot.webp".into()),
            screenshot_error: None,
            authenticated: false,
        }];
        let mut pages = vec![WebPage {
            url: "https://192.0.2.1/".into(),
            scheme: "https".into(),
            status_code: 200,
            content_type: "text/html".into(),
            title: String::new(),
            screenshot: None,
            screenshot_error: Some("reload failed".into()),
            authenticated: false,
        }];
        merge_web_page_screenshots(&mut pages, &prior);
        assert_eq!(pages[0].screenshot.as_deref(), Some("shot.webp"));
        assert_eq!(pages[0].title, "Captured");
        assert!(pages[0].screenshot_error.is_none());
    }

    #[test]
    fn wait_until_runnable_rejects_stopped_and_failed() {
        let directory = std::env::temp_dir().join(format!(
            "cumo-runnable-gate-{}-{}",
            std::process::id(),
            now()
        ));
        let mut db = Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        let id = task.id.clone();
        task.status = "stopped".into();
        db.workspace.tasks.push(task);
        let store = Arc::new(Mutex::new(db));
        assert!(!wait_until_runnable(&store, &id));
        store.lock().unwrap().workspace.tasks[0].status = "failed".into();
        assert!(!wait_until_runnable(&store, &id));
        store.lock().unwrap().workspace.tasks[0].status = "running".into();
        assert!(wait_until_runnable(&store, &id));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn poisoned_workspace_lock_returns_an_operational_error() {
        let directory = std::env::temp_dir().join(format!(
            "cumo-poisoned-lock-{}-{}",
            std::process::id(),
            now()
        ));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let poisoned = store.clone();
        let _ = thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("test workspace lock poisoning");
        })
        .join();

        let error = match lock_store(&store) {
            Ok(_) => panic!("poisoned workspace lock must be rejected"),
            Err(error) => error,
        };
        assert!(error.contains("restart Cumo"));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
#[path = "scan_selection_tests.rs"]
mod scan_selection_tests;

#[cfg(test)]
mod network_observation_tests {
    use super::*;
    #[test]
    fn unavailable_and_router_only_evidence_do_not_invent_assets() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.assets.clear();
        let host = "192.168.112.1";
        let ip = host.parse().unwrap();
        for status in ["unavailable", "unknown", "cached"] {
            record_network_observations(
                &mut task,
                host,
                ip,
                Some(crate::neighbor_discovery::Observation {
                    status: status.into(),
                    ..Default::default()
                }),
                Some(crate::network_path::Report {
                    status: "partial".into(),
                    ..Default::default()
                }),
            );
            assert!(
                task.assets.is_empty(),
                "{status} is not proof of a responding target"
            );
        }
        record_network_observations(
            &mut task,
            host,
            ip,
            Some(crate::neighbor_discovery::Observation {
                status: "confirmed".into(),
                ..Default::default()
            }),
            None,
        );
        assert_eq!(task.assets.len(), 1);
        record_network_observations(
            &mut task,
            host,
            ip,
            Some(crate::neighbor_discovery::Observation {
                status: "unavailable".into(),
                ..Default::default()
            }),
            None,
        );
        assert_eq!(task.assets.len(), 1);
        assert_eq!(
            task.assets[0].discovery.neighbor.as_ref().unwrap().status,
            "unavailable"
        );
        record_network_observations(
            &mut task,
            "192.168.112.2",
            "192.168.112.2".parse().unwrap(),
            None,
            Some(crate::network_path::Report {
                status: "complete".into(),
                ..Default::default()
            }),
        );
        assert_eq!(task.assets.len(), 2);
    }
    #[test]
    fn live_open_endpoints_are_registered_as_assets_before_analysis() {
        let directory =
            std::env::temp_dir().join(format!("cumo-open-asset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let mut db = crate::store::Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.status = "running".into();
        task.assets.clear();
        let id = task.id.clone();
        db.workspace.tasks.push(task);
        let first: IpAddr = "192.168.120.10".parse().unwrap();
        let second: IpAddr = "192.168.120.11".parse().unwrap();
        record_open_endpoint(&mut db, &id, "192.168.120.10", first, 80);
        // Idempotent for the same endpoint, and a second host gets its own asset.
        record_open_endpoint(&mut db, &id, "192.168.120.10", first, 80);
        record_open_endpoint(&mut db, &id, "192.168.120.11", second, 443);
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .unwrap();
        assert_eq!(task.assets.len(), 2);
        let asset = task
            .assets
            .iter()
            .find(|asset| asset.host == "192.168.120.10")
            .unwrap();
        assert_eq!(asset.discovery.address.as_deref(), Some("192.168.120.10"));
        assert_eq!(asset.services.len(), 1);
        assert_eq!(asset.services[0].port, 80);
        drop(db);
        let _ = std::fs::remove_dir_all(directory);
    }
}
