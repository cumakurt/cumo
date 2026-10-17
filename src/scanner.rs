// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::*,
    store::{Store, now},
};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
pub type SharedStore = Arc<Mutex<Store>>;

/// Upper bound on simultaneous running/paused scan workers inside one workspace.
pub const MAX_ACTIVE_TASKS: usize = 8;

fn lock_store(store: &SharedStore) -> Result<MutexGuard<'_, Store>, String> {
    store
        .lock()
        .map_err(|_| "Workspace lock was poisoned by an internal panic; restart Cumo".into())
}

type DnsRequest = (String, u16, std::sync::mpsc::Sender<Result<IpAddr, String>>);
#[derive(Clone)]
struct Resolver(std::sync::mpsc::SyncSender<DnsRequest>);
impl Resolver {
    fn start() -> Self {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<DnsRequest>(64);
        thread::spawn(move || {
            while let Ok((host, port, reply)) = receiver.recv() {
                let result = (host.as_str(), port)
                    .to_socket_addrs()
                    .map_err(|e| format!("Resolve {host}: {e}"))
                    .and_then(|addresses| {
                        let addresses = addresses.collect::<Vec<_>>();
                        addresses
                            .iter()
                            .find(|a| a.is_ipv4())
                            .or_else(|| addresses.first())
                            .map(|a| a.ip())
                            .ok_or_else(|| format!("No IP address for {host}"))
                    });
                if reply.send(result).is_err() {
                    eprintln!("Discarding DNS result after the task deadline");
                }
            }
        });
        Self(sender)
    }
    fn resolve(&self, host: &str, port: u16) -> Result<IpAddr, String> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(address);
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        self.0.try_send((host.into(), port, sender)).map_err(|_| {
            "DNS resolver is busy; retry later or use a literal IP address".to_string()
        })?;
        receiver
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| format!("DNS resolution timed out for {host} after 5 seconds"))?
    }
}

#[cfg(test)]
pub fn assessment(host: &str, service: &Service) -> Option<Finding> {
    crate::vulnerability::analyze(host, service)
        .into_iter()
        .find(|finding| finding.rule_id.starts_with("exposure-"))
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

fn probe(
    address: std::net::SocketAddr,
    host: &str,
    timeout: Duration,
    interface: &str,
    proxy: &str,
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
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: Vec::new(),
    };
    let mut buffer = [0u8; 4096];
    match stream.read(&mut buffer) {
        Ok(n) if n > 0 => {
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
            service.evidence = text;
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
    crate::web::discover(&mut service, address, host, timeout, proxy);
    Ok(Some(service))
}

pub fn start_scheduler(store: SharedStore) {
    thread::spawn(move || {
        let resolver = Arc::new(Resolver::start());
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
                    return;
                }
                if db.active_tasks.len() >= MAX_ACTIVE_TASKS {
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
                                && (!t.assessments || db.nvd_mirror.scan_ready())
                        })
                        .map(|t| t.id.clone());
                    if let Some(id) = &next {
                        let result = db.change(|db| {
                            let task = db.workspace.tasks.iter_mut().find(|t| &t.id == id).unwrap();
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
                                    db.workspace.tasks.iter_mut().find(|t| &t.id == id)
                                    && task.status == "queued"
                                {
                                    task.status = "failed".into();
                                    task.audit.passwords.clear();
                                    task.error =
                                        Some(format!("Could not persist task startup: {error}"));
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
                            .find(|t| &t.id == id)
                            .is_some_and(|t| t.status != "running")
                        {
                            None
                        } else {
                            db.active_tasks.insert(id.clone());
                            next
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(id) = next {
                let store = store.clone();
                let resolver = resolver.clone();
                thread::spawn(move || run_task(store, id, &resolver));
            }
            thread::sleep(Duration::from_millis(500));
        }
    });
}

struct OpenPort {
    host: String,
    ip: IpAddr,
    port: u16,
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
    task.checked = checked;
    db.task_progress(id);
    if previous / 1024 != checked / 1024 {
        db.save()?;
    }
    Ok(())
}

fn add_checked(store: &SharedStore, id: &str) -> Result<(), String> {
    let mut db = lock_store(store)?;
    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
        return Ok(());
    };
    task.checked += 1;
    let persist = task.checked % 1024 == 0;
    db.task_progress(id);
    if persist {
        db.save()?;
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
    // Keep probes short so empty addresses fail fast without inventing hosts.
    let timeout = Duration::from_millis(settings.timeout_ms.clamp(120, 350));
    let workers = settings.socket_concurrency.max(1).min(hosts.len()).min(256);
    let index = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let alive = Mutex::new(Vec::new());
    let skipped = AtomicUsize::new(0);
    let failure = Mutex::new(None::<String>);
    thread::scope(|scope| {
        for _ in 0..workers {
            let index = &index;
            let done = &done;
            let alive = &alive;
            let skipped = &skipped;
            let failure = &failure;
            scope.spawn(move || {
                loop {
                    if !wait_until_runnable(store, id) || failure.lock().unwrap().is_some() {
                        return;
                    }
                    let current = index.fetch_add(1, Ordering::Relaxed);
                    let Some((host, ip)) = hosts.get(current) else {
                        return;
                    };
                    let (report, probed) =
                        crate::advanced::check_host(*ip, ports, timeout, allow_icmp);
                    for _ in 0..probed {
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    let confirmed = report.outcome == "alive";
                    let outcome = report.outcome.clone();
                    match lock_store(store) {
                        Ok(mut db) => {
                            if let Some(task) =
                                db.workspace.tasks.iter_mut().find(|task| task.id == id)
                            {
                                // Only confirmed hosts become assets, and only while running.
                                if confirmed && task.status == "running" {
                                    let discovery = crate::advanced::Report {
                                        address: Some(ip.to_string()),
                                        ping: report.icmp.clone(),
                                        liveness: Some(report),
                                        udp: Vec::new(),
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
                                task.phase = format!("host liveness · {finished}/{}", hosts.len());
                            }
                            if finished.is_multiple_of(32)
                                && let Err(error) = db.save()
                            {
                                *failure.lock().unwrap() = Some(error);
                                return;
                            }
                        }
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    if confirmed && wait_until_runnable(store, id) {
                        alive.lock().unwrap().push((host.clone(), *ip));
                    } else {
                        skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
    }
    let mut alive = alive.into_inner().unwrap();
    alive.sort_by(|left, right| left.0.cmp(&right.0));
    lock_store(store)?.event(format!(
        "Task {id}: host liveness confirmed {} hosts · skipped {} unconfirmed",
        alive.len(),
        skipped.load(Ordering::Relaxed)
    ));
    lock_store(store)?.save()?;
    Ok(alive)
}

fn discover_open(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    ports: &[u16],
    settings: &Settings,
    interface: &str,
) -> Result<Vec<OpenPort>, String> {
    let mode = if settings.scan_mode == "socket" {
        "socket"
    } else {
        "pcap"
    };
    set_discovery(store, id, mode, settings)?;
    if mode == "socket" {
        return socket_discover(store, id, hosts, ports, settings, interface);
    }
    if hosts.iter().any(|(_, ip)| ip.is_ipv6()) {
        note_fallback(store, id, "IPv6 targets use native socket discovery")?;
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
    match crate::pcap_scan::syn_scan(
        &views,
        settings.scan_rate,
        tail,
        || wait_until_runnable(store, id),
        |sent| set_checked(store, id, sent),
    ) {
        Ok(found) => {
            let open = endpoints_for(hosts, &found, ports);
            let complete = wait_until_runnable(store, id);
            let hits = found.into_iter().collect::<std::collections::BTreeSet<_>>();
            let mut db = lock_store(store)?;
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
            if complete {
                'hosts: for (host, ip) in hosts {
                    let plan = crate::targets::explicit_port(host)
                        .map_or_else(|| ports.to_vec(), |p| vec![p]);
                    for port in plan {
                        if db
                            .workspace
                            .assurance
                            .coverage
                            .get(id)
                            .is_some_and(|r| r.recorded >= crate::coverage::MAX_RECORDS)
                        {
                            if let Some(r) = db.workspace.assurance.coverage.get_mut(id) {
                                r.truncated = true;
                            }
                            break 'hosts;
                        }
                        if let IpAddr::V4(ip) = ip
                            && !hits.contains(&(*ip, port))
                        {
                            crate::coverage::record(
                                &mut db.workspace,
                                id,
                                host,
                                &ip.to_string(),
                                port,
                                "no_positive_response",
                            );
                        }
                    }
                }
            }
            Ok(open)
        }
        Err(crate::pcap_scan::SynScanError::Unavailable(message)) => {
            note_fallback(store, id, &message)?;
            socket_discover(store, id, hosts, ports, settings, interface)
        }
        Err(crate::pcap_scan::SynScanError::Failed(message)) => Err(message),
    }
}

struct DiscoveryCadence {
    next: Mutex<std::time::Instant>,
    spacing: Duration,
}
impl DiscoveryCadence {
    fn new(rate: u32) -> Self {
        Self {
            next: Mutex::new(std::time::Instant::now()),
            spacing: Duration::from_nanos(1_000_000_000 / u64::from(rate.max(1))),
        }
    }
    fn wait(&self, active: impl Fn() -> bool) -> bool {
        loop {
            if !active() {
                return false;
            }
            let delay = {
                let mut next = self.next.lock().unwrap();
                let now = std::time::Instant::now();
                if now >= *next {
                    *next = now + self.spacing;
                    return true;
                }
                next.saturating_duration_since(now)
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
    let cadence = lock_store(store)?
        .workspace
        .assurance
        .policy
        .enabled
        .then(|| DiscoveryCadence::new(settings.scan_rate));
    let index = AtomicUsize::new(0);
    let open = Mutex::new(Vec::new());
    let failure = Mutex::new(None::<String>);
    let timeout = Duration::from_millis(settings.timeout_ms);
    thread::scope(|scope| {
        for _ in 0..settings.socket_concurrency.max(1) {
            let cadence = &cadence;
            let plans = &plans;
            let offsets = &offsets;
            let index = &index;
            let open = &open;
            let failure = &failure;
            scope.spawn(move || {
                loop {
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
                    if let Some(cadence) = cadence
                        && !cadence.wait(|| wait_until_runnable(store, id))
                    {
                        return;
                    }
                    let address = SocketAddr::new(*ip, port);
                    let outcome = match crate::net_policy::tcp_connect(address, timeout, interface)
                    {
                        Ok(_) => {
                            open.lock().unwrap().push(OpenPort {
                                host: host.clone(),
                                ip: *ip,
                                port,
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
                        Ok(mut db) => crate::coverage::record(
                            &mut db.workspace,
                            id,
                            host,
                            &ip.to_string(),
                            port,
                            outcome,
                        ),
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
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error);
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
            scope.spawn(move || {
                loop {
                    if !wait_until_runnable(store, id) || failure.lock().unwrap().is_some() {
                        return;
                    }
                    let current = index.fetch_add(1, Ordering::Relaxed);
                    let Some(endpoint) = open.get(current) else {
                        return;
                    };
                    let address = SocketAddr::new(endpoint.ip, endpoint.port);
                    let target =
                        crate::targets::Target::parse(&endpoint.host).expect("validated target");
                    let mut service = match probe(
                        address,
                        &endpoint.host,
                        Duration::from_millis(settings.timeout_ms),
                        &task.network_interface,
                        &task.http_proxy,
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    };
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
                        service.fingerprint =
                            crate::fingerprint::enrich(&endpoint.host, address, service);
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
                        if assessments && target.scheme.is_none() && !printer_skip {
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
                    let mut db = match lock_store(store) {
                        Ok(db) => db,
                        Err(error) => {
                            if let Ok(mut failure) = failure.lock() {
                                *failure = Some(error);
                            }
                            return;
                        }
                    };
                    if let Some(error) = osv_error {
                        db.event(format!("Task {id}: OSV package lookup skipped: {error}"));
                    }
                    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id)
                    else {
                        return;
                    };
                    let finished = done.fetch_add(1, Ordering::Relaxed) + 1;
                    // Stop/failed must not keep mutating assets or findings.
                    if task.status != "running" {
                        return;
                    }
                    task.phase = format!("{phase_name} · {finished}/{}", open.len());
                    if let Some(service) = service {
                        let port = service.port;
                        let printer_skip = task.advanced.exclude_printers
                            && (crate::net_policy::is_printer_port(port)
                                || crate::net_policy::is_printer_device(
                                    service.fingerprint.device_class.as_deref(),
                                    &service.name,
                                ));
                        if assessments && !printer_skip {
                            let regenerated = {
                                let mut next = crate::vulnerability::analyze_mandatory(
                                    &endpoint.host,
                                    &service,
                                );
                                next.extend(crate::vulnerability::analyze_custom_mandatory(
                                    &endpoint.host,
                                    &service,
                                    custom_rules,
                                ));
                                next.extend(vulnerability_intel.analyze(&endpoint.host, &service));
                                next.extend(osv_findings);
                                next
                            };
                            if task.append_mode {
                                merge_append_findings(
                                    &mut task.findings,
                                    &endpoint.host,
                                    port,
                                    regenerated,
                                );
                            } else {
                                task.findings.extend(regenerated);
                            }
                        }
                        if let Some(asset) = task
                            .assets
                            .iter_mut()
                            .find(|asset| asset.host == endpoint.host)
                        {
                            if let Some(existing) =
                                asset.services.iter_mut().find(|entry| entry.port == port)
                            {
                                let prior_pages = existing.web_pages.clone();
                                *existing = service;
                                merge_web_page_screenshots(&mut existing.web_pages, &prior_pages);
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
                    if finished.is_multiple_of(32)
                        && let Err(error) = db.save()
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
    if task.audit.enabled {
        audit_discovered_services(store, id, &task.audit)?;
    }
    Ok(())
}

fn upsert_service(
    store: &SharedStore,
    id: &str,
    host: &str,
    service: Service,
) -> Result<(), String> {
    let mut db = lock_store(store)?;
    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
        return Ok(());
    };
    if task.status != "running" {
        return Ok(());
    }
    let port = service.port;
    if let Some(asset) = task.assets.iter_mut().find(|asset| asset.host == host) {
        if let Some(existing) = asset.services.iter_mut().find(|entry| entry.port == port) {
            // Keep screenshots already written by a concurrent capture.
            let prior_pages = existing.web_pages.clone();
            *existing = service;
            merge_web_page_screenshots(&mut existing.web_pages, &prior_pages);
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
    db.save()
}

fn audit_discovered_services(
    store: &SharedStore,
    id: &str,
    config: &crate::auth::AuditConfig,
) -> Result<(), String> {
    let (assets, dictionaries) = {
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
        )
    };
    lock_store(store)?.event(format!("Task {id}: credential auditing started"));
    for asset in assets {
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
            let mut report = crate::auth::audit_service(
                &asset.host,
                &service,
                config,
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
                let (pages, cookie_names) = crate::web::authenticated_followup(
                    &asset.host,
                    service.port,
                    scheme,
                    path,
                    &matched.username,
                    &password,
                    &matched.protocol,
                    &config.form_username_field,
                    &config.form_password_field,
                    Duration::from_secs(5),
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
                saved.audit = report;
            }
            db.save()?;
        }
    }
    Ok(())
}

fn discover_advanced(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    settings: &Settings,
    options: &crate::advanced::Options,
) -> Result<(), String> {
    let ports = crate::advanced::ports(options)?;
    if ports.is_empty() && !options.icmp_ping && !options.netbios && !options.llmnr {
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
            scope.spawn(move || {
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
                        report.udp.push(crate::advanced::udp_probe(
                            SocketAddr::new(*ip, *port),
                            timeout,
                        ));
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    if options.netbios {
                        if !wait_until_runnable(store, id) {
                            return;
                        }
                        if let Some(observation) = crate::advanced::netbios_probe(*ip, timeout) {
                            report.udp.push(observation);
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
                        if let Some(observation) = crate::advanced::llmnr_probe(*ip, timeout) {
                            report.udp.push(observation);
                        }
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    let responded = report.udp.iter().filter(|probe| probe.status == "responded").count();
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
                    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) else {
                        return;
                    };
                    // Stop/fail can win after the last probe; never invent assets after the gate.
                    if task.status != "running" {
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
                    } else {
                        task.assets.push(Asset {
                            host: host.clone(),
                            services: vec![],
                            notes: String::new(),
                            tags: String::new(),
                            discovery: report,
                        });
                    }
                    db.event(log);
                    if let Err(error) = db.save() {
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

fn push_finding_history(
    finding: &mut Finding,
    stamp: u64,
    status: &str,
    evidence: impl Into<String>,
) {
    finding.history.push(FindingEvent {
        timestamp: stamp,
        action: "status_changed".into(),
        status: status.into(),
        evidence: evidence.into(),
    });
    if finding.history.len() > 64 {
        finding.history.drain(..finding.history.len() - 64);
    }
}

/// After append rediscovery, drop closed services and resolve stale open findings.
fn retire_closed_append_endpoints(task: &mut Task, open: &[OpenPort], scanned_hosts: &[String]) {
    use std::collections::HashSet;
    let scanned: HashSet<&str> = scanned_hosts.iter().map(String::as_str).collect();
    let open_keys: HashSet<(&str, u16)> = open
        .iter()
        .map(|endpoint| (endpoint.host.as_str(), endpoint.port))
        .collect();
    for asset in &mut task.assets {
        if !scanned.contains(asset.host.as_str()) {
            continue;
        }
        asset
            .services
            .retain(|service| open_keys.contains(&(asset.host.as_str(), service.port)));
    }
    let stamp = now();
    for finding in &mut task.findings {
        if !scanned.contains(finding.host.as_str()) {
            continue;
        }
        if open_keys.contains(&(finding.host.as_str(), finding.port)) {
            continue;
        }
        if !matches!(finding.status.as_str(), "open" | "reviewed") {
            continue;
        }
        finding.status = "resolved".into();
        push_finding_history(
            finding,
            stamp,
            "resolved",
            "Endpoint not observed open during append rediscovery",
        );
    }
}

/// Replace regenerable findings for an endpoint while preserving triage and Nuclei hits.
fn merge_append_findings(
    findings: &mut Vec<Finding>,
    host: &str,
    port: u16,
    regenerated: Vec<Finding>,
) {
    let mut prior = std::collections::HashMap::new();
    findings.retain(|finding| {
        if finding.host == host
            && finding.port == port
            && finding.finding_type != "nuclei_template_match"
        {
            prior.insert(finding.rule_id.clone(), finding.clone());
            false
        } else {
            true
        }
    });
    for mut finding in regenerated {
        if let Some(old) = prior.remove(&finding.rule_id) {
            finding.id = old.id;
            finding.status = old.status;
            finding.history = old.history;
        }
        findings.push(finding);
    }
    // Rules that no longer match must not erase operator triage.
    let stamp = now();
    for mut leftover in prior.into_values() {
        match leftover.status.as_str() {
            "accepted" | "not_applicable" => findings.push(leftover),
            "open" | "reviewed" => {
                leftover.status = "resolved".into();
                push_finding_history(
                    &mut leftover,
                    stamp,
                    "resolved",
                    "Observation no longer matched during append rediscovery",
                );
                findings.push(leftover);
            }
            _ => {
                // Already resolved/closed decisions stay visible for audit.
                findings.push(leftover);
            }
        }
    }
}

/// Ensures `active_tasks` is cleared even when `run_task` returns early.
struct ActiveTaskGuard {
    store: SharedStore,
    id: String,
}

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        let Ok(mut db) = lock_store(&self.store) else {
            return;
        };
        db.active_tasks.remove(&self.id);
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

fn run_task(store: SharedStore, id: String, resolver: &Resolver) {
    let _guard = ActiveTaskGuard {
        store: store.clone(),
        id: id.clone(),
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
        if task.assessments {
            lock_store(&store)?.event(format!("Task {id}: NVD catalog snapshot: {} source CVEs; complete: {}; last successful update: {}. Version-based matches remain candidates.", vulnerability_intel.source_cves, vulnerability_intel.catalog_complete, vulnerability_intel.last_success.map(|t|t.to_string()).unwrap_or_else(|| "never".into())));
        }
        let request = NewTask {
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
        let (hosts, ports) = task_endpoints(&request)?;
        let mut resolved_hosts = Vec::new();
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
            let resolved = resolver.resolve(
                &target.host,
                target
                    .port
                    .unwrap_or_else(|| ports.first().copied().unwrap_or(80)),
            );
            let ip = match resolved {
                Ok(ip) => ip,
                Err(error) => {
                    let mut db = lock_store(&store)?;
                    if let Some(run) = db.workspace.assurance.coverage.get_mut(&id) {
                        run.resolution_errors.insert(host.clone(), error.clone());
                    }
                    return Err(error);
                }
            };
            resolved_hosts.push((host, ip));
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
            )?
        } else {
            Vec::new()
        };
        lock_store(&store)?.event(format!(
            "Task {id}: TCP discovery recorded {} open services",
            open.len()
        ));
        discover_advanced(&store, &id, &scan_hosts, &settings, &task.advanced)?;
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
        if task.append_mode && task.advanced.tcp {
            let scanned: Vec<String> = scan_hosts.iter().map(|(host, _)| host.clone()).collect();
            let mut db = lock_store(&store)?;
            if let Some(active) = db.workspace.tasks.iter_mut().find(|entry| entry.id == id)
                && active.status == "running"
            {
                retire_closed_append_endpoints(active, &open, &scanned);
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
            if settings.deep_analysis && !lock_store(&store)?.workspace.assurance.policy.enabled {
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
        if wait_until_runnable(&store, &id) {
            crate::nuclei::scan_task(&store, &id)?;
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
    if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
        if task.status != "stopped" && task.status != "failed" {
            task.status = if result.is_ok() {
                "completed"
            } else {
                "failed"
            }
            .into();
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
        let status = task.status.clone();
        db.event(format!("Scan {status}: {id}"));
        crate::coverage::finish(&mut db.workspace, &id);
        crate::operations::completed(&mut db.workspace, &id);
        if let Err(error) = db.save() {
            eprintln!("Save scan results: {error}");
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
            // Second attempt so disk does not retain a prior completed/running snapshot.
            if let Err(retry) = db.save() {
                eprintln!("Could not persist failed scan {id} after save error: {retry}");
            }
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

/// Explicit operations check: one recorded host/port, no authentication or screenshots.
pub fn verify_endpoint(
    host: &str,
    port: u16,
    rule: &crate::vulnerability::ExposureRule,
) -> Result<(bool, String), String> {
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
    let resolver = Resolver::start();
    let ip = resolver.resolve(&target.host, port)?;
    let address = SocketAddr::new(ip, port);
    let mut service = probe(address, host, Duration::from_secs(2), "", "")?
        .ok_or("Service did not accept a connection; absence is inconclusive")?;
    service.fingerprint = crate::fingerprint::enrich(host, address, &service);
    let selected = vec![rule.id.clone()];
    crate::web::probe_exposures(
        &mut service,
        address,
        &target.host,
        Duration::from_secs(2),
        Some(&selected),
        "",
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
    let resolver = Resolver::start();
    let ip = resolver.resolve(&target.host, finding.port)?;
    let address = SocketAddr::new(ip, finding.port);
    let mut service = probe(address, &finding.host, Duration::from_secs(2), "", "")?
        .ok_or("Service unavailable; version verification is inconclusive")?;
    service.fingerprint = crate::fingerprint::enrich(&finding.host, address, &service);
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

#[cfg(test)]
mod tests {
    use super::*;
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
        let result = endpoints_for(&hosts, &[(ip, 22), (ip, 8443)], &[22]);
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
            references: vec![],
        }];
        merge_append_findings(&mut findings, "192.0.2.1", 80, regenerated);
        assert_eq!(findings.len(), 2);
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
                references: vec![],
            },
        ];
        merge_append_findings(&mut findings, "192.0.2.1", 80, Vec::new());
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
                references: vec![],
            },
        ];
        let open = vec![OpenPort {
            host: "192.0.2.1".into(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            port: 80,
        }];
        retire_closed_append_endpoints(&mut task, &open, &["192.0.2.1".into()]);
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
