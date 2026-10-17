// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::*,
    store::{Store, now},
};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
pub type SharedStore = Arc<Mutex<Store>>;

fn lock_store(store: &SharedStore) -> Result<MutexGuard<'_, Store>, String> {
    store
        .lock()
        .map_err(|_| "Workspace lock was poisoned by an internal panic; restart Cumo".into())
}

type DnsRequest = (String, u16, std::sync::mpsc::Sender<Result<IpAddr, String>>);
struct Resolver(std::sync::mpsc::SyncSender<DnsRequest>);
impl Resolver {
    fn start() -> Self {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<DnsRequest>(1);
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

fn probe(
    address: std::net::SocketAddr,
    host: &str,
    timeout: Duration,
) -> Result<Option<Service>, String> {
    let mut stream = match TcpStream::connect_timeout(&address, timeout) {
        Ok(stream) => stream,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(format!("Network access denied: {e}"));
        }
        Err(_) => return Ok(None),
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
    crate::web::discover(&mut service, address, host, timeout);
    Ok(Some(service))
}

pub fn start_scheduler(store: SharedStore) {
    thread::spawn(move || {
        let resolver = Resolver::start();
        loop {
            let next = {
                let mut db = match lock_store(&store) {
                    Ok(db) => db,
                    Err(error) => {
                        eprintln!("Scheduler stopped: {error}");
                        return;
                    }
                };
                let next = db
                    .workspace
                    .tasks
                    .iter()
                    .find(|t| {
                        t.status == "queued"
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
                        if let Some(task) = db.workspace.tasks.iter_mut().find(|t| &t.id == id) {
                            task.status = "failed".into();
                            task.audit.passwords.clear();
                            task.error = Some(format!("Could not persist task startup: {error}"));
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
                        db.active_task = next.clone();
                        next
                    }
                } else {
                    None
                }
            };
            if let Some(id) = next {
                run_task(store.clone(), id, &resolver);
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
        let Ok(db) = lock_store(store) else {
            return false;
        };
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

fn discover_open(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    ports: &[u16],
    settings: &Settings,
) -> Result<Vec<OpenPort>, String> {
    let mode = if settings.scan_mode == "socket" {
        "socket"
    } else {
        "pcap"
    };
    set_discovery(store, id, mode, settings)?;
    if mode == "socket" {
        return socket_discover(store, id, hosts, ports, settings);
    }
    if hosts.iter().any(|(_, ip)| ip.is_ipv6()) {
        note_fallback(store, id, "IPv6 targets use native socket discovery")?;
        return socket_discover(store, id, hosts, ports, settings);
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
        Ok(found) => Ok(endpoints_for(hosts, &found, ports)),
        Err(crate::pcap_scan::SynScanError::Unavailable(message)) => {
            note_fallback(store, id, &message)?;
            socket_discover(store, id, hosts, ports, settings)
        }
        Err(crate::pcap_scan::SynScanError::Failed(message)) => Err(message),
    }
}

fn socket_discover(
    store: &SharedStore,
    id: &str,
    hosts: &[(String, IpAddr)],
    ports: &[u16],
    settings: &Settings,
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
    let index = AtomicUsize::new(0);
    let open = Mutex::new(Vec::new());
    let failure = Mutex::new(None::<String>);
    let timeout = Duration::from_millis(settings.timeout_ms);
    thread::scope(|scope| {
        for _ in 0..settings.socket_concurrency.max(1) {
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
                    match TcpStream::connect_timeout(&SocketAddr::new(*ip, port), timeout) {
                        Ok(_) => open.lock().unwrap().push(OpenPort {
                            host: host.clone(),
                            ip: *ip,
                            port,
                        }),
                        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                            *failure.lock().unwrap() =
                                Some(format!("Network access denied: {error}"));
                            return;
                        }
                        Err(_) => {}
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

fn analyze_open(
    store: &SharedStore,
    id: &str,
    open: &[OpenPort],
    settings: &Settings,
    task: &Task,
    custom_rules: &[crate::vulnerability::ExposureRule],
    vulnerability_intel: &crate::nvd_mirror::Snapshot,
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
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    };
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
                        if assessments && target.scheme.is_none() {
                            crate::web::probe_exposures(
                                service,
                                address,
                                &target.host,
                                Duration::from_millis(settings.timeout_ms),
                                rule_ids,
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
                    let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id)
                    else {
                        return;
                    };
                    let finished = done.fetch_add(1, Ordering::Relaxed) + 1;
                    if task.status == "running" {
                        task.phase = format!("{phase_name} · {finished}/{}", open.len());
                    }
                    if let Some(service) = service {
                        if assessments {
                            task.findings
                                .extend(crate::vulnerability::analyze_mandatory(
                                    &endpoint.host,
                                    &service,
                                ));
                            task.findings
                                .extend(crate::vulnerability::analyze_custom_mandatory(
                                    &endpoint.host,
                                    &service,
                                    custom_rules,
                                ));
                            task.findings
                                .extend(vulnerability_intel.analyze(&endpoint.host, &service));
                        }
                        if let Some(asset) = task
                            .assets
                            .iter_mut()
                            .find(|asset| asset.host == endpoint.host)
                        {
                            asset.services.push(service);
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
            let report = crate::auth::audit_service(
                &asset.host,
                &service,
                config,
                &dictionaries,
                &control,
                &progress,
            );
            let mut db = lock_store(store)?;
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
    if ports.is_empty() && !options.icmp_ping {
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
    let index = AtomicUsize::new(0);
    let failure = Mutex::new(None::<String>);
    thread::scope(|scope| {
        for _ in 0..settings.workers.min(16) {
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
                    let mut report = crate::advanced::Report {
                        address: Some(ip.to_string()),
                        ..Default::default()
                    };
                    let timeout = Duration::from_millis(settings.timeout_ms.min(3000));
                    if options.icmp_ping {
                        report.ping = Some(crate::advanced::ping(*ip, timeout));
                        if let Err(error) = add_checked(store, id) {
                            *failure.lock().unwrap() = Some(error);
                            return;
                        }
                    }
                    for port in ports {
                        if !wait_until_runnable(store, id) {
                            break;
                        }
                        report.udp.push(crate::advanced::udp_probe(
                            SocketAddr::new(*ip, *port),
                            timeout,
                        ));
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
                    if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
                        task.phase = "advanced discovery".into();
                        if !options.tcp {
                            task.discovery_mode = "UDP/ICMP".into();
                        }
                        if let Some(asset) = task.assets.iter_mut().find(|a| a.host == *host) {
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

fn run_task(store: SharedStore, id: String, resolver: &Resolver) {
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
            if lock_store(&store)?
                .workspace
                .tasks
                .iter()
                .find(|t| t.id == id)
                .is_none_or(|t| t.status == "stopped")
            {
                return Ok(());
            }
            let target = crate::targets::Target::parse(&host)?;
            let ip = resolver.resolve(
                &target.host,
                target
                    .port
                    .unwrap_or_else(|| ports.first().copied().unwrap_or(80)),
            )?;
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
        lock_store(&store)?.event(format!("Task {id}: target discovery started"));
        let open = if task.advanced.tcp {
            discover_open(&store, &id, &resolved_hosts, &ports, &settings)?
        } else {
            Vec::new()
        };
        lock_store(&store)?.event(format!(
            "Task {id}: TCP discovery recorded {} open services",
            open.len()
        ));
        discover_advanced(&store, &id, &resolved_hosts, &settings, &task.advanced)?;
        if !wait_until_runnable(&store, &id) {
            return Ok(());
        }
        lock_store(&store)?.event(format!(
            "Task {id}: mandatory evidence analysis started for {} services",
            open.len()
        ));
        analyze_open(
            &store,
            &id,
            &open,
            &settings,
            &task,
            custom_rules,
            &vulnerability_intel,
        )?;
        let finding_count = lock_store(&store)?
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == id)
            .map_or(0, |t| t.findings.len());
        lock_store(&store)?.event(format!(
            "Task {id}: evidence analysis recorded {finding_count} findings"
        ));
        if settings.deep_analysis {
            crate::web::capture_task(&store, &id)?;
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
    db.active_task = None;
    if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
        if task.status != "stopped" {
            task.status = if result.is_ok() {
                "completed"
            } else {
                "failed"
            }
            .into();
        }
        task.audit.passwords.clear();
        task.finished_at = Some(now());
        task.phase = if task.status == "stopped" {
            "stopped"
        } else {
            "finished"
        }
        .into();
        task.error = result.err();
        let status = task.status.clone();
        db.event(format!("Scan {status}: {id}"));
        crate::operations::completed(&mut db.workspace, &id);
        if let Err(error) = db.save() {
            eprintln!("Save scan results: {error}");
            if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
                task.status = "failed".into();
                task.error = Some(format!(
                    "Results are in memory but could not be saved: {error}"
                ));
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
    let mut service = probe(address, host, Duration::from_secs(2))?
        .ok_or("Service did not accept a connection; absence is inconclusive")?;
    service.fingerprint = crate::fingerprint::enrich(host, address, &service);
    let selected = vec![rule.id.clone()];
    crate::web::probe_exposures(
        &mut service,
        address,
        &target.host,
        Duration::from_secs(2),
        Some(&selected),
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
    let mut service = probe(address, &finding.host, Duration::from_secs(2))?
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
        assert_eq!(finding.severity, "medium");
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
