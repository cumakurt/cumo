// SPDX-License-Identifier: AGPL-3.0-only
//! Per-task pacing shared by all native workers. Updates wake queued operations.
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tuning {
    pub operations_per_second: u32,
    pub concurrency: usize,
}
impl Tuning {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=10000).contains(&self.operations_per_second)
            || !(1..=1024).contains(&self.concurrency)
        {
            return Err(
                "Live pacing requires 1..10000 operations/second and 1..1024 concurrent operations"
                    .into(),
            );
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Metrics {
    pub web: Vec<super::web_progress::Progress>,
    pub tuning: Tuning,
    pub in_flight: usize,
    pub started: u64,
    pub finished: u64,
    pub operations_per_second: f64,
    pub history: Vec<u32>,
    pub status: String,
    pub nuclei_rate: Option<f64>,
    pub nuclei_history: Vec<f64>,
    pub control_pending: bool,
}
struct State {
    tuning: Tuning,
    in_flight: usize,
    started: u64,
    finished: u64,
    next: Instant,
    status: String,
    samples: VecDeque<(u64, u32)>,
}
pub struct Controller {
    pub web: Arc<super::web_progress::Registry>,
    state: Mutex<State>,
    changed: Condvar,
    epoch: Instant,
    external: Mutex<External>,
}
impl Controller {
    pub fn new(tuning: Tuning) -> Arc<Self> {
        Arc::new(Self {
            web: Arc::new(super::web_progress::Registry::default()),
            state: Mutex::new(State {
                tuning,
                in_flight: 0,
                started: 0,
                finished: 0,
                next: Instant::now(),
                status: "running".into(),
                samples: VecDeque::new(),
            }),
            changed: Condvar::new(),
            epoch: Instant::now(),
            external: Mutex::new(External::default()),
        })
    }
    pub fn configure(&self, tuning: Tuning) {
        let mut state = self.state.lock().unwrap();
        state.tuning = tuning;
        state.next = Instant::now();
        self.changed.notify_all();
    }
    pub fn signal(&self, status: &str) {
        let mut state = self.state.lock().unwrap();
        state.status = status.into();
        self.changed.notify_all();
    }
    pub fn concurrency(&self) -> usize {
        self.state.lock().unwrap().tuning.concurrency
    }
    pub fn snapshot(&self) -> Metrics {
        let state = self.state.lock().unwrap();
        let second = self.epoch.elapsed().as_secs();
        let begin = second.saturating_sub(59);
        let history = (begin..=second)
            .map(|s| {
                state
                    .samples
                    .iter()
                    .find(|(t, _)| *t == s)
                    .map_or(0, |(_, n)| *n)
            })
            .collect();
        let count: u32 = state
            .samples
            .iter()
            .filter(|(s, _)| second.saturating_sub(*s) < 5)
            .map(|(_, n)| *n)
            .sum();
        let mut metrics = Metrics {
            web: vec![],
            nuclei_rate: None,
            nuclei_history: vec![],
            control_pending: false,
            tuning: state.tuning,
            in_flight: state.in_flight,
            started: state.started,
            finished: state.finished,
            operations_per_second: f64::from(count)
                / self.epoch.elapsed().as_secs_f64().clamp(1.0, 5.0),
            history,
            status: state.status.clone(),
        };
        drop(state);
        metrics.web = self.web.snapshot();
        let external = self.external.lock().unwrap();
        metrics.nuclei_rate = external.rate;
        metrics.nuclei_history = external.samples.iter().copied().collect();
        metrics.control_pending =
            external.pid.is_some() && external.applied != Some(metrics.tuning);
        metrics
    }
    #[cfg(test)]
    pub(crate) fn acquire(self: &Arc<Self>) -> Result<Permit, String> {
        self.acquire_while(&mut || true)
    }
    pub(crate) fn acquire_while(
        self: &Arc<Self>,
        poll: &mut dyn FnMut() -> bool,
    ) -> Result<Permit, String> {
        loop {
            // Poll without the state lock: raw probes can release expired permits.
            if !poll() {
                return Err("Scan operation cancelled".into());
            }
            let mut state = self.state.lock().map_err(|_| "Live pacing lock failed")?;
            if !["running", "paused"].contains(&state.status.as_str()) {
                return Err("Scan operation cancelled".into());
            }
            let now = Instant::now();
            if state.status == "running"
                && state.in_flight < state.tuning.concurrency
                && now >= state.next
            {
                state.in_flight += 1;
                state.started += 1;
                state.next = now
                    + Duration::from_nanos(
                        1_000_000_000 / u64::from(state.tuning.operations_per_second),
                    );
                let second = self.epoch.elapsed().as_secs();
                if let Some((t, n)) = state.samples.back_mut().filter(|(t, _)| *t == second) {
                    let _ = t;
                    *n += 1;
                } else {
                    state.samples.push_back((second, 1));
                }
                while state
                    .samples
                    .front()
                    .is_some_and(|(t, _)| second.saturating_sub(*t) >= 60)
                {
                    state.samples.pop_front();
                }
                return Ok(Permit(self.clone()));
            }
            let delay = if state.status == "running" && state.in_flight < state.tuning.concurrency {
                state
                    .next
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(100))
            } else {
                Duration::from_millis(100)
            };
            drop(
                self.changed
                    .wait_timeout(state, delay)
                    .map_err(|_| "Live pacing lock failed")?,
            );
        }
    }
}
pub(crate) struct Permit(Arc<Controller>);
impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.in_flight = state.in_flight.saturating_sub(1);
        state.finished += 1;
        self.0.changed.notify_all();
    }
}
thread_local! {static CURRENT: RefCell<Option<Arc<Controller>>>=const{RefCell::new(None)};static DEPTH:Cell<usize>=const{Cell::new(0)};}
pub fn current() -> Option<Arc<Controller>> {
    CURRENT.with(|c| c.borrow().clone())
}
pub struct Context {
    previous: Option<Arc<Controller>>,
    depth: usize,
}
pub fn enter(control: Option<Arc<Controller>>) -> Context {
    let previous = CURRENT.with(|c| c.replace(control));
    let depth = DEPTH.with(|d| d.replace(0));
    Context { previous, depth }
}
impl Drop for Context {
    fn drop(&mut self) {
        CURRENT.with(|c| c.replace(self.previous.take()));
        DEPTH.with(|d| d.set(self.depth));
    }
}
pub struct Operation {
    permit: Option<Permit>,
    nested: bool,
}
pub fn operation() -> Result<Operation, String> {
    operation_while(&mut || true)
}
/// Cancellable permit acquisition also stops probes waiting behind a live rate limit.
pub fn operation_while(active: &mut dyn FnMut() -> bool) -> Result<Operation, String> {
    if !active() {
        return Err("Scan operation cancelled".into());
    }
    let Some(control) = current() else {
        return Ok(Operation {
            permit: None,
            nested: false,
        });
    };
    if DEPTH.with(|d| d.get() > 0) {
        DEPTH.with(|d| d.set(d.get() + 1));
        return Ok(Operation {
            permit: None,
            nested: true,
        });
    }
    let permit = control.acquire_while(active)?;
    DEPTH.with(|d| d.set(1));
    Ok(Operation {
        permit: Some(permit),
        nested: true,
    })
}
impl Drop for Operation {
    fn drop(&mut self) {
        if self.nested {
            DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        }
        self.permit.take();
    }
}

/// The same effective limits drive validation, worker startup and UI controls.
pub fn limits(task: &crate::model::Task, policy: &crate::scan_policy::Policy) -> Tuning {
    let mut ceiling = Tuning {
        operations_per_second: 10000,
        concurrency: 1024,
    };
    if task.web_scan {
        ceiling.concurrency = 64;
    }
    if task.nuclei.is_some() {
        ceiling.operations_per_second = 500;
        ceiling.concurrency = ceiling.concurrency.min(50);
    }
    if task.safe_discovery.is_some() {
        ceiling.operations_per_second = ceiling.operations_per_second.min(100);
        ceiling.concurrency = ceiling.concurrency.min(16);
    }
    if policy.enabled {
        ceiling.operations_per_second = ceiling.operations_per_second.min(policy.max_rate);
        ceiling.concurrency = ceiling.concurrency.min(policy.max_concurrency);
    }
    ceiling
}

pub fn update(
    store: &crate::scanner::SharedStore,
    id: &str,
    body: &[u8],
) -> Result<serde_json::Value, String> {
    let tuning: Tuning =
        serde_json::from_slice(body).map_err(|e| format!("Invalid live pacing: {e}"))?;
    tuning.validate()?;
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    let task = db
        .workspace
        .tasks
        .iter()
        .find(|t| t.id == id)
        .ok_or("Task not found")?;
    let ceiling = limits(task, &db.workspace.assurance.policy);
    if tuning.operations_per_second > ceiling.operations_per_second
        || tuning.concurrency > ceiling.concurrency
    {
        return Err(format!(
            "Live pacing allows at most {} operations/second and {} concurrent operations for this scan",
            ceiling.operations_per_second, ceiling.concurrency
        ));
    }
    if !["queued", "running", "paused"].contains(&task.status.as_str()) {
        return Err("Live pacing is available only for queued or active scans".into());
    }
    if task.phase == "nuclei" {
        let rate = db
            .scan_controls
            .get(id)
            .map(|control| control.snapshot().tuning.operations_per_second)
            .or_else(|| task.scan_tuning.map(|tuning| tuning.operations_per_second));
        if rate.is_some_and(|rate| rate != tuning.operations_per_second) {
            return Err("The installed Nuclei engine keeps its startup request-rate ceiling; concurrency remains adjustable live".into());
        }
    }
    db.change(|db| {
        db.workspace
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or("Task not found")?
            .scan_tuning = Some(tuning);
        db.event(format!(
            "Task {id}: live pacing updated to {} operations/s, concurrency {}",
            tuning.operations_per_second, tuning.concurrency
        ));
        Ok(())
    })?;
    if let Some(control) = db.scan_controls.get(id) {
        control.configure(tuning);
    }
    let live_scan = db.scan_controls.get(id).map(|control| control.snapshot());
    Ok(serde_json::json!({"ok":true,"tuning":tuning,"live_scan":live_scan}))
}
#[cfg(test)]
mod tests {
    #[test]
    fn cancellable_operation_stops_while_waiting_for_a_pacing_permit() {
        let control = super::Controller::new(super::Tuning {
            operations_per_second: 1,
            concurrency: 1,
        });
        control.signal("paused");
        let copy = control.clone();
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _context = super::enter(Some(copy));
            let mut polls = 0;
            let result = super::operation_while(&mut || {
                polls += 1;
                polls < 2
            });
            send.send(result.is_err()).unwrap();
        });
        let result = receive.recv_timeout(std::time::Duration::from_secs(2));
        control.signal("stopped");
        worker.join().unwrap();
        assert!(result.unwrap());
        assert_eq!(control.snapshot().started, 0);
    }

    use super::*;
    #[test]
    fn waiting_for_lower_limit_keeps_polling_to_release_raw_probe_permits() {
        let control = Controller::new(Tuning {
            operations_per_second: 10000,
            concurrency: 2,
        });
        let mut first = Some(control.acquire().unwrap());
        let mut second = Some(control.acquire().unwrap());
        control.configure(Tuning {
            operations_per_second: 10000,
            concurrency: 1,
        });
        let mut polls = 0;
        let third = control
            .acquire_while(&mut || {
                polls += 1;
                if polls == 2 {
                    first.take();
                    second.take();
                }
                true
            })
            .unwrap();
        assert!(polls >= 2);
        assert_eq!(control.snapshot().in_flight, 1);
        drop(third);
    }
    #[test]
    fn lower_concurrency_waits_for_existing_operations_and_rate_increase_wakes_waiters() {
        let control = Controller::new(Tuning {
            operations_per_second: 1000,
            concurrency: 2,
        });
        let first = control.acquire().unwrap();
        std::thread::sleep(Duration::from_millis(2));
        let second = control.acquire().unwrap();
        control.configure(Tuning {
            operations_per_second: 1,
            concurrency: 1,
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let copy = control.clone();
        let worker = std::thread::spawn(move || {
            let _permit = copy.acquire().unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        drop(first);
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        drop(second);
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let copy = control.clone();
        let worker = std::thread::spawn(move || {
            let _permit = copy.acquire().unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        control.configure(Tuning {
            operations_per_second: 1000,
            concurrency: 1,
        });
        rx.recv_timeout(Duration::from_millis(500)).unwrap();
        worker.join().unwrap();
        assert_eq!(control.snapshot().finished, 4);
    }
    #[test]
    fn nuclei_control_updates_the_owned_listener_without_replacing_the_process() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(
            owned_nuclei_listener(std::process::id()).unwrap(),
            Some(address)
        );
        let worker = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                loop {
                    socket.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let headers = String::from_utf8(request).unwrap();
                assert!(headers.starts_with("PUT /api/concurrency HTTP/1.1"));
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                bodies.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
            }
            bodies
        });
        let control = Controller::new(Tuning {
            operations_per_second: 5,
            concurrency: 2,
        });
        let _owned = control.attach_nuclei(std::process::id());
        assert!(control.snapshot().control_pending);
        control.sync_nuclei().unwrap();
        assert!(!control.snapshot().control_pending);
        control.configure(Tuning {
            operations_per_second: 5,
            concurrency: 4,
        });
        assert!(control.snapshot().control_pending);
        control.sync_nuclei().unwrap();
        assert!(!control.snapshot().control_pending);
        let bodies = worker.join().unwrap();
        assert!(bodies[0].get("rate_limit").is_none());
        assert_eq!(bodies[1]["threads"], 4);
    }
    #[test]
    fn increasing_concurrency_wakes_work_without_restarting_or_dropping_inflight() {
        let control = Controller::new(Tuning {
            operations_per_second: 1000,
            concurrency: 1,
        });
        let first = control.acquire().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker_control = control.clone();
        let worker = std::thread::spawn(move || {
            let _second = worker_control.acquire().unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        control.configure(Tuning {
            operations_per_second: 1000,
            concurrency: 2,
        });
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        assert_eq!(control.snapshot().in_flight, 1);
        drop(first);
        assert_eq!(control.snapshot().finished, 2);
    }
    #[test]
    fn pause_and_stop_wake_waiters_and_nested_http_transport_consumes_one_permit() {
        let control = Controller::new(Tuning {
            operations_per_second: 1000,
            concurrency: 1,
        });
        let _context = enter(Some(control.clone()));
        {
            let _http = operation().unwrap();
            let _tcp = operation().unwrap();
            assert_eq!(control.snapshot().started, 1);
        }
        assert_eq!(control.snapshot().in_flight, 0);
        control.signal("paused");
        let clone = control.clone();
        let worker = std::thread::spawn(move || clone.acquire().err());
        std::thread::sleep(Duration::from_millis(20));
        control.signal("stopped");
        assert!(worker.join().unwrap().is_some());
    }
    #[test]
    fn invalid_pacing_is_rejected() {
        for tuning in [
            Tuning {
                operations_per_second: 0,
                concurrency: 1,
            },
            Tuning {
                operations_per_second: 1,
                concurrency: 1025,
            },
        ] {
            assert!(tuning.validate().is_err());
        }
    }
}

// Nuclei's owned loopback API applies changes to the same running process.
#[derive(Default)]
struct External {
    pid: Option<u32>,
    applied: Option<Tuning>,
    rate: Option<f64>,
    samples: VecDeque<f64>,
    previous: Option<(u64, Instant)>,
}
pub struct ExternalGuard {
    controller: Arc<Controller>,
    pid: u32,
}
impl Drop for ExternalGuard {
    fn drop(&mut self) {
        let mut external = self.controller.external.lock().unwrap();
        if external.pid == Some(self.pid) {
            external.pid = None;
            external.applied = None;
        }
    }
}
impl Controller {
    pub fn attach_nuclei(self: &Arc<Self>, pid: u32) -> ExternalGuard {
        let mut external = self.external.lock().unwrap();
        external.pid = Some(pid);
        external.applied = None;
        external.previous = Some((0, Instant::now()));
        external.samples.clear();
        external.rate = None;
        ExternalGuard {
            controller: self.clone(),
            pid,
        }
    }
    pub fn observe_nuclei(&self, total: u64) {
        let mut external = self.external.lock().unwrap();
        let now = Instant::now();
        if let Some((previous, at)) = external.previous
            && total >= previous
            && now.duration_since(at) >= Duration::from_millis(100)
        {
            let rate = (total - previous) as f64 / now.duration_since(at).as_secs_f64();
            external.rate = Some(rate);
            external.samples.push_back(rate);
            while external.samples.len() > 60 {
                external.samples.pop_front();
            }
        }
        external.previous = Some((total, now));
    }
    pub fn sync_nuclei(&self) -> Result<(), String> {
        let mut external = self
            .external
            .lock()
            .map_err(|_| "Nuclei live control lock failed")?;
        let Some(pid) = external.pid else {
            return Ok(());
        };
        let tuning = self
            .state
            .lock()
            .map_err(|_| "Live pacing lock failed")?
            .tuning;
        if external.applied == Some(tuning) {
            return Ok(());
        }
        let Some(address) = owned_nuclei_listener(pid)? else {
            return Ok(());
        };
        use std::io::{Read, Write};
        let mut socket = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1))
            .map_err(|e| format!("Connect to Nuclei live control: {e}"))?;
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .map_err(|e| e.to_string())?;
        socket
            .set_write_timeout(Some(Duration::from_secs(1)))
            .map_err(|e| e.to_string())?;
        let body = serde_json::json!({"threads":tuning.concurrency,"bulk_size":tuning.concurrency})
            .to_string();
        write!(socket,"PUT /api/concurrency HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).map_err(|e|e.to_string())?;
        let mut response = String::new();
        socket
            .take(8192)
            .read_to_string(&mut response)
            .map_err(|e| format!("Read Nuclei live control: {e}"))?;
        if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.0 200 ") {
            return Err("Nuclei rejected live concurrency settings".into());
        }
        external.applied = Some(tuning);
        Ok(())
    }
}
fn owned_nuclei_listener(pid: u32) -> Result<Option<std::net::SocketAddr>, String> {
    let mut owned = std::collections::BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Ok(None);
    };
    for entry in entries.flatten() {
        if let Ok(link) = std::fs::read_link(entry.path())
            && let Some(inode) = link
                .to_str()
                .and_then(|v| v.strip_prefix("socket:["))
                .and_then(|v| v.strip_suffix(']'))
        {
            owned.insert(inode.to_string());
        }
    }
    let text = std::fs::read_to_string(format!("/proc/{pid}/net/tcp"))
        .map_err(|e| format!("Read owned Nuclei listener: {e}"))?;
    for line in text.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() > 9
            && fields[3] == "0A"
            && owned.contains(fields[9])
            && let Some(port) = fields[1].strip_prefix("0200007F:")
            && let Ok(port) = u16::from_str_radix(port, 16)
        {
            return Ok(Some(std::net::SocketAddr::from(([127, 0, 0, 2], port))));
        }
    }
    Ok(None)
}

pub fn restart(store: &crate::scanner::SharedStore, id: &str) -> Result<serde_json::Value, String> {
    let stop = {
        let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .ok_or("Task not found")?;
        if task.discovery_mode == "ad" {
            return Err("Run the AD assessment again from the AD form".into());
        }
        crate::scan_policy::task(&db.workspace.assurance.policy, task, None)?;
        let stop = ["queued", "running", "paused"].contains(&task.status.as_str());
        if !db.restart_pending.insert(id.to_string()) {
            return Ok(serde_json::json!({"ok":true,"restarting":true}));
        }
        stop
    };
    if stop
        && let Err(error) =
            crate::api::dispatch(store, "POST", &format!("/api/tasks/{id}/stop"), b"{}")
    {
        store
            .lock()
            .map_err(|_| "Workspace lock failed")?
            .restart_pending
            .remove(id);
        return Err(error);
    }
    let worker_store = store.clone();
    let task_id = id.to_string();
    if let Err(error) = std::thread::Builder::new()
        .name("scan-restart".into())
        .spawn(move || {
            let started = Instant::now();
            let result = (|| -> Result<(), String> {
                loop {
                    let ready = {
                        let db = worker_store.lock().map_err(|_| "Workspace lock failed")?;
                        if !db.restart_pending.contains(&task_id) {
                            return Ok(());
                        }
                        !db.active_tasks.contains(&task_id)
                    };
                    if ready {
                        crate::api::dispatch(
                            &worker_store,
                            "POST",
                            &format!("/api/tasks/{task_id}/rerun"),
                            b"{}",
                        )?;
                        return Ok(());
                    }
                    if started.elapsed() > Duration::from_secs(60) {
                        return Err(
                            "The previous worker did not finish stopping; restart was not queued"
                                .into(),
                        );
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            })();
            if let Ok(mut db) = worker_store.lock() {
                db.restart_pending.remove(&task_id);
                if let Err(error) = result {
                    db.event(format!("Task {task_id}: restart failed: {error}"));
                    if let Err(save_error) = db.save() {
                        eprintln!("Save restart error: {save_error}");
                    }
                }
            }
        })
    {
        store
            .lock()
            .map_err(|_| "Workspace lock failed")?
            .restart_pending
            .remove(id);
        return Err(format!("Start restart coordinator: {error}"));
    }
    Ok(serde_json::json!({"ok":true,"restarting":true}))
}
