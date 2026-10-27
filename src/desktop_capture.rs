// SPDX-License-Identifier: AGPL-3.0-only
//! Workspace-owned remote desktop captures, using the normal scanner lifecycle.
use crate::{model::DesktopCapture, remote_desktop::Protocol, scanner::SharedStore};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

static CAPTURES: AtomicUsize = AtomicUsize::new(0);
static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);
struct CaptureSlot;
impl Drop for CaptureSlot {
    fn drop(&mut self) {
        CAPTURES.fetch_sub(1, Ordering::AcqRel);
    }
}
fn slot(active: &mut dyn FnMut() -> bool) -> Option<CaptureSlot> {
    while active() {
        if CAPTURES
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 2).then_some(n + 1)
            })
            .is_ok()
        {
            return Some(CaptureSlot);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

pub fn capture_services(
    store: &SharedStore,
    task_id: &str,
    selected: &BTreeMap<(String, u16), SocketAddr>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    let (jobs, interface, policy) = {
        let db = store.lock().map_err(|_| "Workspace lock unavailable")?;
        let Some(task) = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == task_id && task.status == "running")
        else {
            return Ok(());
        };
        let mut jobs = Vec::new();
        for asset in &task.assets {
            for service in &asset.services {
                let Some(address) = selected.get(&(asset.host.clone(), service.port)) else {
                    continue;
                };
                let protocol = service
                    .fingerprint
                    .service_detection
                    .as_ref()
                    .filter(|d| d.status == "confirmed")
                    .map(|d| d.protocol.as_str());
                let kind = match protocol {
                    Some("RDP") => Protocol::Rdp,
                    Some("VNC") => Protocol::Vnc,
                    _ => continue,
                };
                jobs.push((asset.host.clone(), service.port, *address, kind));
            }
        }
        (
            jobs,
            task.network_interface.clone(),
            db.workspace.assurance.policy.enabled,
        )
    };
    for (host, port, address, protocol) in jobs {
        if !active() {
            break;
        }
        let kind = match protocol {
            Protocol::Rdp => "rdp",
            Protocol::Vnc => "vnc",
        };
        let mut capture = DesktopCapture {
            kind: kind.into(),
            captured_at: crate::store::now(),
            ..Default::default()
        };
        let mut saved_path = None;
        let mut evidence = String::new();
        let outcome = if policy {
            Err("Remote desktop capture disabled by the enforced central network policy".into())
        } else {
            let Some(_permit) = slot(active) else {
                break;
            };
            {
                let mut db = store.lock().map_err(|_| "Workspace lock unavailable")?;
                if let Some(task) = db
                    .workspace
                    .tasks
                    .iter_mut()
                    .find(|task| task.id == task_id)
                {
                    task.phase = format!(
                        "screenshots · {} · {host}:{port}",
                        kind.to_ascii_uppercase()
                    );
                }
                db.task_progress(task_id);
            }
            let target = crate::targets::Target::parse(&host)?;
            crate::remote_desktop::capture(
                crate::native_wire::Endpoint {
                    address,
                    host: &target.host,
                    interface: &interface,
                    tls: false,
                },
                protocol,
                timeout,
                active,
            )
        };
        match outcome {
            Ok(image) => {
                if !active() {
                    break;
                }
                let directory = store
                    .lock()
                    .map_err(|_| "Workspace lock unavailable")?
                    .screenshot_dir()?;
                let name = format!(
                    "{}-{}-{}-{kind}.png",
                    crate::store::now(),
                    std::process::id(),
                    NEXT_FILE.fetch_add(1, Ordering::Relaxed)
                );
                let path = directory.join(&name);
                let mut created = false;
                let write = (|| {
                    if image.png.len() > 5 * 1024 * 1024
                        || !image.png.starts_with(b"\x89PNG\r\n\x1a\n")
                        || !image.protocol.eq_ignore_ascii_case(kind)
                    {
                        return Err("Remote desktop image exceeds storage bounds".to_owned());
                    }
                    capture.screenshot = Some(name);
                    capture.width = Some(image.width);
                    capture.height = Some(image.height);
                    if !capture.valid() {
                        return Err("Remote desktop image dimensions are invalid".into());
                    }
                    let mut options = OpenOptions::new();
                    options.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    let mut file = options
                        .open(&path)
                        .map_err(|_| "Cannot create remote desktop image")?;
                    created = true;
                    file.write_all(&image.png)
                        .and_then(|_| file.sync_all())
                        .map_err(|_| "Cannot save remote desktop image")?;
                    Ok::<(), String>(())
                })();
                if let Err(error) = write {
                    if created {
                        let _ = std::fs::remove_file(&path);
                    }
                    capture.screenshot = None;
                    capture.width = None;
                    capture.height = None;
                    capture.screenshot_error = Some(error);
                } else {
                    saved_path = Some(path);
                    evidence = image.evidence;
                }
            }
            Err(mut error) => {
                while error.len() > 1000 {
                    error.pop();
                }
                capture.screenshot_error = Some(error);
            }
        }
        let mut db = store.lock().map_err(|_| "Workspace lock unavailable")?;
        if evidence.is_empty() {
            evidence = capture
                .screenshot_error
                .clone()
                .unwrap_or_else(|| "Remote desktop capture was not assessed".into());
        }
        while evidence.len() > 1024 {
            evidence.pop();
        }
        let check = crate::protocol_checks::ResultRow {
            id: format!("native-{kind}-screenshot"),
            title: format!("{} remote desktop capture", kind.to_ascii_uppercase()),
            status: if capture.screenshot.is_some() {
                "observed"
            } else {
                "not_assessed"
            }
            .into(),
            severity: "info".into(),
            evidence,
            recommendation: "Review intended remote desktop visibility and authentication policy"
                .into(),
            ..Default::default()
        };
        let mut replaced = Vec::new();
        let result = db.change(|db| {
            let service = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == task_id && task.status == "running")
                .and_then(|task| task.assets.iter_mut().find(|asset| asset.host == host))
                .and_then(|asset| {
                    asset
                        .services
                        .iter_mut()
                        .find(|service| service.port == port)
                })
                .ok_or("Scan stopped before remote desktop capture was saved")?;
            service.desktop_captures.retain(|old| {
                if old.kind == kind {
                    if let Some(name) = &old.screenshot {
                        replaced.push(name.clone());
                    }
                    false
                } else {
                    true
                }
            });
            service.desktop_captures.push(capture);
            service
                .fingerprint
                .protocol_checks
                .retain(|row| row.id != check.id);
            service.fingerprint.protocol_checks.push(check);
            crate::protocol_checks::bound(&mut service.fingerprint.protocol_checks);
            Ok(())
        });
        if let Err(error) = result {
            drop(db);
            if let Some(path) = saved_path {
                let _ = std::fs::remove_file(path);
            }
            if !active() {
                return Ok(());
            }
            return Err(error);
        }
        db.remove_unreferenced_screenshots(&replaced);
    }
    Ok(())
}
