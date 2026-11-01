// SPDX-License-Identifier: AGPL-3.0-only
//! Independent process-group watchdog remains live while the caller collects HTTP.
use super::Stop;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
struct Shared {
    done: AtomicBool,
    reason: Mutex<Option<Stop>>,
    peak: AtomicUsize,
    cpu: AtomicU64,
}
pub(super) struct Monitor {
    shared: Arc<Shared>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Monitor {
    pub fn start(
        group: u32,
        profile: PathBuf,
        memory_mib: usize,
        cpu_seconds: u64,
        deadline: Instant,
    ) -> Result<Self, Stop> {
        let shared = Arc::new(Shared {
            done: AtomicBool::new(false),
            reason: Mutex::new(None),
            peak: AtomicUsize::new(0),
            cpu: AtomicU64::new(0),
        });
        let observer = shared.clone();
        let worker = thread::Builder::new()
            .name("cumo-browser-watchdog".into())
            .spawn(move || {
                let mut seen = BTreeMap::<u32, u64>::new();
                let mut ticks = 0u64;
                let mut round = 0;
                // SAFETY: fixed Linux sysconf keys; no pointer arguments or mutation.
                let hz = unsafe { sysconf(2) };
                let page = unsafe { sysconf(30) };
                if hz <= 0 || page <= 0 {
                    terminate(group, &observer, Stop::Unavailable);
                    return;
                }
                while !observer.done.load(Ordering::Acquire) {
                    if Instant::now() >= deadline {
                        terminate(group, &observer, Stop::Deadline);
                        break;
                    }
                    let mut rss = 0usize;
                    let mut members = 0;
                    let entries = match fs::read_dir("/proc") {
                        Ok(entries) => entries,
                        Err(_) => {
                            terminate(group, &observer, Stop::Unavailable);
                            break;
                        }
                    };
                    for entry in entries.flatten() {
                        let Some(pid) = entry
                            .file_name()
                            .to_str()
                            .and_then(|name| name.parse::<u32>().ok())
                        else {
                            continue;
                        };
                        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                            continue;
                        };
                        let Some((_, fields)) = stat.rsplit_once(')') else {
                            continue;
                        };
                        let fields = fields.split_whitespace().collect::<Vec<_>>();
                        if fields.len() < 22 || fields[2].parse::<u32>().ok() != Some(group) {
                            continue;
                        }
                        members += 1;
                        let current = fields[11]
                            .parse::<u64>()
                            .unwrap_or(0)
                            .saturating_add(fields[12].parse::<u64>().unwrap_or(0));
                        let previous = seen.insert(pid, current).unwrap_or(0);
                        ticks = ticks.saturating_add(current.saturating_sub(previous));
                        rss = rss.saturating_add(
                            fields[21]
                                .parse::<usize>()
                                .unwrap_or(0)
                                .saturating_mul(page as usize),
                        );
                    }
                    let mib = rss.div_ceil(1048576);
                    let ms = ticks.saturating_mul(1000) / (hz as u64);
                    observer.peak.fetch_max(mib, Ordering::AcqRel);
                    observer.cpu.store(ms, Ordering::Release);
                    let reason = if members > 128 || seen.len() > 256 {
                        Some(Stop::ProcessLimit)
                    } else if mib > memory_mib {
                        Some(Stop::Memory)
                    } else if ms > cpu_seconds * 1000 {
                        Some(Stop::Cpu)
                    } else if round % 4 == 0 && !profile_bounded(&profile) {
                        Some(Stop::Profile)
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        terminate(group, &observer, reason);
                        break;
                    }
                    round += 1;
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .map_err(|_| Stop::Unavailable)?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }
    pub fn reason(&self) -> Option<Stop> {
        self.shared.reason.lock().ok().and_then(|reason| *reason)
    }
    pub fn peak_mib(&self) -> usize {
        self.shared.peak.load(Ordering::Acquire)
    }
    pub fn cpu_ms(&self) -> u64 {
        self.shared.cpu.load(Ordering::Acquire)
    }
}
fn profile_bounded(root: &std::path::Path) -> bool {
    let mut pending = vec![root.to_path_buf()];
    let mut files = 0usize;
    let mut bytes = 0u64;
    while let Some(path) = pending.pop() {
        let Ok(entries) = fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            files += 1;
            if files > 4096 {
                return false;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                pending.push(entry.path());
            } else if let Ok(metadata) = entry.metadata() {
                bytes = bytes.saturating_add(metadata.len());
                if bytes > 64 * 1048576 {
                    return false;
                }
            }
        }
    }
    true
}
fn terminate(group: u32, shared: &Shared, reason: Stop) {
    if let Ok(mut value) = shared.reason.lock() {
        *value = Some(reason);
    }
    if group > 1 {
        // SAFETY: dedicated Chromium process group created by Command::process_group(0).
        unsafe { kill(-(group as i32), 9) };
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        self.shared.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
unsafe extern "C" {
    fn sysconf(key: i32) -> i64;
    fn kill(pid: i32, signal: i32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_budget_counts_sparse_files_without_following_links_outside_the_profile() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-profile-budget"));
        let profile = directory.join("profile");
        fs::create_dir_all(&profile).unwrap();
        let outside = directory.join("large");
        fs::File::create(&outside)
            .unwrap()
            .set_len(65 * 1048576)
            .unwrap();
        std::os::unix::fs::symlink(&outside, profile.join("link")).unwrap();
        assert!(profile_bounded(&profile));
        fs::File::create(profile.join("large"))
            .unwrap()
            .set_len(65 * 1048576)
            .unwrap();
        assert!(!profile_bounded(&profile));
        fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    #[test]
    fn independent_deadline_terminates_the_group_even_when_the_owner_is_waiting() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-watchdog-deadline"));
        fs::create_dir_all(&directory).unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("10")
            .process_group(0)
            .spawn()
            .unwrap();
        let monitor = Monitor::start(
            child.id(),
            directory.clone(),
            1024,
            20,
            Instant::now() + Duration::from_millis(150),
        )
        .unwrap_or_else(|_| panic!("Watchdog unavailable"));
        thread::sleep(Duration::from_millis(350));
        assert_eq!(monitor.reason(), Some(Stop::Deadline));
        assert!(child.try_wait().unwrap().is_some());
        let _ = child.wait();
        drop(monitor);
        fs::remove_dir_all(directory).unwrap();
    }
}
