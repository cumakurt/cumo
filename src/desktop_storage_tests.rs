// SPDX-License-Identifier: AGPL-3.0-only
//! Desktop capture persistence, workspace ownership and portable backup contracts.
//! Fixtures use isolated directories and a valid one-pixel PNG; no scan worker runs.
use crate::{
    api::dispatch,
    model::{DesktopCapture, Service},
    scanner::SharedStore,
    store::Store,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};

const IMAGE: &str = "desktop-storage-fixture.png";
const PNG: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1cAAAAASUVORK5CYII=";

fn png() -> Vec<u8> {
    crate::digest::base64_decode(PNG).expect("independent valid tiny PNG fixture")
}
fn capture(kind: &str, name: &str) -> DesktopCapture {
    DesktopCapture {
        kind: kind.into(),
        screenshot: Some(name.into()),
        screenshot_error: None,
        captured_at: 1_800_000_000,
        width: Some(1),
        height: Some(1),
    }
}
struct Fixture {
    directory: PathBuf,
    store: Option<SharedStore>,
}
impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-desktop-storage"));
        let mut db = Store::open(&directory).unwrap();
        let document: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        db.workspace.tasks = serde_json::from_value(document["tasks"].clone()).unwrap();
        for task in &mut db.workspace.tasks {
            task.status = "completed".into();
            for asset in &mut task.assets {
                for service in &mut asset.services {
                    service.web_pages.clear();
                    service.desktop_captures.clear();
                }
            }
        }
        db.save().unwrap();
        Self {
            directory,
            store: Some(Arc::new(Mutex::new(db))),
        }
    }
    fn shared(&self) -> &SharedStore {
        self.store.as_ref().unwrap()
    }
    fn db(&self) -> MutexGuard<'_, Store> {
        self.shared().lock().unwrap()
    }
    fn record(&self, name: &str) {
        let mut db = self.db();
        fs::write(db.screenshot_dir().unwrap().join(name), png()).unwrap();
        db.workspace.tasks[0].assets[0].services[0].desktop_captures = vec![capture("rdp", name)];
        db.save().unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.store.take();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn legacy_service_records_default_to_no_desktop_capture() {
    let fixture = Fixture::new();
    let mut value =
        serde_json::to_value(&fixture.db().workspace.tasks[0].assets[0].services[0]).unwrap();
    value.as_object_mut().unwrap().remove("desktop_captures");
    let legacy: Service = serde_json::from_value(value).unwrap();
    assert!(legacy.desktop_captures.is_empty());
    assert!(legacy.valid_desktop_captures());
}

#[test]
fn desktop_images_are_readable_only_when_referenced_by_that_workspace() {
    let source = Fixture::new();
    source.record(IMAGE);
    assert_eq!(source.db().read_screenshot(IMAGE).unwrap(), png());
    let other = Fixture::new();
    // Even an identically named valid file in the other directory is private
    // until that workspace actually references it.
    fs::write(other.db().screenshot_dir().unwrap().join(IMAGE), png()).unwrap();
    assert!(
        other
            .db()
            .read_screenshot(IMAGE)
            .unwrap_err()
            .contains("not referenced")
    );
    assert!(
        source
            .db()
            .read_screenshot("../desktop-storage-fixture.png")
            .is_err()
    );
    assert!(
        source
            .db()
            .read_screenshot("desktop-storage-fixture.jpg")
            .is_err()
    );
}

#[test]
fn desktop_references_survive_cleanup_until_the_last_referencing_task_is_deleted() {
    let fixture = Fixture::new();
    fixture.record(IMAGE);
    let (first, second) = {
        let mut db = fixture.db();
        let first = db.workspace.tasks[0].id.clone();
        let mut another = db.workspace.tasks[0].clone();
        another.id = crate::operations::id("desktop-second-reference");
        let second = another.id.clone();
        db.workspace.tasks.push(another);
        db.save().unwrap();
        db.remove_unreferenced_screenshots(&[IMAGE.into()]);
        assert_eq!(db.read_screenshot(IMAGE).unwrap(), png());
        (first, second)
    };
    dispatch(
        fixture.shared(),
        "POST",
        &format!("/api/tasks/{first}/delete"),
        b"{}",
    )
    .unwrap();
    assert_eq!(fixture.db().read_screenshot(IMAGE).unwrap(), png());
    dispatch(
        fixture.shared(),
        "POST",
        &format!("/api/tasks/{second}/delete"),
        b"{}",
    )
    .unwrap();
    assert!(!fixture.directory.join("screenshots").join(IMAGE).exists());
    assert!(fixture.db().read_screenshot(IMAGE).is_err());
}

#[test]
fn desktop_image_reads_reject_invalid_png_directories_and_oversized_files() {
    let fixture = Fixture::new();
    fixture.record(IMAGE);
    let path = fixture.directory.join("screenshots").join(IMAGE);
    fs::write(&path, b"not a PNG").unwrap();
    assert!(
        fixture
            .db()
            .read_screenshot(IMAGE)
            .unwrap_err()
            .contains("PNG")
    );
    fs::write(&path, png()).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(5 * 1024 * 1024 + 1)
        .unwrap();
    assert!(
        fixture
            .db()
            .read_screenshot(IMAGE)
            .unwrap_err()
            .contains("Invalid screenshot file")
    );
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(fixture.db().read_screenshot(IMAGE).is_err());
}

#[cfg(unix)]
#[test]
fn desktop_image_symlinks_are_not_read_and_cleanup_does_not_follow_them() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    fixture.record(IMAGE);
    let target = fixture.directory.join("private-target.png");
    fs::write(&target, png()).unwrap();
    let link = fixture.directory.join("screenshots").join(IMAGE);
    fs::remove_file(&link).unwrap();
    symlink(&target, &link).unwrap();
    assert!(fixture.db().read_screenshot(IMAGE).is_err());
    {
        let mut db = fixture.db();
        db.workspace.tasks[0].assets[0].services[0]
            .desktop_captures
            .clear();
        db.remove_unreferenced_screenshots(&[IMAGE.into()]);
    }
    assert!(fs::symlink_metadata(&link).is_err());
    assert_eq!(fs::read(target).unwrap(), png());
}

#[cfg(unix)]
#[test]
fn screenshot_directory_symlink_cannot_read_or_remove_other_workspace_images() {
    use std::os::unix::fs::symlink;

    let source = Fixture::new();
    source.record(IMAGE);
    let other = Fixture::new();
    other.record(IMAGE);
    let directory = source.directory.join("screenshots");
    fs::rename(&directory, source.directory.join("old-screenshots")).unwrap();
    symlink(other.directory.join("screenshots"), &directory).unwrap();

    let mut db = source.db();
    assert!(db.read_screenshot(IMAGE).is_err());
    assert!(db.screenshot_dir().is_err());
    db.workspace.tasks[0].assets[0].services[0]
        .desktop_captures
        .clear();
    db.remove_unreferenced_screenshots(&[IMAGE.into()]);
    assert_eq!(other.db().read_screenshot(IMAGE).unwrap(), png());
}

#[test]
fn encrypted_backup_restores_desktop_png_kind_time_and_dimensions() {
    let fixture = Fixture::new();
    fixture.record(IMAGE);
    let mut db = fixture.db();
    let pass = "fixture-desktop-backup-passphrase";
    let backup = crate::backup::create(&db, pass).unwrap();
    let preview = crate::backup::preview(&db, &backup, pass).unwrap();
    assert_eq!(preview["screenshots"], 1);
    let encrypted = crate::backup::download(&db, &backup).unwrap();
    assert!(
        !encrypted
            .windows(IMAGE.len())
            .any(|bytes| bytes == IMAGE.as_bytes())
    );
    db.workspace.tasks[0].assets[0].services[0]
        .desktop_captures
        .clear();
    fs::write(
        fixture.directory.join("screenshots").join(IMAGE),
        b"obsolete screenshot",
    )
    .unwrap();
    crate::backup::restore(&mut db, &backup, pass, preview["sha256"].as_str().unwrap()).unwrap();
    let restored = &db.workspace.tasks[0].assets[0].services[0].desktop_captures[0];
    assert_eq!(restored.kind, "rdp");
    assert_eq!(restored.screenshot.as_deref(), Some(IMAGE));
    assert_eq!((restored.width, restored.height), (Some(1), Some(1)));
    assert_eq!(restored.captured_at, 1_800_000_000);
    assert_eq!(db.read_screenshot(IMAGE).unwrap(), png());
    assert!(!fixture.directory.join(".cumo-restore.json").exists());
}

#[test]
fn portable_json_import_strips_remote_image_refs_and_dimensions_but_keeps_observation_metadata() {
    let source = Fixture::new();
    source.record(IMAGE);
    let export = dispatch(source.shared(), "GET", "/api/export", b"").unwrap();
    let destination = Fixture::new();
    fs::write(
        destination.db().screenshot_dir().unwrap().join(IMAGE),
        png(),
    )
    .unwrap();
    dispatch(
        destination.shared(),
        "POST",
        "/api/import",
        &serde_json::to_vec(&export).unwrap(),
    )
    .unwrap();
    let db = destination.db();
    let imported = &db.workspace.tasks[0].assets[0].services[0].desktop_captures[0];
    assert_eq!(imported.kind, "rdp");
    assert_eq!(imported.captured_at, 1_800_000_000);
    assert!(imported.screenshot.is_none());
    assert_eq!((imported.width, imported.height), (None, None));
    assert!(
        imported
            .screenshot_error
            .as_ref()
            .unwrap()
            .contains("not included in JSON")
    );
    assert!(db.read_screenshot(IMAGE).is_err());
}

fn invalid_capture_lists() -> Vec<Value> {
    let valid = serde_json::to_value(capture("rdp", IMAGE)).unwrap();
    let mut bad_kind = valid.clone();
    bad_kind["kind"] = json!("ssh");
    let mut zero_width = valid.clone();
    zero_width["width"] = json!(0);
    let mut missing_height = valid.clone();
    missing_height["height"] = Value::Null;
    let mut excessive_width = valid.clone();
    excessive_width["width"] = json!(8193);
    let mut excessive_pixels = valid.clone();
    excessive_pixels["width"] = json!(8192);
    excessive_pixels["height"] = json!(8192);
    let mut unsafe_name = valid.clone();
    unsafe_name["screenshot"] = json!("../outside.png");
    vec![
        json!([bad_kind]),
        json!([valid.clone(), valid]),
        json!([zero_width]),
        json!([missing_height]),
        json!([excessive_width]),
        json!([excessive_pixels]),
        json!([unsafe_name]),
    ]
}

#[test]
fn invalid_remote_capture_import_is_rejected_atomically() {
    let fixture = Fixture::new();
    let task = serde_json::to_value(&fixture.db().workspace.tasks[0]).unwrap();
    let before = serde_json::to_value(&fixture.db().workspace).unwrap();
    for captures in invalid_capture_lists() {
        let mut task = task.clone();
        task["assets"][0]["services"][0]["desktop_captures"] = captures;
        let error = dispatch(
            fixture.shared(),
            "POST",
            "/api/import",
            &serde_json::to_vec(&json!({"version":1,"tasks":[task]})).unwrap(),
        )
        .unwrap_err();
        assert!(error.contains("remote desktop capture"), "{error}");
        assert_eq!(
            serde_json::to_value(&fixture.db().workspace).unwrap(),
            before
        );
    }
}

/// Invalid persisted captures must never become active evidence. Since AUD-0021 the
/// guarantee is stronger than "refuse to open": the workspace opens, every invalid
/// capture is removed from the service AND recorded in the quarantine list with its
/// reason and a recoverable payload, and the activity log says so. The assertion is
/// therefore not relaxed — it now checks the capture is gone *and* accounted for,
/// where it previously only checked the process refused to start.
#[test]
fn reopening_quarantines_invalid_remote_capture_kind_duplicates_and_dimensions() {
    let mut fixture = Fixture::new();
    let original = serde_json::to_value(&fixture.db().workspace).unwrap();
    let original_captures =
        original["tasks"][0]["assets"][0]["services"][0]["desktop_captures"].clone();
    fixture.store.take();
    for captures in invalid_capture_lists() {
        let mut document = original.clone();
        document["tasks"][0]["assets"][0]["services"][0]["desktop_captures"] = captures.clone();
        fs::write(
            fixture.directory.join("workspace.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let store = Store::open(&fixture.directory)
            .expect("an invalid capture must not block startup; it is quarantined");
        let service = &store.workspace.tasks[0].assets[0].services[0];
        assert!(
            service.desktop_captures.is_empty(),
            "invalid captures must not stay active: {:?}",
            service.desktop_captures
        );
        let entry = store
            .workspace
            .quarantine
            .iter()
            .find(|entry| entry.kind == "desktop_capture")
            .expect("the rejected capture must be recorded in quarantine");
        assert!(
            entry.reason.contains("remote desktop capture") || entry.reason.contains("capture"),
            "the recorded reason must name the capture gate: {}",
            entry.reason
        );
        assert!(
            !entry.payload.is_empty(),
            "the rejected payload must be retained for manual recovery"
        );
        assert!(
            store
                .workspace
                .events
                .iter()
                .any(|event| event.message.contains("set aside")),
            "the repair must be visible in the activity log"
        );
        // The store still holds the workspace lock, so drop it before reopening to
        // confirm a valid capture list round-trips without accumulating quarantine.
        drop(store);
        let mut clean = original.clone();
        clean["tasks"][0]["assets"][0]["services"][0]["desktop_captures"] =
            original_captures.clone();
        fs::write(
            fixture.directory.join("workspace.json"),
            serde_json::to_vec(&clean).unwrap(),
        )
        .unwrap();
        let reopened = Store::open(&fixture.directory).expect("valid captures must reopen");
        assert!(
            reopened.workspace.quarantine.is_empty(),
            "a valid workspace must not accumulate quarantine entries: {:?}",
            reopened.workspace.quarantine
        );
        assert_eq!(
            reopened.workspace.tasks[0].assets[0].services[0]
                .desktop_captures
                .len(),
            original_captures.as_array().map_or(0, Vec::len),
            "valid captures must survive unchanged"
        );
        drop(reopened);
    }
}

#[test]
fn custom_port_protocol_discovery_captures_and_persists_an_unauthenticated_vnc_desktop() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let accept = || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        return socket;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "desktop capture was not dispatched"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("private desktop listener failed: {error}"),
                }
            }
        };
        let mut discovery = accept();
        discovery.write_all(b"RFB 003.003\n").unwrap();
        let mut request = [0; 19];
        discovery.read_exact(&mut request).unwrap();
        assert_eq!(
            request.as_slice(),
            crate::native_rdp::negotiation_request(3)
        );
        assert_eq!(discovery.read(&mut [0]).unwrap(), 0);
        let mut socket = accept();
        socket.write_all(b"RFB 003.003\n").unwrap();
        let mut version = [0; 12];
        socket.read_exact(&mut version).unwrap();
        assert_eq!(&version, b"RFB 003.003\n");
        socket.write_all(&1u32.to_be_bytes()).unwrap();
        let mut shared = [0];
        socket.read_exact(&mut shared).unwrap();
        assert_eq!(shared, [1]);
        let init = [
            0, 1, 0, 1, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        socket.write_all(&init).unwrap();
        let mut options = [0; 38];
        socket.read_exact(&mut options).unwrap();
        assert_eq!(&options[28..], &[3, 0, 0, 0, 0, 0, 0, 1, 0, 1]);
        // A complete single raw rectangle, independently encoded BGRX pixel.
        socket
            .write_all(&[
                0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0x56, 0x34, 0x12, 0,
            ])
            .unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    });
    let detected = crate::service_probe::desktop(
        address,
        "selected.invalid",
        "",
        Duration::from_secs(1),
        &Default::default(),
        &mut || true,
    );
    assert_eq!(detected.service_name.as_deref(), Some("VNC"));
    let task_id = {
        let mut db = fixture.db();
        let task = &mut db.workspace.tasks[0];
        task.status = "running".into();
        task.network_interface.clear();
        task.assets.truncate(1);
        let asset = &mut task.assets[0];
        asset.host = "selected.invalid".into();
        asset.services.truncate(1);
        asset.services[0].port = address.port();
        asset.services[0].fingerprint = detected;
        let id = task.id.clone();
        db.save().unwrap();
        id
    };
    let selected = [(("selected.invalid".into(), address.port()), address)]
        .into_iter()
        .collect();
    crate::desktop_capture::capture_services(
        fixture.shared(),
        &task_id,
        &selected,
        Duration::from_secs(3),
        &mut || {
            fixture
                .db()
                .workspace
                .tasks
                .iter()
                .any(|task| task.id == task_id && task.status == "running")
        },
    )
    .unwrap();
    server.join().unwrap();
    let db = fixture.db();
    let service = &db.workspace.tasks[0].assets[0].services[0];
    let capture = &service.desktop_captures[0];
    assert_eq!(capture.kind, "vnc");
    assert_eq!((capture.width, capture.height), (Some(1), Some(1)));
    assert!(capture.screenshot_error.is_none());
    assert!(
        db.read_screenshot(capture.screenshot.as_deref().unwrap())
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n")
    );
    assert!(
        service
            .fingerprint
            .protocol_checks
            .iter()
            .any(|row| row.id == "native-vnc-screenshot" && row.status == "observed")
    );
}
