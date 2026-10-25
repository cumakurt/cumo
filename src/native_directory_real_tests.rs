// SPDX-License-Identifier: AGPL-3.0-only
//! Private single-process autoindex fixture; never changes a system server.
use super::*;
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
};
struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
#[ignore = "requires local HTTP autoindex server and loopback sockets"]
fn real_autoindex_uses_one_selected_get_and_never_fetches_advertised_files() {
    let directory =
        Directory(std::env::temp_dir().join(crate::operations::id("cumo-autoindex-fixture")));
    fs::create_dir(&directory.0).unwrap();
    fs::create_dir(directory.0.join("scope")).unwrap();
    fs::create_dir(directory.0.join("scope/docs")).unwrap();
    let private = b"PRIVATE fixture contents must never be requested";
    fs::write(directory.0.join("scope/report one.txt"), private).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = directory.0.join("fixture.conf");
    let root = directory.0.display();
    fs::write(&config, format!("pid {root}/server.pid;\nerror_log {root}/error.log warn;\nevents {{ worker_connections 16; }}\nhttp {{ log_format selected '$request_method $request_uri'; access_log {root}/access.log selected; server {{ listen 127.0.0.1:{}; server_name localhost; root {root}; autoindex on; autoindex_format html; default_type text/plain; }} }}\n", address.port())).unwrap();
    // No master/worker subprocesses: the batch process group owns the single child.
    let mut server = Running(
        Command::new("/usr/sbin/nginx")
            .arg("-p")
            .arg(&directory.0)
            .arg("-c")
            .arg(&config)
            .args(["-g", "daemon off; master_process off;"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                fs::File::create(directory.0.join("stderr.log")).unwrap(),
            ))
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "fixture server exited: {}",
            fs::read_to_string(directory.0.join("stderr.log")).unwrap()
        );
        if TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok() {
            break;
        }
        assert!(Instant::now() < until, "fixture readiness timeout");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut result = Fingerprint::default();
    observe_http(
        "fixture.invalid",
        "127.0.0.1",
        address.port(),
        ("http", "/scope/?private=redacted"),
        Instant::now() + Duration::from_secs(2),
        &mut result,
        "",
    )
    .unwrap();
    let row = result
        .protocol_checks
        .iter()
        .find(|row| row.id == "native-http-directory-listing")
        .expect("real server directory profile must be observed");
    assert_eq!(
        row.details["Advertised file segments"],
        ["report%20one.txt"]
    );
    assert_eq!(row.details["Advertised directory segments"], ["docs/"]);
    assert!(crate::protocol_checks::validate(&result.protocol_checks));
    let serialized = serde_json::to_string(row).unwrap();
    assert!(!serialized.contains("PRIVATE") && !serialized.contains("private=redacted"));
    drop(server);
    let log = fs::read_to_string(directory.0.join("access.log")).unwrap();
    assert_eq!(log.trim(), "GET /scope/?private=redacted");
    assert_eq!(
        fs::read(directory.0.join("scope/report one.txt")).unwrap(),
        private
    );
}
