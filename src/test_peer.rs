// SPDX-License-Identifier: AGPL-3.0-only
//! Locate the separately built Rust fixture executable without nesting Cargo builds.
use std::{path::PathBuf, process::Command};
pub fn command(mode: &str) -> Command {
    let executable = std::env::var_os("CUMO_DEV_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let test = std::env::current_exe().expect("test executable path");
            let profile = test
                .parent()
                .and_then(|v| v.parent())
                .expect("Cargo target profile directory");
            profile.join("cumo-dev")
        });
    assert!(
        executable.is_file(),
        "Build the Rust fixture peer first: cargo build --offline --bin cumo-dev (or set CUMO_DEV_BINARY)"
    );
    let mut command = Command::new(executable);
    if mode == "smb" {
        command.arg("fixture-smb");
    } else if mode == "tds" {
        command.arg("fixture-tds");
    } else {
        command.args(["fixture-tls", mode]);
    }
    command
}
