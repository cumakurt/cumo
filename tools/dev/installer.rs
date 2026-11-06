// SPDX-License-Identifier: AGPL-3.0-only
//! Installer update regressions with private release archives and Rust command doubles.
use crate::{
    process::OwnedChild,
    util::{self, Temporary},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
fn write(path: &Path, value: impl AsRef<[u8]>) -> Result<(), String> {
    fs::write(path, value).map_err(|e| e.to_string())
}
fn executable(path: &Path, value: &str) -> Result<(), String> {
    write(path, value)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}
fn quote(value: &Path) -> String {
    format!("'{}'", value.to_string_lossy().replace('\'', "'\\''"))
}
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320u32.wrapping_mul(crc & 1));
        }
    }
    !crc
}
fn u16_(out: &mut Vec<u8>, value: usize) {
    out.extend((value as u16).to_le_bytes());
}
fn u32_(out: &mut Vec<u8>, value: usize) {
    out.extend((value as u32).to_le_bytes());
}
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, body) in entries {
        let offset = out.len();
        let crc = crc32(body);
        out.extend(0x04034b50u32.to_le_bytes());
        for n in [20, 0, 0, 0, 0] {
            u16_(&mut out, n);
        }
        out.extend(crc.to_le_bytes());
        u32_(&mut out, body.len());
        u32_(&mut out, body.len());
        u16_(&mut out, name.len());
        u16_(&mut out, 0);
        out.extend(name.as_bytes());
        out.extend(*body);
        central.extend(0x02014b50u32.to_le_bytes());
        for n in [20, 20, 0, 0, 0, 0] {
            u16_(&mut central, n);
        }
        central.extend(crc.to_le_bytes());
        u32_(&mut central, body.len());
        u32_(&mut central, body.len());
        for n in [name.len(), 0, 0, 0, 0] {
            u16_(&mut central, n);
        }
        u32_(&mut central, 0);
        u32_(&mut central, offset);
        central.extend(name.as_bytes());
    }
    let offset = out.len();
    let size = central.len();
    out.extend(central);
    out.extend(0x06054b50u32.to_le_bytes());
    u16_(&mut out, 0);
    u16_(&mut out, 0);
    u16_(&mut out, entries.len());
    u16_(&mut out, entries.len());
    u32_(&mut out, size);
    u32_(&mut out, offset);
    u16_(&mut out, 0);
    out
}
struct Fixture {
    directory: Temporary,
    state: Value,
    tool: PathBuf,
    root: PathBuf,
}
impl Fixture {
    fn new(root: &Path) -> Result<Self, String> {
        let directory = Temporary::new("cumo-installer-test")?;
        let tool = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut fixture = Self {
            directory,
            state: json!({"engine":"v3.11.1","templates":"v10.3.1","fail_update":false,"bad_checksum":false}),
            tool,
            root: root.into(),
        };
        fs::create_dir(fixture.path("managed")).map_err(|e| e.to_string())?;
        fs::create_dir(fixture.path("bin")).map_err(|e| e.to_string())?;
        executable(
            &fixture.path("bin/file"),
            "#!/bin/sh\necho 'fixture: ELF statically linked'\n",
        )?;
        executable(
            &fixture.path("bin/curl"),
            &format!(
                "#!/bin/sh\nexec {} installer-fixture curl {} \"$@\"\n",
                quote(&fixture.tool),
                quote(&fixture.directory.0)
            ),
        )?;
        fixture.prepare()?;
        Ok(fixture)
    }
    fn path(&self, relative: &str) -> PathBuf {
        self.directory.0.join(relative)
    }
    fn prepare(&mut self) -> Result<(), String> {
        write(&self.path("state.json"), self.state.to_string())?;
        let version = self.state["engine"]
            .as_str()
            .ok_or("Missing engine version")?;
        let program = format!(
            "#!/bin/sh\nset -eu\nif [ \"$1\" = -version ]; then echo 'Nuclei Engine Version: {version}'; exit 0; fi\nexec {} installer-fixture nuclei {} \"$@\"\n",
            quote(&self.tool),
            quote(&self.directory.0)
        );
        let archive = zip(&[
            ("nuclei", program.as_bytes()),
            ("LICENSE.md", b"Fixture license"),
        ]);
        write(&self.path("release.zip"), &archive)?;
        let checksum = if self.state["bad_checksum"] == true {
            "0".repeat(64)
        } else {
            util::sha256(&archive)
        };
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        write(
            &self.path("checksums"),
            format!(
                "{checksum}  nuclei_{}_linux_{arch}.zip\n",
                version.trim_start_matches('v')
            ),
        )
    }
    fn install(&self, success: bool) -> Result<(), String> {
        let owner = Command::new("id")
            .arg("-un")
            .output()
            .map_err(|e| e.to_string())?;
        assert!(owner.status.success());
        let owner = String::from_utf8(owner.stdout).map_err(|e| e.to_string())?;
        let log = fs::File::create(self.path("installer.log")).map_err(|e| e.to_string())?;
        let mut command = Command::new("bash");
        command
            .arg(self.root.join("tools/install-nuclei.sh"))
            .arg(self.path("managed"))
            .arg(owner.trim())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.path("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log);
        let status = OwnedChild::spawn(&mut command)
            .and_then(|mut c| c.wait(Duration::from_secs(20)))
            .map_err(|e| e.to_string())?;
        if status.success() != success {
            return Err(format!(
                "Unexpected installer outcome {status}: {}",
                fs::read_to_string(self.path("installer.log")).map_err(|e| e.to_string())?
            ));
        }
        Ok(())
    }
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.path("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
    fn clear(&self) -> Result<(), String> {
        write(&self.path("calls"), "")
    }
    fn bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        fs::read(self.path(path)).map_err(|e| e.to_string())
    }
}
pub fn mock(args: &[String]) -> Result<(), String> {
    let mode = args.first().ok_or("Mock command required")?;
    let root = Path::new(args.get(1).ok_or("Mock root required")?);
    let args = &args[2..];
    let state: Value =
        serde_json::from_slice(&fs::read(root.join("state.json")).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("calls"))
        .map_err(|e| e.to_string())?;
    if mode == "curl" {
        let url = args
            .iter()
            .find(|v| v.starts_with("https://"))
            .ok_or("Mock URL missing")?;
        let output = crate::option(args, "-o").ok_or("Mock output missing")?;
        writeln!(log, "{url}").map_err(|e| e.to_string())?;
        if url.contains("api.github.com/repos/projectdiscovery/nuclei-templates/") {
            write(
                Path::new(output),
                json!({"tag_name":state["templates"]}).to_string(),
            )?;
        } else if url.contains("api.github.com/") {
            write(
                Path::new(output),
                json!({"tag_name":state["engine"]}).to_string(),
            )?;
        } else if url.ends_with(".zip") {
            fs::copy(root.join("release.zip"), output).map_err(|e| e.to_string())?;
        } else if url.ends_with("_checksums.txt") {
            fs::copy(root.join("checksums"), output).map_err(|e| e.to_string())?;
        } else {
            return Err(format!("Unexpected fixture URL: {url}"));
        }
    } else if mode == "nuclei" {
        writeln!(log, "updater").map_err(|e| e.to_string())?;
        if state["fail_update"] == true {
            return Err("Controlled updater failure".into());
        }
        let target = Path::new(crate::option(args, "-ud").ok_or("Template output missing")?);
        fs::create_dir_all(target.join("http")).map_err(|e| e.to_string())?;
        write(
            &target.join("http/fixture.yaml"),
            state["templates"].as_str().ok_or("Missing version")?,
        )?;
        let config = std::env::var_os("HOME").ok_or("Fixture HOME missing")?;
        let config = Path::new(&config).join("nuclei");
        fs::create_dir_all(&config).map_err(|e| e.to_string())?;
        write(
            &config.join(".templates-config.json"),
            json!({"nuclei-templates-version":state["templates"]}).to_string(),
        )?;
    } else {
        return Err("Unknown installer fixture command".into());
    }
    Ok(())
}
pub fn run(root: &Path) -> Result<(), String> {
    for name in [
        "repeat",
        "component-update",
        "template-failure",
        "checksum-failure",
        "no-downgrade",
        "dry-run",
        "unmanaged",
        "legacy",
    ] {
        let mut f = Fixture::new(root)?;
        if name == "unmanaged" {
            fs::create_dir(f.path("managed/templates")).map_err(|e| e.to_string())?;
            write(&f.path("managed/templates/custom.yaml"), "keep")?;
            f.install(false)?;
            assert_eq!(f.bytes("managed/templates/custom.yaml")?, b"keep");
            assert!(f.calls().is_empty());
        } else if name == "dry-run" {
            fs::create_dir_all(f.path("prefix/bin")).map_err(|e| e.to_string())?;
            executable(&f.path("prefix/bin/cumo"), "fixture")?;
            let before = fs::metadata(f.path("prefix/bin/cumo"))
                .map_err(|e| e.to_string())?
                .modified()
                .map_err(|e| e.to_string())?;
            let output = Command::new("bash")
                .arg(root.join("install.sh"))
                .args(["--dry-run", "--no-system-packages", "--prefix"])
                .arg(f.path("prefix"))
                .output()
                .map_err(|e| e.to_string())?;
            assert!(output.status.success());
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                text.contains("Updating existing installation")
                    && text.contains("replace it only if changed")
            );
            assert_eq!(f.bytes("prefix/bin/cumo")?, b"fixture");
            assert_eq!(
                before,
                fs::metadata(f.path("prefix/bin/cumo"))
                    .map_err(|e| e.to_string())?
                    .modified()
                    .map_err(|e| e.to_string())?
            );
        } else {
            f.install(true)?;
            let binary = f.bytes("managed/nuclei")?;
            let marker = f.bytes("managed/templates/.cumo-update.json")?;
            match name {
                "repeat" => {
                    let metadata =
                        fs::metadata(f.path("managed/nuclei")).map_err(|e| e.to_string())?;
                    let marker_time = fs::metadata(f.path("managed/templates/.cumo-update.json"))
                        .map_err(|e| e.to_string())?
                        .modified()
                        .map_err(|e| e.to_string())?;
                    f.clear()?;
                    f.install(true)?;
                    let after =
                        fs::metadata(f.path("managed/nuclei")).map_err(|e| e.to_string())?;
                    assert_eq!(metadata.ino(), after.ino());
                    assert_eq!(metadata.modified().unwrap(), after.modified().unwrap());
                    assert_eq!(marker, f.bytes("managed/templates/.cumo-update.json")?);
                    assert_eq!(
                        marker_time,
                        fs::metadata(f.path("managed/templates/.cumo-update.json"))
                            .unwrap()
                            .modified()
                            .unwrap()
                    );
                    assert_eq!(f.calls().len(), 2);
                    assert!(f.calls().iter().all(|v| v.contains("api.github.com")));
                }
                "component-update" => {
                    fs::create_dir_all(f.path("managed/templates/community/example"))
                        .map_err(|e| e.to_string())?;
                    write(
                        &f.path("managed/templates/community/example/custom.yaml"),
                        "keep",
                    )?;
                    let mut metadata: Value =
                        serde_json::from_slice(&marker).map_err(|e| e.to_string())?;
                    metadata["repositories"] = json!(["https://github.com/example/templates"]);
                    let marker = metadata.to_string().into_bytes();
                    write(&f.path("managed/templates/.cumo-update.json"), &marker)?;
                    f.state["engine"] = json!("v3.12.0");
                    f.prepare()?;
                    f.clear()?;
                    f.install(true)?;
                    assert_eq!(marker, f.bytes("managed/templates/.cumo-update.json")?);
                    assert!(!f.calls().iter().any(|v| v == "updater"));
                    let binary = f.bytes("managed/nuclei")?;
                    f.state["templates"] = json!("v10.4.0");
                    f.prepare()?;
                    f.clear()?;
                    f.install(true)?;
                    assert_eq!(binary, f.bytes("managed/nuclei")?);
                    assert!(!f.calls().iter().any(|v| v.ends_with(".zip")));
                    assert!(f.calls().iter().any(|v| v == "updater"));
                    assert_eq!(
                        f.bytes("managed/templates/community/example/custom.yaml")?,
                        b"keep"
                    );
                    let updated: Value =
                        serde_json::from_slice(&f.bytes("managed/templates/.cumo-update.json")?)
                            .map_err(|e| e.to_string())?;
                    assert_eq!(updated["template_version"], "v10.4.0");
                    assert_eq!(updated["repositories"], metadata["repositories"]);
                }
                "template-failure" => {
                    f.state["templates"] = json!("v10.5.0");
                    f.state["fail_update"] = json!(true);
                    f.prepare()?;
                    f.install(false)?;
                    assert_eq!(marker, f.bytes("managed/templates/.cumo-update.json")?);
                    assert_eq!(f.bytes("managed/templates/http/fixture.yaml")?, b"v10.3.1");
                }
                "checksum-failure" => {
                    f.state["engine"] = json!("v3.12.0");
                    f.state["bad_checksum"] = json!(true);
                    f.prepare()?;
                    f.install(false)?;
                    assert_eq!(binary, f.bytes("managed/nuclei")?);
                }
                "no-downgrade" => {
                    f.state["engine"] = json!("v3.10.0");
                    f.state["templates"] = json!("v10.2.0");
                    f.prepare()?;
                    f.clear()?;
                    f.install(true)?;
                    assert_eq!(binary, f.bytes("managed/nuclei")?);
                    assert_eq!(f.calls().len(), 2);
                    assert!(!f.calls().iter().any(|v| v == "updater"));
                }
                "legacy" => {
                    let mut metadata: Value =
                        serde_json::from_slice(&marker).map_err(|e| e.to_string())?;
                    metadata.as_object_mut().unwrap().remove("template_version");
                    write(
                        &f.path("managed/templates/.cumo-update.json"),
                        metadata.to_string(),
                    )?;
                    f.clear()?;
                    f.install(true)?;
                    assert!(!f.calls().iter().any(|v| v.ends_with(".zip")));
                    assert!(f.calls().iter().any(|v| v == "updater"));
                    f.clear()?;
                    f.install(true)?;
                    assert!(!f.calls().iter().any(|v| v == "updater"));
                }
                _ => unreachable!(),
            }
        }
        println!("Passed installer regression: {name}");
    }
    Ok(())
}
