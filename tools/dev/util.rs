// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
pub fn sha256(bytes: &[u8]) -> String {
    unsafe extern "C" {
        fn SHA256(data: *const u8, size: usize, digest: *mut u8) -> *mut u8;
    }
    let mut digest = [0; 32];
    unsafe {
        SHA256(bytes.as_ptr(), bytes.len(), digest.as_mut_ptr());
    }
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub fn rustfmt(source: &str) -> Result<String, String> {
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2024", "--config", "skip_children=true"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}
pub fn write(path: &Path, content: &str, check: bool) -> Result<(), String> {
    if check {
        if fs::read_to_string(path).ok().as_deref() != Some(content) {
            return Err(format!("Generated file is stale: {}", path.display()));
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, content).map_err(|e| e.to_string())?;
    }
    Ok(())
}
/// Replace a generated checklist without truncating existing operator notes.
pub fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    atomic_write_with(path, content, |from, to| fs::rename(from, to))
}
fn atomic_write_with(
    path: &Path,
    content: &str,
    rename: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    use std::fs::OpenOptions;
    let parent = path.parent().ok_or("Output needs a parent directory")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap().to_string_lossy(),
        std::process::id()
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|e| e.to_string())?;
        file.write_all(content.as_bytes())
            .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        if let Ok(metadata) = fs::metadata(path) {
            fs::set_permissions(&temporary, metadata.permissions()).map_err(|e| e.to_string())?;
        }
        rename(&temporary, path).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if temporary.exists() {
        fs::remove_file(&temporary).map_err(|e| e.to_string())?;
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_replace_keeps_notes_and_cleans_temporary() {
        let directory = std::env::temp_dir().join(format!("cumo-atomic-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("plan.md");
        fs::write(&path, "Türkçe ✓\n").unwrap();
        let result = atomic_write_with(&path, "new\n", |_, _| {
            Err(std::io::Error::other("controlled rename failure"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "Türkçe ✓\n");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            atomic_write(&path, "new\n").unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
pub fn nonce() -> Result<String, String> {
    use std::io::Read;
    let mut bytes = [0; 20];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub struct Temporary(pub std::path::PathBuf);
impl Temporary {
    pub fn new(prefix: &str) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", nonce()?));
        fs::create_dir(&path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        Ok(Self(path))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub fn capture(
    command: &mut Command,
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    let directory = Temporary::new("cumo-command")?;
    let stdout = fs::File::create(directory.0.join("stdout")).map_err(|e| e.to_string())?;
    let stderr = fs::File::create(directory.0.join("stderr")).map_err(|e| e.to_string())?;
    command.stdout(stdout).stderr(stderr);
    let status = crate::process::OwnedChild::spawn(command)
        .and_then(|mut c| c.wait(timeout))
        .map_err(|e| e.to_string())?;
    Ok(std::process::Output {
        status,
        stdout: fs::read(directory.0.join("stdout")).map_err(|e| e.to_string())?,
        stderr: fs::read(directory.0.join("stderr")).map_err(|e| e.to_string())?,
    })
}
