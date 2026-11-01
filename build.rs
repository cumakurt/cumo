// SPDX-License-Identifier: AGPL-3.0-only
use std::{env, fs, io, path::Path};

fn watch(root: &Path, relative: &str) -> io::Result<()> {
    let path = root.join(relative);
    println!("cargo:rerun-if-changed={}", path.display());
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            // Test-only framework packages are not Rust/runtime inputs.
            if entry.file_name() == "node_modules" {
                continue;
            }
            let child = entry
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if entry.file_type()?.is_dir() {
                watch(root, &child)?;
            } else if entry
                .path()
                .extension()
                .is_none_or(|extension| extension != "pyc")
            {
                println!("cargo:rerun-if-changed={}", entry.path().display());
            }
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    println!("cargo:rustc-link-lib=ssl");
    println!("cargo:rustc-link-lib=crypto");
    let root = env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets manifest directory");
    let root = Path::new(&root);
    for path in [
        "src",
        "ui",
        "tests",
        "examples",
        "resources",
        "tools",
        "docs",
    ] {
        watch(root, path)?;
    }
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "LICENSE",
        "NOTICE",
        "README.md",
        ".gitignore",
        "install.sh",
    ] {
        watch(root, path)?;
    }
    Ok(())
}
