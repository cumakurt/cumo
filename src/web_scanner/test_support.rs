// SPDX-License-Identifier: AGPL-3.0-only
//! Shared preparation for real framework tests. Missing prerequisites fail explicitly.
use std::{path::PathBuf, process::Command, sync::OnceLock};

pub(super) fn framework_fixtures() -> PathBuf {
    static FIXTURES: OnceLock<PathBuf> = OnceLock::new();
    FIXTURES
        .get_or_init(|| {
            if let Some(directory) = std::env::var_os("CUMO_WEB_FRAMEWORK_FIXTURES") {
                let directory = PathBuf::from(directory);
                for framework in ["react", "vue", "angular"] {
                    assert!(directory.join(format!("{framework}.js")).is_file(),
                        "CUMO_WEB_FRAMEWORK_FIXTURES must contain {framework}.js");
                }
                return directory;
            }
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let output = root.join("target/web-browser-fixtures");
            let result = Command::new("node")
                .arg(root.join("tools/build-web-browser-fixtures.cjs"))
                .arg(&output)
                .output()
                .expect("Framework tests require Node.js; see docs/web-scanner-testing.md");
            assert!(result.status.success(),
                "Build framework fixtures failed. Run npm ci --prefix tests/fixtures/web-browser --ignore-scripts first. {}",
                String::from_utf8_lossy(&result.stderr));
            output
        })
        .clone()
}
