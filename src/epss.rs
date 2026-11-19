// SPDX-License-Identifier: AGPL-3.0-only
//! FIRST EPSS scores for triage priority. Scores are not proof of exploitation.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
};

pub const MAX_EPSS_ENTRIES: usize = 300_000;
pub const MAX_IMPORT_BYTES: usize = 48 * 1024 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct EpssEntry {
    pub score: f32,
    pub percentile: f32,
}

pub fn fetch_epss_csv() -> Result<Vec<u8>, String> {
    // Official current CSV (gzip). Decompress with system gzip for portability.
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "120",
        "--connect-timeout",
        "10",
        "--max-filesize",
        "33554432",
        "--proto",
        "=https",
        "--tlsv1.2",
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    ]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| "Online EPSS updates require curl".to_string())?;
    let stdout = child.stdout.take().ok_or("Could not read EPSS feed")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout
            .take(MAX_IMPORT_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        bytes
    });
    let output = child
        .wait_with_output()
        .map_err(|_| "EPSS feed request did not complete")?;
    let compressed = reader.join().map_err(|_| "EPSS feed reader failed")?;
    if compressed.len() > MAX_IMPORT_BYTES {
        return Err("EPSS feed exceeds size limit".into());
    }
    if !output.status.success() {
        return Err("Could not retrieve EPSS feed; check network access and try later".into());
    }
    decompress_gzip(&compressed)
}

fn decompress_gzip(compressed: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new("gzip")
        .args(["-dc"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "EPSS import requires gzip".to_string())?;
    let mut stdin = child.stdin.take().ok_or("Could not write EPSS archive")?;
    let compressed = compressed.to_vec();
    let writer = thread::spawn(move || stdin.write_all(&compressed));
    let stdout = child
        .stdout
        .take()
        .ok_or("Could not read decompressed EPSS")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout
            .take(MAX_IMPORT_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        bytes
    });
    let status = child
        .wait()
        .map_err(|_| "EPSS decompression did not complete")?;
    writer
        .join()
        .map_err(|_| "EPSS archive writer failed")?
        .map_err(|e| format!("Write EPSS archive: {e}"))?;
    let bytes = reader
        .join()
        .map_err(|_| "EPSS decompression reader failed")?;
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err("Decompressed EPSS feed exceeds size limit".into());
    }
    if !status.success() {
        return Err("Could not decompress EPSS CSV".into());
    }
    Ok(bytes)
}

pub fn import_epss(bytes: &[u8]) -> Result<BTreeMap<String, EpssEntry>, String> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err("EPSS import exceeds size limit".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "EPSS CSV must be UTF-8")?;
    let mut map = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Header: cve,epss,percentile[,date]
        if index == 0 && line.to_ascii_lowercase().starts_with("cve") {
            continue;
        }
        let mut parts = line.split(',');
        let cve = parts.next().unwrap_or("").trim();
        let score = parts.next().unwrap_or("").trim();
        let percentile = parts.next().unwrap_or("").trim();
        if !crate::vuln_intel::valid_cve(cve) {
            continue;
        }
        let Ok(score) = score.parse::<f32>() else {
            continue;
        };
        let Ok(percentile) = percentile.parse::<f32>() else {
            continue;
        };
        if !(0.0..=1.0).contains(&score) || !(0.0..=1.0).contains(&percentile) {
            continue;
        }
        map.insert(cve.to_ascii_uppercase(), EpssEntry { score, percentile });
        if map.len() > MAX_EPSS_ENTRIES {
            return Err("EPSS catalog exceeds entry limit".into());
        }
    }
    if map.is_empty() {
        return Err("EPSS CSV contained no usable CVE scores".into());
    }
    Ok(map)
}

pub fn apply_epss(finding: &mut crate::model::Finding, scores: &BTreeMap<String, EpssEntry>) {
    let Some(cve) = finding.vulnerability_id.as_deref() else {
        return;
    };
    let Some(entry) = scores.get(&cve.to_ascii_uppercase()) else {
        return;
    };
    finding.epss_score = Some(entry.score);
    finding.epss_percentile = Some(entry.percentile);
}

pub fn apply_epss_all(
    findings: &mut [crate::model::Finding],
    scores: &BTreeMap<String, EpssEntry>,
) {
    for finding in findings {
        apply_epss(finding, scores);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_csv_scores() {
        let csv = b"#model_version:v2023.03.01\ncve,epss,percentile\nCVE-2021-44228,0.97542,0.99991\nCVE-1999-0001,0.01,0.2\n";
        let map = import_epss(csv).unwrap();
        assert_eq!(map.len(), 2);
        assert!((map["CVE-2021-44228"].score - 0.97542).abs() < 0.0001);
        assert!((map["CVE-2021-44228"].percentile - 0.99991).abs() < 0.0001);
    }

    #[test]
    fn rejects_empty_csv() {
        assert!(import_epss(b"cve,epss,percentile\n").is_err());
    }
}
