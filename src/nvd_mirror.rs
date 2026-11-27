// SPDX-License-Identifier: AGPL-3.0-only
//! Full, resumable NVD CVE 2.0 mirror, independent of workspace transactions.
//! Annual source archives retain every CVE; only supported CPE conditions become detectors.
use crate::vuln_intel::{IndexedCatalog, VulnerabilityRecord};
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const FEED_BASE: &str = "https://nvd.nist.gov/feeds/json/cve/2.0/";
const INDEX_SCHEMA: u32 = 4;
const MAX_GZIP: u64 = 256 * 1024 * 1024;
const MAX_RAW: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RANGES: usize = 2_000_000;
const MAX_CVES: usize = 500_000;

#[derive(Clone, Debug, Default, Serialize)]
pub struct UpdateStatus {
    pub running: bool,
    pub phase: String,
    pub total_years: usize,
    pub checked_years: usize,
    pub cached_years: usize,
    pub changed_years: usize,
    pub current_year: Option<u16>,
    pub received_bytes: u64,
    pub expected_bytes: u64,
    pub processed_cves: usize,
    pub source_cves: usize,
    pub indexed_cves: usize,
    pub ranges: usize,
    pub catalog_complete: bool,
    pub last_attempt: Option<u64>,
    pub last_success: Option<u64>,
    pub errors: Vec<String>,
    pub log: Vec<UpdateLog>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateLog {
    pub timestamp: u64,
    pub phase: String,
    pub year: Option<u16>,
    pub detail: String,
}

#[derive(Clone)]
pub struct Mirror {
    directory: PathBuf,
    runtime: Arc<Mutex<Runtime>>,
}

#[derive(Default)]
struct Runtime {
    status: UpdateStatus,
    shards: BTreeMap<u16, (Manifest, Arc<IndexedCatalog>)>,
}

impl Runtime {
    fn catalog_revision(&self) -> String {
        // Annual generations may be replaced without changing their CVE or range counts.
        // Include the completeness bit because it affects retrospective result explanations.
        let mut generations = Vec::with_capacity(self.shards.len() * 66 + 1);
        generations.extend_from_slice(b"offline-nvd-20261126-kev-20261125");
        generations.push(u8::from(self.status.catalog_complete));
        for (year, (manifest, _)) in &self.shards {
            generations.extend_from_slice(&year.to_be_bytes());
            generations.extend_from_slice(manifest.index_sha256.as_bytes());
        }
        crate::operations::hash(&generations)
    }
}

/// Each task owns immutable catalog handles. Updates never change a running scan's rules.
pub struct Snapshot {
    shards: Vec<Arc<IndexedCatalog>>,
    manual: IndexedCatalog,
    kev_ids: BTreeSet<String>,
    pub epss_scores: BTreeMap<String, crate::epss::EpssEntry>,
    pub source_cves: usize,
    pub catalog_complete: bool,
    pub last_success: Option<u64>,
    pub(crate) catalog_revision: String,
}

impl Snapshot {
    pub fn applicability_review(
        &self,
        service: &crate::model::Service,
    ) -> Vec<crate::vuln_intel::ApplicabilityReview> {
        let mut by_cve = BTreeMap::<String, crate::vuln_intel::ApplicabilityReview>::new();
        for review in self
            .shards
            .iter()
            .map(AsRef::as_ref)
            .chain(std::iter::once(&self.manual))
            .flat_map(|catalog| catalog.applicability_review(service))
        {
            if by_cve
                .get(&review.cve_id)
                .is_none_or(|current| review.rank() > current.rank())
            {
                by_cve.insert(review.cve_id.clone(), review);
            }
        }
        by_cve.into_values().collect()
    }

    pub fn applicability_gaps(&self, service: &crate::model::Service) -> usize {
        self.shards
            .iter()
            .map(AsRef::as_ref)
            .chain(std::iter::once(&self.manual))
            .map(|c| c.applicability_gaps(service))
            .sum()
    }
    pub fn analyze(
        &self,
        host: &str,
        service: &crate::model::Service,
    ) -> Vec<crate::model::Finding> {
        let mut seen = BTreeSet::new();
        // The mirror precedes manual imports so an old manual result cannot override it.
        self.shards
            .iter()
            .map(AsRef::as_ref)
            .chain(std::iter::once(&self.manual))
            .flat_map(|catalog| catalog.analyze(host, service, &self.kev_ids, &self.epss_scores))
            .filter(|finding| seen.insert(finding.id.clone()))
            .collect()
    }
}

/// Offline public advisories used only while the corresponding annual shard is missing.
fn offline_records() -> &'static Vec<VulnerabilityRecord> {
    static RECORDS: std::sync::OnceLock<Vec<VulnerabilityRecord>> = std::sync::OnceLock::new();
    RECORDS.get_or_init(|| {
        let data: Value = serde_json::from_str(include_str!("../resources/nvd-offline.json"))
            .expect("bundled NVD JSON");
        let empty = BTreeSet::new();
        data["entries"]
            .as_array()
            .expect("bundled CVE entries")
            .iter()
            .flat_map(|cve| crate::vuln_intel::records_for_cve(cve, &empty))
            .collect()
    })
}

impl Mirror {
    /// Production engines share one verified cache across all data directories.
    pub fn application(data_directory: &Path) -> Self {
        #[cfg(test)]
        let root = data_directory;
        #[cfg(not(test))]
        let root = {
            let _ = data_directory;
            Path::new("/usr/local/cumo")
        };
        Self::new(root)
    }

    pub fn new(workspace: &Path) -> Self {
        Self {
            directory: workspace.join("nvd"),
            runtime: Arc::new(Mutex::new(Runtime {
                status: UpdateStatus {
                    phase: "idle".into(),
                    ..UpdateStatus::default()
                },
                ..Runtime::default()
            })),
        }
    }

    pub fn status(&self) -> Result<UpdateStatus, String> {
        self.runtime
            .lock()
            .map(|r| r.status.clone())
            .map_err(|_| "NVD update lock failed".into())
    }

    /// Read the catalog identity and update gate from the same publication lock.
    pub(crate) fn catalog_state(&self) -> Result<(String, bool), String> {
        self.runtime
            .lock()
            .map(|runtime| (runtime.catalog_revision(), runtime.status.running))
            .map_err(|_| "NVD update lock failed".into())
    }

    pub fn snapshot(
        &self,
        manual: Vec<VulnerabilityRecord>,
        kev_ids: BTreeSet<String>,
        epss_scores: BTreeMap<String, crate::epss::EpssEntry>,
    ) -> Result<Snapshot, String> {
        let r = self.runtime.lock().map_err(|_| "NVD update lock failed")?;
        let mut manual = manual;
        let manual_ids: BTreeSet<_> = manual.iter().map(|record| record.cve_id.clone()).collect();
        manual.extend(
            offline_records()
                .iter()
                .filter(|record| {
                    let year = record
                        .cve_id
                        .split('-')
                        .nth(1)
                        .and_then(|s| s.parse::<u16>().ok());
                    !manual_ids.contains(&record.cve_id)
                        && !year.is_some_and(|y| r.shards.contains_key(&y))
                })
                .cloned(),
        );
        let kev_ids = if kev_ids.is_empty() {
            include_str!("../resources/kev-offline.txt")
                .lines()
                .map(str::to_owned)
                .collect()
        } else {
            kev_ids
        };
        Ok(Snapshot {
            shards: r.shards.values().map(|(_, c)| c.clone()).collect(),
            manual: IndexedCatalog::new(
                manual
                    .into_iter()
                    .filter(|record| {
                        !r.shards
                            .values()
                            .any(|(manifest, _)| manifest.source_ids.contains(&record.cve_id))
                    })
                    .collect(),
            ),
            kev_ids,
            epss_scores,
            source_cves: r.status.source_cves,
            catalog_complete: r.status.catalog_complete,
            last_success: r.status.last_success,
            catalog_revision: r.catalog_revision(),
        })
    }

    /// Start once per normal launch, and on explicit web retry. No sockets in stdio mode.
    pub fn start(&self) -> Result<bool, String> {
        Ok(self
            .spawn_update(years_through(current_year()?)?, OfficialSource)?
            .is_some())
    }

    /// Keep long-running installations on the regular public-feed refresh cycle.
    pub fn start_periodic(&self) -> Result<(), String> {
        self.start()?;
        let mirror = self.clone();
        thread::Builder::new()
            .name("nvd-refresh".into())
            .spawn(move || {
                loop {
                    thread::sleep(Duration::from_secs(6 * 3600));
                    if let Err(error) = mirror.start() {
                        eprintln!("NVD refresh: {error}");
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn spawn_update(
        &self,
        years: Vec<u16>,
        source: impl FeedSource + Send + 'static,
    ) -> Result<Option<thread::JoinHandle<()>>, String> {
        if !self.begin(years.len())? {
            return Ok(None);
        }
        let mirror = self.clone();
        match thread::Builder::new()
            .name("nvd-update".into())
            .spawn(move || mirror.update(&years, &source))
        {
            Ok(handle) => Ok(Some(handle)),
            Err(e) => {
                self.fail(format!("Start NVD updater: {e}"));
                Err(format!("Start NVD updater: {e}"))
            }
        }
    }

    pub fn update_blocking(&self) -> Result<UpdateStatus, String> {
        let years = years_through(current_year()?)?;
        if !self.begin(years.len())? {
            return Err("An NVD update is already running".into());
        }
        self.update(&years, &OfficialSource);
        let status = self.status()?;
        if status.phase != "ready" {
            return Err(status.errors.join("; "));
        }
        Ok(status)
    }

    // Wait only for local cache validation. Remote feed downloads run in the
    // background; scans use the available snapshot and report incomplete coverage.
    pub fn scan_ready(&self) -> bool {
        self.status()
            .is_ok_and(|s| !s.running || s.phase != "loading")
    }

    fn begin(&self, total_years: usize) -> Result<bool, String> {
        let mut r = self.runtime.lock().map_err(|_| "NVD update lock failed")?;
        if r.status.running {
            return Ok(false);
        }
        let last_success = r.status.last_success;
        r.status = UpdateStatus {
            running: true,
            phase: "loading".into(),
            total_years,
            last_attempt: Some(crate::store::now()),
            last_success,
            cached_years: r.shards.len(),
            source_cves: r.shards.values().map(|(m, _)| m.source_cves).sum(),
            indexed_cves: r.shards.values().map(|(_, c)| c.cves).sum(),
            ranges: r.shards.values().map(|(_, c)| c.len()).sum(),
            catalog_complete: r.shards.len() == total_years,
            ..UpdateStatus::default()
        };
        Ok(true)
    }

    fn phase(&self, phase: &str, year: Option<u16>, detail: String) {
        if let Ok(mut r) = self.runtime.lock() {
            r.status.phase = phase.into();
            r.status.current_year = year;
            r.status.received_bytes = 0;
            r.status.expected_bytes = 0;
            r.status.processed_cves = 0;
            r.status.log.push(UpdateLog {
                timestamp: crate::store::now(),
                phase: phase.into(),
                year,
                detail: detail.clone(),
            });
            if r.status.log.len() > 80 {
                r.status.log.remove(0);
            }
        }
        eprintln!(
            "NVD {phase}{}: {detail}",
            year.map(|y| format!(" {y}")).unwrap_or_default()
        );
    }

    fn fail(&self, error: String) {
        self.phase("error", None, error.clone());
        if let Ok(mut r) = self.runtime.lock() {
            r.status.running = false;
            r.status.errors.push(error);
        }
    }

    fn publish(&self, year: u16, manifest: Manifest, catalog: IndexedCatalog) {
        if let Ok(mut r) = self.runtime.lock() {
            r.shards.insert(year, (manifest, Arc::new(catalog)));
            r.status.cached_years = r.shards.len();
            r.status.source_cves = r.shards.values().map(|(m, _)| m.source_cves).sum();
            r.status.indexed_cves = r.shards.values().map(|(_, c)| c.cves).sum();
            r.status.ranges = r.shards.values().map(|(_, c)| c.len()).sum();
            r.status.catalog_complete = r.status.cached_years == r.status.total_years;
        }
    }

    fn update(&self, years: &[u16], source: &impl FeedSource) {
        if let Err(e) = fs::create_dir_all(&self.directory) {
            self.fail(format!("Create NVD cache: {e}"));
            return;
        }
        if let Ok(bytes) = fs::read(self.directory.join("last-success.json"))
            && let Ok(timestamp) = serde_json::from_slice::<u64>(&bytes)
            && let Ok(mut r) = self.runtime.lock()
        {
            r.status.last_success = Some(timestamp);
        }
        for &year in years {
            if self
                .runtime
                .lock()
                .is_ok_and(|r| r.shards.contains_key(&year))
            {
                continue;
            }
            match self.load_year(year) {
                Ok(Some((manifest, catalog))) => self.publish(year, manifest, catalog),
                Ok(None) => {}
                Err(e) => self.phase("cache_invalid", Some(year), e),
            }
        }
        // Serialize writers across application processes as well as workspaces.
        // Cached snapshots are already available while another updater owns it.
        self.phase(
            "waiting",
            None,
            "Waiting for shared NVD cache writer".into(),
        );
        let lock = match OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.directory.join("update.lock"))
        {
            Ok(file) => file,
            Err(error) => {
                self.fail(format!("Open shared NVD update lock: {error}"));
                return;
            }
        };
        if let Err(error) = lock.lock() {
            self.fail(format!("Lock shared NVD cache: {error}"));
            return;
        }
        // Reload only generations changed by another process while we waited.
        // Revalidating every large archive twice would delay every startup.
        for &year in years {
            let disk = fs::read(self.directory.join(year.to_string()).join("current.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Manifest>(&bytes).ok());
            let unchanged = self.runtime.lock().ok().is_some_and(|runtime| {
                runtime.shards.get(&year).is_some_and(|(loaded, _)| {
                    disk.as_ref().is_some_and(|current| {
                        current.meta.sha256 == loaded.meta.sha256
                            && current.index_sha256 == loaded.index_sha256
                    })
                })
            });
            if !unchanged && let Ok(Some((manifest, catalog))) = self.load_year(year) {
                self.publish(year, manifest, catalog);
            }
        }
        for &year in years {
            if let Err(error) = self.update_year(year, source) {
                self.phase("year_failed", Some(year), error.clone());
                if let Ok(mut r) = self.runtime.lock() {
                    r.status.errors.push(format!("{year}: {error}"));
                }
            }
            if let Ok(mut r) = self.runtime.lock() {
                r.status.checked_years += 1;
            }
        }
        let complete = self
            .status()
            .is_ok_and(|s| s.errors.is_empty() && s.catalog_complete);
        if complete {
            let timestamp = crate::store::now();
            if let Err(e) = atomic_json(&self.directory.join("last-success.json"), &timestamp) {
                self.fail(e);
                return;
            }
            if let Ok(mut r) = self.runtime.lock() {
                r.status.last_success = Some(timestamp);
            }
        }
        self.phase(
            if complete { "ready" } else { "partial" },
            None,
            if complete {
                "All annual feeds verified"
            } else {
                "Some feeds could not be updated; existing verified data remains available"
            }
            .into(),
        );
        if let Ok(mut r) = self.runtime.lock() {
            r.status.running = false;
        }
    }

    fn update_year(&self, year: u16, source: &impl FeedSource) -> Result<(), String> {
        self.phase(
            "checking",
            Some(year),
            "Checking official feed metadata".into(),
        );
        let dir = self.directory.join(year.to_string());
        fs::create_dir_all(&dir).map_err(|e| format!("Create annual NVD cache: {e}"))?;
        let meta_path = dir.join("download.meta.part");
        let _cleanup = TemporaryFiles(vec![
            meta_path.clone(),
            dir.join("download.gz.part"),
            dir.join("feed.json.part"),
        ]);
        source.download(
            &format!("{FEED_BASE}nvdcve-2.0-{year}.meta"),
            &meta_path,
            16_384,
            &mut |_, _| {},
        )?;
        let meta = FeedMeta::parse(
            &fs::read_to_string(&meta_path).map_err(|e| format!("Read NVD metadata: {e}"))?,
        )?;
        let previous = self
            .runtime
            .lock()
            .map_err(|_| "NVD update lock failed")?
            .shards
            .get(&year)
            .map(|(m, _)| m.clone());
        if previous
            .as_ref()
            .is_some_and(|m| m.meta.sha256 == meta.sha256)
        {
            self.phase(
                "unchanged",
                Some(year),
                "Verified cache is current; archive download skipped".into(),
            );
            return Ok(());
        }
        self.phase(
            "downloading",
            Some(year),
            "Downloading complete annual CVE feed".into(),
        );
        let gzip = dir.join("download.gz.part");
        source.download(
            &format!("{FEED_BASE}nvdcve-2.0-{year}.json.gz"),
            &gzip,
            meta.gz_size,
            &mut |received, _| {
                if let Ok(mut r) = self.runtime.lock() {
                    r.status.received_bytes = received;
                    r.status.expected_bytes = meta.gz_size;
                }
            },
        )?;
        if fs::metadata(&gzip)
            .map_err(|e| format!("Read NVD download size: {e}"))?
            .len()
            != meta.gz_size
        {
            return Err(
                "NVD archive size does not match official metadata; retry the update".into(),
            );
        }
        self.phase(
            "verifying",
            Some(year),
            "Decompressing and verifying SHA-256".into(),
        );
        let raw = dir.join("feed.json.part");
        decompress(&gzip, &raw, meta.size)?;
        if hash_file(&raw)? != meta.sha256 {
            return Err("NVD SHA-256 mismatch; previous cache retained".into());
        }
        self.phase(
            "importing",
            Some(year),
            "Streaming CVEs into the Rust product/version index".into(),
        );
        let parsed = parse_feed(
            BufReader::new(File::open(&raw).map_err(|e| format!("Read NVD feed: {e}"))?),
            &mut |count| {
                if let Ok(mut r) = self.runtime.lock() {
                    r.status.processed_cves = count;
                }
            },
        )?;
        let generation = dir.join(format!("v{INDEX_SCHEMA}-{}", meta.sha256));
        fs::create_dir_all(&generation).map_err(|e| format!("Create NVD generation: {e}"))?;
        atomic_json(&generation.join("index.json"), &parsed.records)?;
        let manifest = Manifest {
            schema: INDEX_SCHEMA,
            source_ids: parsed.source_ids,
            archive_sha256: hash_file(&gzip)?,
            year,
            meta,
            source_cves: parsed.source_cves,
            index_sha256: hash_file(&generation.join("index.json"))?,
            imported_at: crate::store::now(),
        };
        fs::rename(&gzip, generation.join("source.json.gz"))
            .map_err(|e| format!("Commit NVD archive: {e}"))?;
        sync_dir(&generation)?;
        atomic_json(&dir.join("current.json"), &manifest)?;
        self.publish(year, manifest.clone(), IndexedCatalog::new(parsed.records));
        if let Ok(mut r) = self.runtime.lock() {
            r.status.changed_years += 1;
        }
        self.phase(
            "updated",
            Some(year),
            format!("{} source CVEs imported", manifest.source_cves),
        );
        if let Some(previous) = previous
            && previous.meta.sha256 != manifest.meta.sha256
        {
            let old = dir.join(format!("v{}-{}", previous.schema, previous.meta.sha256));
            for name in ["source.json.gz", "index.json"] {
                if let Err(e) = fs::remove_file(old.join(name)) {
                    eprintln!("NVD cache cleanup: {e}");
                }
            }
            if let Err(e) = fs::remove_dir(old) {
                eprintln!("NVD cache cleanup: {e}");
            }
        }
        Ok(())
    }

    fn load_year(&self, year: u16) -> Result<Option<(Manifest, IndexedCatalog)>, String> {
        let dir = self.directory.join(year.to_string());
        let path = dir.join("current.json");
        if !path.exists() {
            return Ok(None);
        }
        let manifest: Manifest =
            serde_json::from_reader(BufReader::new(File::open(path).map_err(|e| e.to_string())?))
                .map_err(|e| format!("Invalid NVD cache manifest: {e}"))?;
        manifest.meta.validate()?;
        if manifest.schema != INDEX_SCHEMA
            || manifest.year != year
            || manifest.source_cves > MAX_CVES
            || !valid_hash(&manifest.index_sha256)
            || !valid_hash(&manifest.archive_sha256)
            || manifest.source_ids.len() != manifest.source_cves
            || manifest
                .source_ids
                .iter()
                .any(|id| !crate::vuln_intel::valid_cve(id))
        {
            return Err(
                "Unsupported or invalid NVD cache manifest; will download a replacement".into(),
            );
        }
        let generation = dir.join(format!("v{INDEX_SCHEMA}-{}", manifest.meta.sha256));
        let archive = generation.join("source.json.gz");
        if fs::metadata(&archive)
            .map_err(|e| format!("Missing NVD source archive: {e}"))?
            .len()
            != manifest.meta.gz_size
        {
            return Err("NVD source archive is incomplete; will download a replacement".into());
        }
        if hash_file(&archive)? != manifest.archive_sha256 {
            return Err("NVD source archive checksum failed; will download a replacement".into());
        }
        let index = generation.join("index.json");
        if hash_file(&index)? != manifest.index_sha256 {
            return Err("NVD index checksum failed; will download a replacement".into());
        }
        let records: Vec<VulnerabilityRecord> = serde_json::from_reader(BufReader::new(
            File::open(index).map_err(|e| e.to_string())?,
        ))
        .map_err(|e| format!("Read NVD index: {e}"))?;
        crate::vuln_intel::validate_with_limit(&records, MAX_RANGES)?;
        if records
            .iter()
            .any(|r| !manifest.source_ids.contains(&r.cve_id))
        {
            return Err("NVD index has an unknown source CVE".into());
        }
        Ok(Some((manifest, IndexedCatalog::new(records))))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FeedMeta {
    modified: String,
    size: u64,
    gz_size: u64,
    sha256: String,
}
impl FeedMeta {
    fn parse(text: &str) -> Result<Self, String> {
        let mut fields = BTreeMap::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let (key, value) = line.split_once(':').ok_or("Malformed NVD metadata")?;
            if fields.insert(key.trim(), value.trim()).is_some() {
                return Err("Duplicate NVD metadata key".into());
            }
        }
        let meta = Self {
            modified: fields
                .get("lastModifiedDate")
                .ok_or("NVD metadata missing timestamp")?
                .to_string(),
            size: fields
                .get("size")
                .ok_or("NVD metadata missing size")?
                .parse()
                .map_err(|_| "Invalid NVD size")?,
            gz_size: fields
                .get("gzSize")
                .ok_or("NVD metadata missing gzip size")?
                .parse()
                .map_err(|_| "Invalid NVD gzip size")?,
            sha256: fields
                .get("sha256")
                .ok_or("NVD metadata missing checksum")?
                .to_ascii_lowercase(),
        };
        meta.validate()?;
        Ok(meta)
    }
    fn validate(&self) -> Result<(), String> {
        if self.size == 0
            || self.size > MAX_RAW
            || self.gz_size == 0
            || self.gz_size > MAX_GZIP
            || !valid_hash(&self.sha256)
            || self.modified.is_empty()
            || self.modified.len() > 64
            || self.modified.chars().any(char::is_control)
        {
            return Err("Invalid or oversized NVD metadata; cache was not changed".into());
        }
        Ok(())
    }
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Serialize, Deserialize)]
struct Manifest {
    schema: u32,
    year: u16,
    meta: FeedMeta,
    source_cves: usize,
    index_sha256: String,
    source_ids: BTreeSet<String>,
    archive_sha256: String,
    imported_at: u64,
}

trait FeedSource {
    fn download(
        &self,
        url: &str,
        path: &Path,
        max: u64,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(), String>;
}
struct OfficialSource;
impl FeedSource for OfficialSource {
    fn download(
        &self,
        url: &str,
        path: &Path,
        max: u64,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(), String> {
        if !url.starts_with(FEED_BASE) {
            return Err("NVD mirror requires the official HTTPS feed endpoint".into());
        }
        drop(private_file(path)?);
        let mut child = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--show-error",
                "--fail",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--connect-timeout",
                "10",
                "--max-time",
                if url.ends_with(".meta") { "30" } else { "180" },
                "--retry",
                "2",
                "--retry-delay",
                "2",
                "--retry-max-time",
                "90",
                "--max-filesize",
                &max.to_string(),
            ])
            // A named output lets curl rewind a partial file on retry. Writing
            // retries to stdout would append the next response to the partial one.
            .arg("--output")
            .arg(path)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("NVD downloads require curl: {e}"))?;
        loop {
            let received = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            progress(received.min(max), max);
            if received > max {
                let _ = child.kill();
                let _ = child.wait();
                return Err("NVD download exceeds the size limit".into());
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    let output = child
                        .wait_with_output()
                        .map_err(|e| format!("Read NVD download status: {e}"))?;
                    if !status.success() {
                        return Err(format!(
                            "NVD download failed: {}",
                            String::from_utf8_lossy(&output.stderr)
                                .chars()
                                .take(500)
                                .collect::<String>()
                                .trim()
                        ));
                    }
                    File::open(path)
                        .and_then(|f| f.sync_all())
                        .map_err(|e| format!("Sync NVD download: {e}"))?;
                    return Ok(());
                }
                Ok(None) => thread::sleep(Duration::from_millis(200)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Wait for NVD download: {e}"));
                }
            }
        }
    }
}

fn private_file(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("Open NVD cache file: {e}"))
}
fn sync_dir(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("Sync NVD cache directory: {e}"))
}
fn atomic_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let temporary = path.with_extension("json.part");
    let _cleanup = TemporaryFiles(vec![temporary.clone()]);
    let mut writer = BufWriter::new(private_file(&temporary)?);
    serde_json::to_writer(&mut writer, value).map_err(|e| format!("Serialize NVD cache: {e}"))?;
    writer
        .flush()
        .and_then(|_| writer.get_ref().sync_all())
        .map_err(|e| format!("Write NVD cache: {e}"))?;
    fs::rename(&temporary, path).map_err(|e| format!("Commit NVD cache: {e}"))?;
    sync_dir(path.parent().ok_or("NVD cache has no parent directory")?)
}
fn hash_file(path: &Path) -> Result<String, String> {
    // OpenSSL is already a runtime dependency. Its streaming digest bounds memory
    // even for the complete annual JSON, unlike hashing a read-to-end buffer.
    let output = Command::new("openssl")
        .args(["dgst", "-sha256"])
        .arg(fs::canonicalize(path).map_err(|e| format!("Resolve NVD cache file: {e}"))?)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("NVD integrity checks require OpenSSL: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let hash = text.split_whitespace().last().unwrap_or("");
    if !output.status.success() || !valid_hash(hash) {
        return Err("Could not verify NVD cache SHA-256".into());
    }
    Ok(hash.to_ascii_lowercase())
}
fn decompress(gzip: &Path, raw: &Path, expected: u64) -> Result<(), String> {
    let mut child = Command::new("gzip")
        .args(["--decompress", "--stdout", "--"])
        .arg(gzip)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("NVD feed imports require gzip: {e}"))?;
    let result = (|| {
        let stdout = child.stdout.take().ok_or("Read gzip output")?;
        let mut file = private_file(raw)?;
        let count = io::copy(&mut stdout.take(expected + 1), &mut file)
            .map_err(|e| format!("Decompress NVD archive: {e}"))?;
        if count != expected {
            return Err("NVD uncompressed size does not match metadata".into());
        }
        file.sync_all().map_err(|e| format!("Sync NVD JSON: {e}"))
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| format!("Wait for gzip: {e}"))?;
    result?;
    if !status.success() {
        return Err("NVD gzip archive is corrupt or truncated".into());
    }
    Ok(())
}
struct TemporaryFiles(Vec<PathBuf>);
impl Drop for TemporaryFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            if let Err(e) = fs::remove_file(path)
                && e.kind() != io::ErrorKind::NotFound
            {
                eprintln!("NVD temporary file cleanup: {e}");
            }
        }
    }
}

fn years_through(year: u16) -> Result<Vec<u16>, String> {
    if !(2002..=2199).contains(&year) {
        return Err("System clock is outside the supported NVD year range (2002–2199)".into());
    }
    Ok((2002..=year).rev().collect())
}
fn current_year() -> Result<u16, String> {
    let mut days = crate::store::now() / 86_400;
    for year in 1970u16..=2199 {
        let length =
            if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) {
                366
            } else {
                365
            };
        if days < length {
            return Ok(year);
        }
        days -= length;
    }
    Err("System clock is outside the supported NVD year range".into())
}

struct ParsedFeed {
    source_ids: BTreeSet<String>,
    source_cves: usize,
    records: Vec<VulnerabilityRecord>,
}
fn parse_feed(reader: impl Read, progress: &mut dyn FnMut(usize)) -> Result<ParsedFeed, String> {
    struct Root<'a>(&'a mut dyn FnMut(usize));
    impl<'de> Visitor<'de> for Root<'_> {
        type Value = ParsedFeed;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a complete NVD CVE 2.0 annual feed")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut parsed = None;
            let mut total = None;
            let mut format = None;
            let mut version = None;
            let mut start = None;
            let mut keys = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key.clone()) {
                    return Err(de::Error::custom("Duplicate NVD root key"));
                }
                match key.as_str() {
                    "vulnerabilities" => parsed = Some(map.next_value_seed(Items(self.0))?),
                    "totalResults" => total = Some(map.next_value::<usize>()?),
                    "startIndex" => start = Some(map.next_value::<usize>()?),
                    "format" => format = Some(map.next_value::<String>()?),
                    "version" => version = Some(map.next_value::<String>()?),
                    _ => {
                        map.next_value::<de::IgnoredAny>()?;
                    }
                }
            }
            let parsed =
                parsed.ok_or_else(|| de::Error::custom("NVD feed missing vulnerabilities"))?;
            if total != Some(parsed.source_cves)
                || start != Some(0)
                || format.as_deref() != Some("NVD_CVE")
                || version.as_deref() != Some("2.0")
            {
                return Err(de::Error::custom(
                    "NVD feed is incomplete or has an unsupported schema",
                ));
            }
            Ok(parsed)
        }
    }
    struct Items<'a>(&'a mut dyn FnMut(usize));
    impl<'de> DeserializeSeed<'de> for Items<'_> {
        type Value = ParsedFeed;
        fn deserialize<D: de::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_seq(self)
        }
    }
    impl<'de> Visitor<'de> for Items<'_> {
        type Value = ParsedFeed;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a CVE array")
        }
        fn visit_seq<S: SeqAccess<'de>>(self, mut sequence: S) -> Result<Self::Value, S::Error> {
            let mut parsed = ParsedFeed {
                source_ids: BTreeSet::new(),
                source_cves: 0,
                records: Vec::new(),
            };
            let kev = BTreeSet::new();
            while let Some(item) = sequence.next_element::<Value>()? {
                let cve = item
                    .get("cve")
                    .ok_or_else(|| de::Error::custom("Missing CVE object"))?;
                let id = cve.get("id").and_then(Value::as_str).unwrap_or("");
                if !crate::vuln_intel::valid_cve(id) || !parsed.source_ids.insert(id.to_owned()) {
                    return Err(de::Error::custom("Invalid or duplicate CVE identifier"));
                }
                parsed.source_cves += 1;
                if parsed.source_cves > MAX_CVES {
                    return Err(de::Error::custom(
                        "Annual NVD feed exceeds the CVE safety limit",
                    ));
                }
                parsed
                    .records
                    .extend(crate::vuln_intel::records_for_cve(cve, &kev));
                if parsed.records.len() > MAX_RANGES {
                    return Err(de::Error::custom(
                        "Annual NVD index exceeds the range safety limit",
                    ));
                }
                if parsed.source_cves.is_multiple_of(500) {
                    (self.0)(parsed.source_cves);
                }
            }
            (self.0)(parsed.source_cves);
            crate::vuln_intel::validate_with_limit(&parsed.records, MAX_RANGES)
                .map_err(de::Error::custom)?;
            Ok(parsed)
        }
    }
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let parsed = de::Deserializer::deserialize_map(&mut deserializer, Root(progress))
        .map_err(|e| format!("Import full NVD feed: {e}"))?;
    deserializer
        .end()
        .map_err(|e| format!("Trailing NVD data: {e}"))?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "cumo-nvd-{}-{}-{}",
                std::process::id(),
                crate::store::now(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    struct Fixture {
        files: BTreeMap<String, Vec<u8>>,
        requests: Mutex<Vec<String>>,
    }
    impl Fixture {
        fn new(feed: &Value) -> Self {
            let bytes = serde_json::to_vec(feed).unwrap();
            let mut gzip = Command::new("gzip")
                .args(["--stdout", "--no-name"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            gzip.stdin.take().unwrap().write_all(&bytes).unwrap();
            let output = gzip.wait_with_output().unwrap();
            assert!(output.status.success());
            let hash: String = crate::digest::sha256(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let meta = format!(
                "lastModifiedDate:2026-10-16T00:00:00Z\nsize:{}\ngzSize:{}\nsha256:{hash}\n",
                bytes.len(),
                output.stdout.len()
            );
            Self {
                files: BTreeMap::from([
                    (
                        format!("{FEED_BASE}nvdcve-2.0-2002.meta"),
                        meta.into_bytes(),
                    ),
                    (format!("{FEED_BASE}nvdcve-2.0-2002.json.gz"), output.stdout),
                ]),
                requests: Mutex::new(Vec::new()),
            }
        }
    }
    impl FeedSource for Fixture {
        fn download(
            &self,
            url: &str,
            path: &Path,
            max: u64,
            progress: &mut dyn FnMut(u64, u64),
        ) -> Result<(), String> {
            self.requests.lock().unwrap().push(url.into());
            let bytes = self.files.get(url).ok_or("Fixture download unavailable")?;
            if bytes.len() as u64 > max {
                return Err("Fixture exceeds download bound".into());
            }
            let mut file = private_file(path)?;
            let midpoint = bytes.len() / 2;
            file.write_all(&bytes[..midpoint]).unwrap();
            progress(midpoint as u64, max);
            file.write_all(&bytes[midpoint..]).unwrap();
            progress(bytes.len() as u64, max);
            Ok(())
        }
    }
    fn feed() -> Value {
        json!({"format":"NVD_CVE","version":"2.0","startIndex":0,"totalResults":2,"vulnerabilities":[
            {"cve":{"id":"CVE-2002-0001","descriptions":[{"lang":"en","value":"Synthetic offline fixture"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionEndExcluding":"2.4.60"}]}]}]}},
            {"cve":{"id":"CVE-2002-0002","vulnStatus":"Rejected"}}
        ]})
    }
    fn service() -> crate::model::Service {
        serde_json::from_value(json!({"port":80,"protocol":"tcp","name":"http","evidence":"","basis":"fixture","web_pages":[],"web_probe_error":null,"fingerprint":{"product":"Apache","version":"2.4.59"},"exposure_observations":[]})).unwrap()
    }
    #[test]
    fn offline_advisories_match_recorded_versions_before_first_sync() {
        let dir = TestDirectory::new();
        let snapshot = Mirror::new(&dir.0)
            .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
            .unwrap();
        assert!(!snapshot.catalog_complete);
        assert_eq!(snapshot.kev_ids.len(), 1805);
        let mut observed = service();
        observed.fingerprint.product = Some("FFmpeg".into());
        observed.fingerprint.vendor = Some("FFmpeg".into());
        observed.fingerprint.version = Some("9.0".into());
        let matched = |service: &crate::model::Service| {
            snapshot
                .analyze("fixture.test", service)
                .iter()
                .any(|f| f.vulnerability_id.as_deref() == Some("CVE-2026-135720"))
        };
        assert!(matched(&observed));
        observed.fingerprint.version = None;
        assert!(!matched(&observed));
    }
    fn sync(mirror: &Mirror, source: &Fixture) {
        assert!(mirror.begin(1).unwrap());
        mirror.update(&[2002], source);
    }
    #[test]
    fn catalog_revision_changes_with_index_content_and_is_pinned_to_snapshot() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        let initial = feed();
        sync(&mirror, &Fixture::new(&initial));
        let snapshot = mirror
            .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
            .unwrap();
        let original = mirror.status().unwrap();
        assert_eq!(snapshot.catalog_revision, mirror.catalog_state().unwrap().0);

        let mut updated = initial;
        updated["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] =
            json!("Updated description with identical CVE and range counts");
        sync(&mirror, &Fixture::new(&updated));
        let changed = mirror.status().unwrap();
        assert_eq!(changed.source_cves, original.source_cves);
        assert_eq!(changed.ranges, original.ranges);
        let (revision, running) = mirror.catalog_state().unwrap();
        assert!(!running);
        assert_ne!(revision, snapshot.catalog_revision);

        sync(&mirror, &Fixture::new(&updated));
        assert_eq!(mirror.catalog_state().unwrap().0, revision);
    }
    #[test]
    fn full_sync_retains_all_source_cves_and_reuses_verified_cache_after_restart() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        let source = Fixture::new(&feed());
        sync(&mirror, &source);
        let status = mirror.status().unwrap();
        assert_eq!(status.phase, "ready");
        assert_eq!(status.source_cves, 2);
        assert_eq!(status.indexed_cves, 1);
        assert_eq!(status.changed_years, 1);
        assert_eq!(status.checked_years, 1);
        assert!(status.catalog_complete && !status.running && status.last_success.is_some());
        let snapshot = mirror
            .snapshot(
                vec![],
                BTreeSet::from(["CVE-2002-0001".into()]),
                BTreeMap::new(),
            )
            .unwrap();
        let hits = snapshot.analyze("192.0.2.1", &service());
        assert_eq!(hits.len(), 1);
        assert!(hits[0].known_exploited);
        let manifest: Manifest =
            serde_json::from_reader(File::open(directory.0.join("nvd/2002/current.json")).unwrap())
                .unwrap();
        let archive = directory.0.join(format!(
            "nvd/2002/v{INDEX_SCHEMA}-{}/source.json.gz",
            manifest.meta.sha256
        ));
        assert_eq!(
            fs::read(archive).unwrap(),
            source.files[&format!("{FEED_BASE}nvdcve-2.0-2002.json.gz")]
        );
        source.requests.lock().unwrap().clear();
        let restarted = Mirror::new(&directory.0);
        sync(&restarted, &source);
        assert_eq!(
            source.requests.lock().unwrap().len(),
            1,
            "unchanged source requires metadata only"
        );
        assert_eq!(restarted.status().unwrap().changed_years, 0);
        assert_eq!(
            restarted
                .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
                .unwrap()
                .analyze("192.0.2.1", &service())
                .len(),
            1
        );
    }
    #[test]
    fn changed_feed_replaces_old_detectors_without_mutating_task_snapshots() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        sync(&mirror, &Fixture::new(&feed()));
        let old = mirror
            .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
            .unwrap();
        let mut changed = feed();
        changed["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] =
            json!("2.4.58");
        sync(&mirror, &Fixture::new(&changed));
        assert_eq!(mirror.status().unwrap().phase, "ready");
        assert_eq!(old.analyze("192.0.2.1", &service()).len(), 1);
        assert!(
            mirror
                .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
                .unwrap()
                .analyze("192.0.2.1", &service())
                .is_empty()
        );
        assert_eq!(
            fs::read_dir(directory.0.join("nvd/2002")).unwrap().count(),
            2,
            "one generation plus the atomic pointer"
        );
    }
    #[test]
    fn checksum_failure_and_network_failure_preserve_last_successful_generation() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        sync(&mirror, &Fixture::new(&feed()));
        let pointer = directory.0.join("nvd/2002/current.json");
        let before = fs::read(&pointer).unwrap();
        let mut source = Fixture::new(&feed());
        let key = format!("{FEED_BASE}nvdcve-2.0-2002.meta");
        let mut meta = String::from_utf8(source.files[&key].clone()).unwrap();
        let i = meta.find("sha256:").unwrap() + 7;
        meta.replace_range(i..i + 64, &"a".repeat(64));
        source.files.insert(key, meta.into_bytes());
        sync(&mirror, &source);
        assert_eq!(mirror.status().unwrap().phase, "partial");
        assert!(mirror.status().unwrap().errors[0].contains("SHA-256 mismatch"));
        assert_eq!(fs::read(&pointer).unwrap(), before);
        assert_eq!(
            mirror
                .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
                .unwrap()
                .analyze("192.0.2.1", &service())
                .len(),
            1
        );
        source.files.clear();
        sync(&mirror, &source);
        assert_eq!(mirror.status().unwrap().phase, "partial");
        assert_eq!(fs::read(&pointer).unwrap(), before);
        assert!(mirror.status().unwrap().last_success.is_some());
    }
    #[test]
    fn damaged_index_is_rebuilt_instead_of_trusted_as_current() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        let source = Fixture::new(&feed());
        sync(&mirror, &source);
        let manifest: Manifest =
            serde_json::from_reader(File::open(directory.0.join("nvd/2002/current.json")).unwrap())
                .unwrap();
        fs::write(
            directory.0.join(format!(
                "nvd/2002/v{INDEX_SCHEMA}-{}/index.json",
                manifest.meta.sha256
            )),
            "[]",
        )
        .unwrap();
        source.requests.lock().unwrap().clear();
        let restarted = Mirror::new(&directory.0);
        sync(&restarted, &source);
        assert_eq!(source.requests.lock().unwrap().len(), 2);
        assert_eq!(restarted.status().unwrap().phase, "ready");
        assert_eq!(
            restarted
                .snapshot(vec![], BTreeSet::new(), BTreeMap::new())
                .unwrap()
                .analyze("192.0.2.1", &service())
                .len(),
            1
        );
    }
    #[test]
    fn malformed_metadata_and_incomplete_feeds_are_rejected() {
        assert!(FeedMeta::parse("sha256:../../anything").is_err());
        assert!(
            FeedMeta::parse(&format!(
                "size:1\ngzSize:1\nlastModifiedDate:today\nsha256:{}\nsize:1",
                "a".repeat(64)
            ))
            .is_err()
        );
        let mut bad = feed();
        bad["totalResults"] = json!(3);
        assert!(parse_feed(serde_json::to_vec(&bad).unwrap().as_slice(), &mut |_| {}).is_err());
        let mut duplicate = feed();
        duplicate["vulnerabilities"][1] = duplicate["vulnerabilities"][0].clone();
        assert!(
            parse_feed(
                serde_json::to_vec(&duplicate).unwrap().as_slice(),
                &mut |_| {}
            )
            .is_err()
        );
        assert!(years_through(2001).is_err());
        assert_eq!(years_through(2004).unwrap(), vec![2004, 2003, 2002]);
    }
    #[test]
    fn full_feed_is_not_limited_to_twenty_thousand_manual_import_ranges() {
        let mut root = feed();
        let example = root["vulnerabilities"][0].clone();
        let items = root["vulnerabilities"].as_array_mut().unwrap();
        items.clear();
        for i in 0..20_001 {
            let mut item = example.clone();
            item["cve"]["id"] = json!(format!("CVE-2026-{:05}", i + 1));
            items.push(item);
        }
        root["totalResults"] = json!(20_001);
        let bytes = serde_json::to_vec(&root).unwrap();
        let parsed = parse_feed(bytes.as_slice(), &mut |_| {}).unwrap();
        assert_eq!(parsed.source_cves, 20_001);
        assert_eq!(parsed.records.len(), 20_001);
        assert!(crate::vuln_intel::import_nvd(&bytes, &BTreeSet::new()).is_err());
    }
    #[test]
    fn update_single_flight_and_initial_scan_gate_are_explicit() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        assert!(mirror.scan_ready());
        assert!(mirror.begin(1).unwrap());
        assert!(!mirror.begin(1).unwrap());
        assert!(!mirror.scan_ready());
        {
            let mut runtime = mirror.runtime.lock().unwrap();
            runtime.status.phase = "downloading".into();
            runtime.status.catalog_complete = false;
        }
        assert!(
            mirror.scan_ready(),
            "remote downloads must not block native or web scans"
        );
        mirror.update(&[2002], &Fixture::new(&feed()));
        assert!(mirror.scan_ready());
        assert!(mirror.begin(1).unwrap());
        assert!(
            !mirror.scan_ready(),
            "loading validates the cached snapshot before running a scan"
        );
        mirror.update(&[2002], &Fixture::new(&feed()));
        assert!(mirror.scan_ready());
    }

    #[test]
    fn web_status_tracks_a_live_background_download_and_update_is_single_flight() {
        use std::sync::mpsc;
        struct GatedSource {
            source: Fixture,
            halfway: mpsc::Sender<()>,
            resume: mpsc::Receiver<()>,
        }
        impl FeedSource for GatedSource {
            fn download(
                &self,
                url: &str,
                path: &Path,
                max: u64,
                progress: &mut dyn FnMut(u64, u64),
            ) -> Result<(), String> {
                let mut gated = false;
                self.source.download(url, path, max, &mut |bytes, total| {
                    progress(bytes, total);
                    if url.ends_with(".gz") && !gated {
                        gated = true;
                        self.halfway.send(()).unwrap();
                        self.resume.recv_timeout(Duration::from_secs(10)).unwrap();
                    }
                })
            }
        }
        let directory = TestDirectory::new();
        let store = Arc::new(Mutex::new(crate::store::Store::open(&directory.0).unwrap()));
        let mirror = store.lock().unwrap().nvd_mirror.clone();
        let (halfway, half) = mpsc::channel();
        let (resume, resumable) = mpsc::channel();
        let handle = mirror
            .spawn_update(
                vec![2002],
                GatedSource {
                    source: Fixture::new(&feed()),
                    halfway,
                    resume: resumable,
                },
            )
            .unwrap()
            .unwrap();
        half.recv_timeout(Duration::from_secs(10)).unwrap();
        let status =
            crate::api::dispatch(&store, "GET", "/api/vulnerability-intel/nvd/status", b"{}")
                .unwrap();
        assert_eq!(status["phase"], "downloading");
        assert_eq!(status["running"], true);
        assert!(status["received_bytes"].as_u64().unwrap() > 0);
        assert!(
            status["received_bytes"].as_u64().unwrap() < status["expected_bytes"].as_u64().unwrap()
        );
        assert!(
            status["log"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["phase"] == "downloading")
        );
        let duplicate =
            crate::api::dispatch(&store, "POST", "/api/vulnerability-intel/nvd/update", b"{}")
                .unwrap();
        assert_eq!(duplicate["started"], false);
        assert!(
            crate::api::dispatch(
                &store,
                "POST",
                "/api/vulnerability-intel/nvd/update",
                br#"{"endpoint":"https://example.test"}"#
            )
            .is_err()
        );
        resume.send(()).unwrap();
        handle.join().unwrap();
        let state = crate::api::dispatch(&store, "GET", "/api/state", b"{}").unwrap();
        assert_eq!(
            state["vulnerability_intel_status"]["mirror"]["phase"],
            "ready"
        );
        assert_eq!(
            state["vulnerability_intel_status"]["mirror"]["source_cves"],
            2
        );
        assert!(state.get("vulnerability_intel").is_none());
    }

    #[test]
    fn current_mirror_retractions_override_stale_manual_rules() {
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        let mut current = feed();
        current["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] =
            json!("2.4.58");
        sync(&mirror, &Fixture::new(&current));
        let mut manual = crate::vuln_intel::records_for_cve(
            &feed()["vulnerabilities"][0]["cve"],
            &BTreeSet::new(),
        );
        let mut rejected = manual[0].clone();
        rejected.cve_id = "CVE-2002-0002".into();
        manual.push(rejected);
        assert!(
            mirror
                .snapshot(manual, BTreeSet::new(), BTreeMap::new())
                .unwrap()
                .analyze("192.0.2.1", &service())
                .is_empty()
        );
    }

    /// Bulk source archives are deliberately not vendored into the test suite.
    #[test]
    #[ignore = "Requires locally supplied official 2002 NVD .meta and .json.gz files; performs no network requests"]
    fn official_annual_feed_imports_all_source_records_and_reopens_verified_index() {
        struct Files {
            meta: PathBuf,
            gzip: PathBuf,
        }
        impl FeedSource for Files {
            fn download(
                &self,
                url: &str,
                path: &Path,
                max: u64,
                progress: &mut dyn FnMut(u64, u64),
            ) -> Result<(), String> {
                let from = if url == format!("{FEED_BASE}nvdcve-2.0-2002.meta") {
                    &self.meta
                } else if url == format!("{FEED_BASE}nvdcve-2.0-2002.json.gz") {
                    &self.gzip
                } else {
                    return Err("Unexpected official fixture URL".into());
                };
                let mut input = File::open(from)
                    .map_err(|e| format!("Open supplied feed: {e}"))?
                    .take(max + 1);
                let mut output = private_file(path)?;
                let bytes = io::copy(&mut input, &mut output)
                    .map_err(|e| format!("Copy supplied feed: {e}"))?;
                if bytes > max {
                    return Err("Supplied feed exceeds metadata size".into());
                }
                progress(bytes, max);
                Ok(())
            }
        }
        let files = Files {
            meta: std::env::var_os("CUMO_TEST_NVD_META")
                .expect("Set CUMO_TEST_NVD_META")
                .into(),
            gzip: std::env::var_os("CUMO_TEST_NVD_GZIP")
                .expect("Set CUMO_TEST_NVD_GZIP")
                .into(),
        };
        let directory = TestDirectory::new();
        let mirror = Mirror::new(&directory.0);
        assert!(mirror.begin(1).unwrap());
        mirror.update(&[2002], &files);
        let status = mirror.status().unwrap();
        assert_eq!(status.phase, "ready", "{:?}", status.errors);
        assert!(status.source_cves > 1 && status.indexed_cves > 0 && status.ranges > 0);
        let (manifest, reopened) = mirror.load_year(2002).unwrap().unwrap();
        assert_eq!(manifest.source_ids.len(), status.source_cves);
        assert_eq!(reopened.len(), status.ranges);
        assert!(
            manifest
                .source_ids
                .iter()
                .any(|id| id.starts_with("CVE-1999-")),
            "the 2002 bucket also retains earlier CVEs"
        );
        eprintln!(
            "Official annual feed validated: {} source CVEs, {} indexed CVEs, {} ranges; source SHA-256 {}",
            status.source_cves, status.indexed_cves, status.ranges, manifest.meta.sha256
        );
    }
}
