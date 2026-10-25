// SPDX-License-Identifier: AGPL-3.0-only
//! Client-observed timings of already scheduled complete HTTP diagnostics.
use crate::protocol_checks::ResultRow;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
#[derive(Default)]
struct Samples {
    label: String,
    count: u64,
    sum: u64,
    min: u64,
    max: u64,
    statuses: BTreeSet<u16>,
}
#[derive(Default)]
pub struct Timings {
    groups: BTreeMap<[u8; 32], Samples>,
    omitted: usize,
}
impl Timings {
    pub fn observe(&mut self, label: &str, scope: &str, status: u16, elapsed: Duration) {
        if label.len() > 512 || !(100..=599).contains(&status) || elapsed > Duration::from_secs(10)
        {
            self.omitted += 1;
            return;
        }
        // Keep query variants distinct without retaining their values or digests
        // in saved reports. The live request already owns this same scope.
        let mut key = label.as_bytes().to_vec();
        key.push(0);
        key.extend(scope.as_bytes());
        let key = crate::digest::sha256(&key);
        if !self.groups.contains_key(&key) && self.groups.len() == 16 {
            self.omitted += 1;
            return;
        }
        let samples = self.groups.entry(key).or_insert_with(|| Samples {
            label: label.into(),
            ..Default::default()
        });
        if samples.count == 64 {
            self.omitted += 1;
            return;
        }
        let micros = elapsed.as_micros() as u64;
        samples.min = if samples.count == 0 {
            micros
        } else {
            samples.min.min(micros)
        };
        samples.max = samples.max.max(micros);
        samples.sum += micros;
        samples.count += 1;
        samples.statuses.insert(status);
    }
    pub fn row(self) -> Option<ResultRow> {
        if self.groups.is_empty() {
            return None;
        }
        let summaries:Vec<_>=self.groups.into_values().map(|s|serde_json::json!({"request":s.label,"samples":s.count,"minimum_us":s.min,"maximum_us":s.max,"mean_us":s.sum/s.count,"http_statuses":s.statuses}).to_string()).collect();
        // JSON escaping may expand an otherwise bounded diagnostic label.
        let omitted = self.omitted + summaries.iter().filter(|s| s.len() > 512).count();
        let summaries: Vec<_> = summaries.into_iter().filter(|s| s.len() <= 512).collect();
        if summaries.is_empty() {
            return None;
        }
        Some(ResultRow{id:"native-http-request-timing".into(),title:"HTTP observed diagnostic request timings".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Complete request timing groups (microseconds; JSON)".into(),summaries),("Omitted samples or projections".into(),vec![omitted.to_string()])]),evidence:"Monotonic client-observed elapsed durations for already scheduled, complete pinned HTTP diagnostic requests; no extra request, crawl, repeat load or concurrency is introduced. Each sample includes connection setup, optional TLS, request/response transfer and local scheduling; it is not isolated server processing time, TTFB, throughput or a benchmark. At most sixteen scope/method groups and sixty-four samples per group. Query variants remain separate while query values and their digests are discarded from reports. Failed/incomplete requests are not latency samples; missing observations do not imply fast responses. HTTP errors remain labelled by their status codes".into(),..Default::default()})
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measured_timings_have_exact_counts_units_and_distinct_private_query_variants() {
        let mut timings = Timings::default();
        timings.observe(
            "GET /selected [query redacted]",
            "/selected?token=PRIVATE_A",
            200,
            Duration::from_micros(100),
        );
        timings.observe(
            "GET /selected [query redacted]",
            "/selected?token=PRIVATE_A",
            503,
            Duration::from_micros(300),
        );
        timings.observe(
            "GET /selected [query redacted]",
            "/selected?token=PRIVATE_B",
            200,
            Duration::from_micros(900),
        );
        let row = timings.row().unwrap();
        let values = &row.details["Complete request timing groups (microseconds; JSON)"];
        assert_eq!(values.len(), 2);
        let samples: Vec<serde_json::Value> = values
            .iter()
            .map(|v| serde_json::from_str(v).unwrap())
            .collect();
        let combined = samples.iter().find(|v| v["samples"] == 2).unwrap();
        assert_eq!(combined["mean_us"], 200);
        assert_eq!(combined["minimum_us"], 100);
        assert_eq!(combined["maximum_us"], 300);
        assert_eq!(combined["http_statuses"], serde_json::json!([200, 503]));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn unsupported_samples_and_group_limits_cannot_grow_saved_measurements() {
        assert!(Timings::default().row().is_none());
        let mut timings = Timings::default();
        timings.observe("bad", "bad", 0, Duration::ZERO);
        timings.observe("bad", "bad", 200, Duration::from_secs(11));
        for index in 0..17 {
            timings.observe(
                &format!("GET /{index}"),
                &format!("/{index}"),
                200,
                Duration::from_micros(5),
            );
        }
        let row = timings.row().unwrap();
        assert_eq!(
            row.details["Complete request timing groups (microseconds; JSON)"].len(),
            16
        );
        assert_eq!(row.details["Omitted samples or projections"], ["3"]);
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
