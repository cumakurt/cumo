// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in out-of-band SQL probe shapes, a loopback HTTP collector and nonce correlation.
//!
//! # Safety envelope
//!
//! * OOB is opt-in. [`OobConfig::default`] is disabled and produces no payloads at all.
//! * Loopback-only is the default. The callback origin must then be an IP literal in
//!   `127.0.0.0/8` or `::1`; host names are never resolved by this module and are rejected.
//! * With an empty loopback origin the module starts a process-wide collector lazily on
//!   `127.0.0.1:0` and uses its resolved address as the callback origin. An explicit loopback
//!   origin is assumed to be managed by the operator; it is validated but not bound here.
//! * An external origin is accepted only when `loopback_only` is explicitly `false` **and** the
//!   operator supplied an origin. Even then, the only value that leaves the target is the
//!   per-probe marker (derived from the run nonce); no response data, file contents or query
//!   results are transmitted. See [`EXTERNAL_CALLBACK_NOTE`].
//! * Only expression-form callback payloads are marked supported. No payload may contain a
//!   statement separator, DML/DDL, command execution or data-extraction tokens, and no stacked
//!   statement is ever emitted.
//! * Confirmation requires the exact per-probe marker on a loopback callback before the
//!   deadline. Absent or unrelated callbacks are [`OobOutcome::Inconclusive`]; this module never
//!   produces a negative verdict from the absence of an OOB callback.
//!
//! # Dialect matrix
//!
//! * Oracle is supported in expression position through
//!   `UTL_HTTP.REQUEST('http://<loopback>/<marker>') IS NOT NULL` when the callback origin is a
//!   loopback HTTP address. It requires `EXECUTE` on `UTL_HTTP` and a network ACL that permits
//!   the callback; a denied or failing call is inconclusive, never negative.
//! * MySQL `LOAD_FILE` UNC is only supported for an explicit operator-managed origin. The
//!   built-in collector is HTTP-only, so it has no DNS/SMB listener and the MySQL shape stays
//!   unsupported there.
//! * PostgreSQL, MSSQL, SQLite, H2 and Generic require an extension, a procedure or a stacked
//!   statement and remain reason-coded unsupported.
//!
//! # Collector
//!
//! The collector accepts bounded HTTP GET requests, parses only the request line, records
//! `{received_at, origin, path_or_host, marker}` for paths containing a marker-shaped token and
//! never stores bodies or query strings. The record log is capped at
//! [`MAX_CALLBACK_RECORDS`]. The listener thread runs detached until process exit.

use super::sql_diff::Dialect;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Marker digest bytes retained in the per-probe marker (hex characters).
const PROBE_HEX_LEN: usize = 16;
/// Maximum callback records examined per evaluation. Later records are ignored.
pub const MAX_CALLBACK_RECORDS: usize = 256;
/// Maximum accepted callback origin field length.
pub const MAX_CALLBACK_ORIGIN_BYTES: usize = 255;
/// Maximum accepted callback `path_or_host` field length.
pub const MAX_CALLBACK_HOST_BYTES: usize = 512;
/// Maximum accepted callback marker field length.
/// Retained for the pure correlation API that tests and future collectors consume.
#[allow(dead_code)]
pub const MAX_CALLBACK_MARKER_BYTES: usize = 64;
/// Maximum bytes read from one collector connection before the request line must terminate.
pub const MAX_COLLECTOR_REQUEST_BYTES: usize = 2048;
/// Maximum live OOB probes sent by the engine in one verification phase.
pub const MAX_LIVE_PROBES: usize = 4;
/// Maximum bounded OOB rows retained in a report.
pub const MAX_REPORT_ROWS: usize = MAX_LIVE_PROBES;
/// Maximum accepted report evidence length.
pub const MAX_EVIDENCE_BYTES: usize = 320;
/// How long the engine polls the collector for one probe's marker.
pub const CALLBACK_DEADLINE: Duration = Duration::from_secs(2);

const MARKER_PREFIX: &str = "cumo-sqlo-";
const COLLECTOR_BIND_ADDRESS: &str = "127.0.0.1:0";
const COLLECTOR_READ_TIMEOUT: Duration = Duration::from_millis(500);

/// Operator-facing note attached to evidence when an external origin is configured.
#[allow(dead_code)]
pub const EXTERNAL_CALLBACK_NOTE: &str =
    "external OOB origin sends only the nonce-derived per-probe marker; no data is transmitted";

/// Oracle privilege and network-ACL requirement. A denied call proves nothing.
pub const ORACLE_PRIVILEGE_NOTE: &str = "Oracle UTL_HTTP requires EXECUTE on UTL_HTTP and a network ACL permitting the callback origin; a denied or failing call is inconclusive";

const CONFIRMED_EVIDENCE: &str =
    "exact per-probe marker received on a loopback callback before the deadline";
const INCONCLUSIVE_EVIDENCE: &str = "no matching loopback callback before the deadline; absence is inconclusive, not evidence of absence";

/// One recorded collector callback. Timestamps are absolute so callers can filter a live log.
#[derive(Clone, Debug)]
struct CollectedCallback {
    observed_at: Instant,
    origin: String,
    path_or_host: String,
    marker: String,
}

struct CollectorState {
    /// Collector start, used to express `received_at` for [`markers_since`].
    #[allow(dead_code)]
    started_at: Instant,
    records: VecDeque<CollectedCallback>,
}

struct Collector {
    address: SocketAddr,
    state: Arc<Mutex<CollectorState>>,
}

static COLLECTOR: OnceLock<Option<Collector>> = OnceLock::new();

/// Serializes tests that share the process-wide collector log. Engine OOB tests use it too.
#[cfg(test)]
pub(crate) static OOB_TEST_LOCK: Mutex<()> = Mutex::new(());

fn collector() -> Option<&'static Collector> {
    COLLECTOR.get_or_init(|| Collector::start().ok()).as_ref()
}

/// Address of the lazily started process-wide loopback collector.
///
/// Returns `None` only when the loopback bind or listener thread could not be created. The
/// listener is created once per process and accepts requests until process exit.
pub fn builtin_origin() -> Option<SocketAddr> {
    collector().map(|collector| collector.address)
}

impl Collector {
    fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind(COLLECTOR_BIND_ADDRESS)?;
        let address = listener.local_addr()?;
        let state = Arc::new(Mutex::new(CollectorState {
            started_at: Instant::now(),
            records: VecDeque::new(),
        }));
        let shared = Arc::clone(&state);
        std::thread::Builder::new()
            .name("cumo-oob-collector".into())
            .spawn(move || accept_loop(listener, shared))?;
        Ok(Self { address, state })
    }
}

fn accept_loop(listener: TcpListener, state: Arc<Mutex<CollectorState>>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            break;
        };
        handle_connection(stream, &state);
    }
}

fn handle_connection(mut stream: TcpStream, state: &Mutex<CollectorState>) {
    let _ = stream.set_read_timeout(Some(COLLECTOR_READ_TIMEOUT));
    let Some(request_line) = read_request_line(&mut stream) else {
        respond(&mut stream, 400, "Bad Request");
        return;
    };
    let Some((path, marker)) = request_marker(&request_line) else {
        respond(&mut stream, 204, "No Content");
        return;
    };
    let origin = stream
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_default();
    if !origin.is_empty() {
        let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
        if guard.records.len() >= MAX_CALLBACK_RECORDS {
            guard.records.pop_front();
        }
        guard.records.push_back(CollectedCallback {
            observed_at: Instant::now(),
            origin,
            path_or_host: path,
            marker,
        });
    }
    respond(&mut stream, 204, "No Content");
}

fn read_request_line(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        if buffer.len() + read > MAX_COLLECTOR_REQUEST_BYTES {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(2).position(|window| window == b"\r\n") {
            return String::from_utf8(buffer[..end].to_vec()).ok();
        }
    }
}

/// Parse only the request line. Only `GET` with an origin-form path is accepted, and only a
/// bounded path containing one marker-shaped token is recorded. Query strings are never stored.
fn request_marker(request_line: &str) -> Option<(String, String)> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if !method.eq_ignore_ascii_case("GET") || !target.starts_with('/') {
        return None;
    }
    let path = target.split('?').next().unwrap_or(target);
    if path.is_empty()
        || path.len() > MAX_CALLBACK_HOST_BYTES
        || !path.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    let marker = extract_marker(path)?;
    Some((path.to_string(), marker))
}

fn extract_marker(path: &str) -> Option<String> {
    let start = path.find(MARKER_PREFIX)?;
    let rest = &path[start + MARKER_PREFIX.len()..];
    let hex = rest
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect::<String>();
    if hex.len() < PROBE_HEX_LEN
        || rest
            .as_bytes()
            .get(PROBE_HEX_LEN)
            .is_some_and(u8::is_ascii_hexdigit)
    {
        return None;
    }
    Some(format!("{MARKER_PREFIX}{}", &hex[..PROBE_HEX_LEN]))
}

fn respond(stream: &mut TcpStream, status: u16, reason: &str) {
    let response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// Bounded callbacks observed strictly after `since`, oldest first.
///
/// Retained as the inspection/drain API for tests and future collectors; the live engine
/// correlates directly through [`correlate_since`].
#[allow(dead_code)]
pub fn markers_since(since: Instant) -> Vec<CallbackRecord> {
    let Some(collector) = collector() else {
        return Vec::new();
    };
    let guard = collector
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    guard
        .records
        .iter()
        .filter(|record| record.observed_at > since)
        .take(MAX_CALLBACK_RECORDS)
        .map(|record| CallbackRecord {
            received_at: record
                .observed_at
                .saturating_duration_since(guard.started_at),
            origin: record.origin.clone(),
            path_or_host: record.path_or_host.clone(),
            marker: record.marker.clone(),
        })
        .collect()
}

/// Correlate a probe against the live collector log.
///
/// A callback confirms only when it arrived after `since`, no later than `deadline` after
/// `since`, carries the exact probe marker and has a valid loopback origin. Anything else is
/// [`OobOutcome::Inconclusive`].
pub fn correlate_since(probe: &OobProbe, since: Instant, deadline: Duration) -> OobOutcome {
    if !probe.supported || probe.marker.is_empty() {
        return OobOutcome::Inconclusive;
    }
    let Some(collector) = collector() else {
        return OobOutcome::Inconclusive;
    };
    let guard = collector
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let confirmed = guard
        .records
        .iter()
        .take(MAX_CALLBACK_RECORDS)
        .any(|record| {
            record.observed_at > since
                && record.observed_at.saturating_duration_since(since) <= deadline
                && record.marker == probe.marker
                && origin_is_loopback(&record.origin)
                && bounded_field(&record.origin, MAX_CALLBACK_ORIGIN_BYTES)
                && bounded_field(&record.path_or_host, MAX_CALLBACK_HOST_BYTES)
        });
    if confirmed {
        OobOutcome::Confirmed
    } else {
        OobOutcome::Inconclusive
    }
}

/// Explicit opt-in configuration for out-of-band callbacks.
///
/// The default is disabled and loopback-only. Validation is only enforced while the config is
/// enabled, so a disabled default with an empty origin is always valid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OobConfig {
    /// Master switch. When false, [`probes`] returns an empty plan.
    #[serde(default)]
    pub enabled: bool,
    /// Callback origin as `host[:port]`, a bracketed IPv6 literal, or `http(s)://host[:port]`.
    /// A path is permitted; a query string, fragment and user information are not.
    #[serde(default)]
    pub callback_origin: String,
    /// Refuse any origin that is not a loopback IP literal. Defaults to true.
    #[serde(default = "default_loopback_only")]
    pub loopback_only: bool,
}

fn default_loopback_only() -> bool {
    true
}

impl Default for OobConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            callback_origin: String::new(),
            loopback_only: true,
        }
    }
}

impl OobConfig {
    /// Validate the configuration. A disabled config is always valid.
    pub fn validate(&self) -> Result<(), OobConfigError> {
        if !self.enabled {
            return Ok(());
        }
        self.resolved_origin().map(|_| ())
    }

    /// Resolve the configured origin, or the built-in collector when the origin is empty and
    /// loopback-only is in effect.
    fn resolved_origin(&self) -> Result<ResolvedOrigin, OobConfigError> {
        if self.callback_origin.trim().is_empty() {
            if !self.loopback_only {
                return Err(OobConfigError::MissingCallbackOrigin);
            }
            let address = builtin_origin().ok_or(OobConfigError::CollectorUnavailable)?;
            return Ok(ResolvedOrigin::builtin(address));
        }
        let origin = parse_origin(&self.callback_origin)?;
        if self.loopback_only {
            if origin.ip.is_none() {
                return Err(OobConfigError::HostNotLiteral);
            }
            if !origin.is_loopback() {
                return Err(OobConfigError::NonLoopbackOrigin);
            }
        }
        Ok(origin.into_resolved())
    }
}

/// Actionable configuration error. Messages never contain secrets or request data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OobConfigError {
    /// OOB is enabled but no origin was supplied.
    MissingCallbackOrigin,
    /// The origin is syntactically invalid; the static reason is safe to display.
    InvalidCallbackOrigin(&'static str),
    /// Only `http` and `https` schemes are accepted.
    UnsupportedScheme,
    /// A query string or fragment was supplied.
    OriginQueryOrFragment,
    /// User information (`user@`) was supplied.
    OriginUserInfo,
    /// Loopback-only is enabled but the origin is not loopback.
    NonLoopbackOrigin,
    /// Loopback-only requires an IP literal; host names are not resolved here.
    HostNotLiteral,
    /// The lazy loopback collector could not bind or start.
    CollectorUnavailable,
}

impl fmt::Display for OobConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCallbackOrigin => formatter.write_str(
                "OOB is enabled but no callback origin is configured; supply a loopback origin \
                 such as 127.0.0.1:8080",
            ),
            Self::InvalidCallbackOrigin(reason) => {
                write!(formatter, "invalid OOB callback origin: {reason}")
            }
            Self::UnsupportedScheme => {
                formatter.write_str("OOB callback origin scheme must be http or https")
            }
            Self::OriginQueryOrFragment => {
                formatter.write_str("OOB callback origin must not contain a query or fragment")
            }
            Self::OriginUserInfo => {
                formatter.write_str("OOB callback origin must not contain user information")
            }
            Self::NonLoopbackOrigin => formatter.write_str(
                "OOB loopback_only is enabled but the callback origin is not loopback; use \
                 127.0.0.0/8 or ::1, or set loopback_only=false explicitly to allow an external \
                 callback origin",
            ),
            Self::HostNotLiteral => formatter.write_str(
                "OOB loopback_only requires a loopback IP literal (127.0.0.0/8 or ::1); host \
                 names are not resolved by this module, so use a literal or set \
                 loopback_only=false explicitly",
            ),
            Self::CollectorUnavailable => formatter.write_str(
                "OOB is enabled with an empty callback origin but the built-in loopback HTTP \
                 collector could not start; supply an explicit loopback origin or free \
                 127.0.0.1 for an ephemeral bind",
            ),
        }
    }
}

impl Error for OobConfigError {}

/// Why a dialect has no expression-form OOB probe in this phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OobUnsupported {
    /// PostgreSQL needs an extension (for example `dblink`) or a stacked `COPY ... PROGRAM`.
    PostgresExtensionOrStacked,
    /// MSSQL `xp_dirtree` needs a procedure or a stacked statement.
    MssqlProcedure,
    /// Oracle `UTL_HTTP` needs a loopback HTTP callback origin in this phase.
    OracleLoopbackHttpRequired,
    /// The built-in collector has no DNS/SMB listener for the MySQL UNC shape.
    MysqlDnsListenerUnavailable,
    /// The dialect exposes no expression-form callback primitive.
    NoExpressionPrimitive,
    /// The configured callback host is IPv6 and cannot be encoded as a DNS name.
    Ipv6CallbackHost,
}

impl OobUnsupported {
    /// Bounded, non-sensitive explanation suitable for evidence limitations.
    pub fn reason(self) -> &'static str {
        match self {
            Self::PostgresExtensionOrStacked => {
                "PostgreSQL OOB requires an extension such as dblink or a stacked COPY ... \
                 PROGRAM statement; not sent in this phase"
            }
            Self::MssqlProcedure => {
                "MSSQL xp_dirtree requires a stored procedure or a stacked statement; not sent \
                 in this phase"
            }
            Self::OracleLoopbackHttpRequired => {
                "Oracle UTL_HTTP is only emitted for a loopback HTTP callback origin in this \
                 phase; a non-loopback or non-HTTP origin is not used"
            }
            Self::MysqlDnsListenerUnavailable => {
                "the built-in OOB collector is HTTP-only and provides no DNS/SMB listener, so \
                 the MySQL LOAD_FILE UNC shape is not sent; configure an explicit operator-managed \
                 origin for the MySQL DNS shape"
            }
            Self::NoExpressionPrimitive => {
                "this dialect has no expression-form OOB callback primitive; not sent in this \
                 phase"
            }
            Self::Ipv6CallbackHost => {
                "the callback origin is an IPv6 literal that cannot be encoded as a DNS name; \
                 use an IPv4 loopback origin for the MySQL DNS shape"
            }
        }
    }
}

impl fmt::Display for OobUnsupported {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

/// One OOB probe shape. Unsupported entries carry an empty payload and a bounded reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OobProbe {
    pub dialect: Dialect,
    /// Deterministic per run/index marker; the only value the target may send back.
    pub marker: String,
    /// Expression-form payload, or empty when unsupported.
    pub payload: String,
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Bounded callback record supplied by the loopback collector.
///
/// There is deliberately no body field: the collector must never store request bodies. Only
/// the arrival time, callback origin, host/path label and marker are retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallbackRecord {
    /// Time between probe dispatch and callback arrival.
    pub received_at: Duration,
    /// Callback origin as seen by the collector, for example `127.0.0.1:8080`.
    pub origin: String,
    /// DNS name or HTTP path observed for the callback. Informational only.
    pub path_or_host: String,
    /// Exact marker observed in the callback.
    pub marker: String,
}

/// Correlation outcome. There is no negative variant: an absent callback is inconclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OobOutcome {
    /// The exact per-probe marker arrived on a loopback callback before the deadline.
    Confirmed,
    /// No matching loopback callback arrived; this is not evidence of absence.
    Inconclusive,
}

/// Per-probe correlation result returned by [`collect`].
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OobCorrelation {
    pub marker: String,
    pub outcome: OobOutcome,
}

/// Confidence attached to a report row. Only an exact loopback callback is `Confirmed`; every
/// other situation is `Inconclusive`, never a negative verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OobConfidence {
    Confirmed,
    Inconclusive,
}

/// Bounded report row. It retains no payload, request body or query string; the marker itself is
/// reduced to a digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OobRow {
    pub location: String,
    pub name: String,
    /// Digest of the per-probe marker; the raw marker is never retained.
    pub marker_hash: String,
    pub outcome: OobOutcome,
    pub confidence: OobConfidence,
    /// Bounded static explanation, including the Oracle privilege requirement.
    pub evidence: String,
    /// Bounded exchange of the sent probe request, when one completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl OobRow {
    pub fn new(location: &str, name: &str, marker: &str, outcome: OobOutcome) -> Self {
        let confirmed = outcome == OobOutcome::Confirmed;
        let evidence = match outcome {
            OobOutcome::Confirmed => CONFIRMED_EVIDENCE,
            OobOutcome::Inconclusive => INCONCLUSIVE_EVIDENCE,
        };
        Self {
            location: location.to_string(),
            name: name.to_string(),
            marker_hash: crate::operations::hash(marker.as_bytes()),
            outcome,
            confidence: if confirmed {
                OobConfidence::Confirmed
            } else {
                OobConfidence::Inconclusive
            },
            evidence: format!("{evidence}; {ORACLE_PRIVILEGE_NOTE}"),
            http_exchange: None,
        }
    }

    /// Bounds checked by report validation. Scope and name grammar are checked separately.
    pub fn is_valid(&self) -> bool {
        !self.location.is_empty()
            && self.location.len() <= MAX_CALLBACK_HOST_BYTES
            && self.location.is_ascii()
            && !self.location.contains('?')
            && !self.name.is_empty()
            && self.name.len() <= 128
            && self.name.is_ascii()
            && self.marker_hash.len() == 64
            && self
                .marker_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && !self.evidence.is_empty()
            && self.evidence.len() <= MAX_EVIDENCE_BYTES
            && self.evidence.is_ascii()
            && (self.outcome == OobOutcome::Confirmed)
                == (self.confidence == OobConfidence::Confirmed)
            && self
                .http_exchange
                .as_ref()
                .is_none_or(|exchange| exchange.validate().is_ok())
    }
}

/// Substrings that must never appear in an emitted OOB payload. Lowercase comparison.
/// Kept for the payload-inertness contract exercised by tests.
#[allow(dead_code)]
const FORBIDDEN_PAYLOAD_FRAGMENTS: &[&str] = &[
    ";",
    "select ",
    "insert ",
    "update ",
    "delete ",
    "drop ",
    "alter ",
    "create ",
    "truncate ",
    "union ",
    "exec ",
    "execute ",
    "xp_cmdshell",
    "waitfor",
    "benchmark(",
    "sleep(",
    "information_schema",
    "into outfile",
    "into dumpfile",
    "load data",
    "@@",
    "version(",
    "user(",
    "database(",
    "char(",
    "ascii(",
    "substring(",
    "substr(",
    "mid(",
    "hex(",
    "sha1(",
    "md5(",
];

/// Returns true when a payload is inert by this module's rules (empty payloads are inert).
#[allow(dead_code)]
pub fn payload_is_inert(payload: &str) -> bool {
    if payload.is_empty() {
        return true;
    }
    if payload.chars().any(char::is_control) {
        return false;
    }
    let lowered = payload.to_ascii_lowercase();
    !FORBIDDEN_PAYLOAD_FRAGMENTS
        .iter()
        .any(|fragment| lowered.contains(fragment))
}

/// Build the OOB probe plan for one dialect.
///
/// A disabled config returns an empty vector. An enabled config validates its origin first so a
/// bad loopback configuration fails before any probe could be sent. Unsupported dialects return
/// one reason-coded entry with an empty payload.
pub fn probes(
    config: &OobConfig,
    dialect: Dialect,
    nonce: &str,
    index: usize,
) -> Result<Vec<OobProbe>, OobConfigError> {
    if !config.enabled {
        return Ok(Vec::new());
    }
    let origin = config.resolved_origin()?;
    let marker = marker_for(nonce, dialect, index);
    let probe = match dialect {
        Dialect::Mysql => match origin.dns_name.as_deref() {
            // The built-in collector is HTTP-only; only an explicit operator-managed origin can
            // receive a DNS/SMB lookup from the MySQL UNC shape.
            Some(_) if origin.builtin => {
                unsupported(dialect, marker, OobUnsupported::MysqlDnsListenerUnavailable)
            }
            Some(host) => OobProbe {
                dialect,
                payload: mysql_dns_payload(&marker, host),
                marker,
                supported: true,
                reason: None,
            },
            None => unsupported(dialect, marker, OobUnsupported::Ipv6CallbackHost),
        },
        Dialect::Postgresql => {
            unsupported(dialect, marker, OobUnsupported::PostgresExtensionOrStacked)
        }
        Dialect::Mssql => unsupported(dialect, marker, OobUnsupported::MssqlProcedure),
        Dialect::Oracle => {
            if origin.is_loopback() && origin.scheme_http {
                OobProbe {
                    dialect,
                    payload: oracle_http_payload(&marker, &origin),
                    marker,
                    supported: true,
                    reason: None,
                }
            } else {
                unsupported(dialect, marker, OobUnsupported::OracleLoopbackHttpRequired)
            }
        }
        Dialect::Sqlite | Dialect::H2 | Dialect::Generic => {
            unsupported(dialect, marker, OobUnsupported::NoExpressionPrimitive)
        }
    };
    Ok(vec![probe])
}

fn unsupported(dialect: Dialect, marker: String, reason: OobUnsupported) -> OobProbe {
    OobProbe {
        dialect,
        marker,
        payload: String::new(),
        supported: false,
        reason: Some(reason.reason().to_string()),
    }
}

/// MySQL UNC DNS lookup inside an inert boolean expression.
///
/// The SQL text contains `'\\\\'` and `'\\a'`. MySQL string-literal unescaping turns those into
/// the UNC path `\\\\<marker>.<host>\\a` as the server sees it. `LOAD_FILE` returns NULL when the
/// share cannot be opened, so `AND ... IS NULL` stays a tautology and the query result is not
/// changed. This assumes the default backslash-escape mode.
fn mysql_dns_payload(marker: &str, host: &str) -> String {
    format!(r" and load_file(concat('\\\\', '{marker}.{host}', '\\a')) is null")
}

/// Oracle `UTL_HTTP.REQUEST` callback inside an inert boolean expression.
///
/// The callback URL carries only the per-probe marker. No statement separator or stacked call is
/// emitted. A denied or failing `UTL_HTTP` call returns an error or NULL, so the expression stays
/// inert and the absence of a callback is inconclusive.
fn oracle_http_payload(marker: &str, origin: &ResolvedOrigin) -> String {
    format!(
        " and utl_http.request('http://{}/{marker}') is not null",
        origin.authority()
    )
}

fn marker_for(nonce: &str, dialect: Dialect, index: usize) -> String {
    let digest = crate::operations::hash(
        format!("{nonce}|{index}|sqlo|{}", dialect_label(dialect)).as_bytes(),
    );
    format!("cumo-sqlo-{}", &digest[..PROBE_HEX_LEN])
}

fn dialect_label(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Mysql => "mysql",
        Dialect::Postgresql => "postgresql",
        Dialect::Mssql => "mssql",
        Dialect::Oracle => "oracle",
        Dialect::Sqlite => "sqlite",
        Dialect::H2 => "h2",
        Dialect::Generic => "generic",
    }
}

/// Validate one callback record's bounded fields. Oversized, empty or non-printable fields are
/// rejected before any correlation decision.
#[allow(dead_code)]
pub fn callback_record_is_valid(record: &CallbackRecord) -> bool {
    bounded_field(&record.origin, MAX_CALLBACK_ORIGIN_BYTES)
        && bounded_field(&record.path_or_host, MAX_CALLBACK_HOST_BYTES)
        && bounded_field(&record.marker, MAX_CALLBACK_MARKER_BYTES)
}

fn bounded_field(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// True when an origin string denotes a loopback IP literal. Host names never count as loopback
/// because this module does not resolve them.
pub fn origin_is_loopback(origin: &str) -> bool {
    parse_origin(origin).is_ok_and(|parsed| parsed.is_loopback())
}

/// Correlate one probe against the bounded callback list.
///
/// Confirmation requires all of: a supported probe with a non-empty marker, a callback whose
/// marker is exactly equal, a valid bounded record, arrival at or before `deadline`, and a
/// loopback callback origin. Duplicate and unrelated records are ignored; a single match is
/// enough because callbacks are asynchronous. Absence yields [`OobOutcome::Inconclusive`].
#[allow(dead_code)]
pub fn correlate(probe: &OobProbe, callbacks: &[CallbackRecord], deadline: Duration) -> OobOutcome {
    if !probe.supported || probe.marker.is_empty() {
        return OobOutcome::Inconclusive;
    }
    let confirmed = callbacks.iter().take(MAX_CALLBACK_RECORDS).any(|record| {
        record.marker == probe.marker
            && callback_record_is_valid(record)
            && record.received_at <= deadline
            && origin_is_loopback(&record.origin)
    });
    if confirmed {
        OobOutcome::Confirmed
    } else {
        OobOutcome::Inconclusive
    }
}

/// Collect correlator for a whole probe plan. The callback log is bounded by
/// [`MAX_CALLBACK_RECORDS`] and is never extended by this function.
#[allow(dead_code)]
pub fn collect(
    probes: &[OobProbe],
    callbacks: &[CallbackRecord],
    deadline: Duration,
) -> Vec<OobCorrelation> {
    probes
        .iter()
        .map(|probe| OobCorrelation {
            marker: probe.marker.clone(),
            outcome: correlate(probe, callbacks, deadline),
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedOrigin {
    host: String,
    port: Option<u16>,
    ip: Option<IpAddr>,
    /// Host usable inside a DNS name. `None` for IPv6 literals.
    dns_name: Option<String>,
    /// True for `http` (the default when no scheme is supplied); false for `https`.
    scheme_http: bool,
}

impl ParsedOrigin {
    fn is_loopback(&self) -> bool {
        self.ip.is_some_and(|ip| ip.is_loopback())
    }

    fn into_resolved(self) -> ResolvedOrigin {
        let port = self.port.unwrap_or(if self.scheme_http { 80 } else { 443 });
        ResolvedOrigin {
            host: self.host,
            port,
            ip: self.ip,
            dns_name: self.dns_name,
            scheme_http: self.scheme_http,
            builtin: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedOrigin {
    host: String,
    port: u16,
    ip: Option<IpAddr>,
    dns_name: Option<String>,
    scheme_http: bool,
    /// True when this origin belongs to the process-wide built-in collector.
    builtin: bool,
}

impl ResolvedOrigin {
    fn builtin(address: SocketAddr) -> Self {
        let ip = address.ip();
        let dns_name = match ip {
            IpAddr::V4(address) => Some(address.to_string()),
            IpAddr::V6(_) => None,
        };
        Self {
            host: ip.to_string(),
            port: address.port(),
            ip: Some(ip),
            dns_name,
            scheme_http: true,
            builtin: true,
        }
    }

    fn is_loopback(&self) -> bool {
        self.ip.is_some_and(|ip| ip.is_loopback())
    }

    /// Authority for an `http://` URL, bracketing IPv6 literals.
    fn authority(&self) -> String {
        match self.ip {
            Some(IpAddr::V6(_)) => format!("[{}]:{}", self.host, self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

fn parse_origin(origin: &str) -> Result<ParsedOrigin, OobConfigError> {
    let origin = origin.trim();
    if origin.is_empty() {
        return Err(OobConfigError::MissingCallbackOrigin);
    }
    let (scheme_http, after_scheme) = if let Some((scheme, rest)) = origin.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(OobConfigError::UnsupportedScheme);
        }
        (scheme.eq_ignore_ascii_case("http"), rest)
    } else {
        (true, origin)
    };
    if after_scheme.contains('?') || after_scheme.contains('#') {
        return Err(OobConfigError::OriginQueryOrFragment);
    }
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(OobConfigError::InvalidCallbackOrigin(
            "callback origin has no host",
        ));
    }
    if authority.contains('@') {
        return Err(OobConfigError::OriginUserInfo);
    }
    if authority.len() > MAX_CALLBACK_ORIGIN_BYTES {
        return Err(OobConfigError::InvalidCallbackOrigin(
            "callback origin is too long",
        ));
    }
    if !authority.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(OobConfigError::InvalidCallbackOrigin(
            "callback origin contains invalid characters",
        ));
    }
    let (host, port) = split_authority(authority)?;
    if host.is_empty() {
        return Err(OobConfigError::InvalidCallbackOrigin(
            "callback origin has an empty host",
        ));
    }
    let ip = host.parse::<IpAddr>().ok();
    if ip.is_none() && !valid_host_name(&host) {
        return Err(OobConfigError::InvalidCallbackOrigin(
            "host must be an IP literal or a valid DNS host name",
        ));
    }
    let dns_name = match ip {
        Some(IpAddr::V4(address)) => Some(address.to_string()),
        Some(IpAddr::V6(_)) => None,
        None => Some(host.to_ascii_lowercase()),
    };
    Ok(ParsedOrigin {
        host,
        port,
        ip,
        dns_name,
        scheme_http,
    })
}

fn split_authority(authority: &str) -> Result<(String, Option<u16>), OobConfigError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, remainder) =
            rest.split_once(']')
                .ok_or(OobConfigError::InvalidCallbackOrigin(
                    "unterminated IPv6 literal",
                ))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OobConfigError::InvalidCallbackOrigin(
                "bracketed host is not a valid IPv6 literal",
            ));
        }
        let port = if remainder.is_empty() {
            None
        } else {
            let port_text =
                remainder
                    .strip_prefix(':')
                    .ok_or(OobConfigError::InvalidCallbackOrigin(
                        "unexpected text after IPv6 literal",
                    ))?;
            Some(parse_port(port_text)?)
        };
        Ok((host.to_string(), port))
    } else if authority.matches(':').count() > 1 {
        // A bare IPv6 literal has no port; a port would require brackets.
        if authority.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OobConfigError::InvalidCallbackOrigin(
                "host is not a valid IPv6 literal",
            ));
        }
        Ok((authority.to_string(), None))
    } else if let Some((host, port_text)) = authority.rsplit_once(':') {
        Ok((host.to_string(), Some(parse_port(port_text)?)))
    } else {
        Ok((authority.to_string(), None))
    }
}

fn parse_port(port_text: &str) -> Result<u16, OobConfigError> {
    let port = port_text.parse::<u16>().map_err(|_| {
        OobConfigError::InvalidCallbackOrigin("port must be a number between 1 and 65535")
    })?;
    if port == 0 {
        return Err(OobConfigError::InvalidCallbackOrigin(
            "port must be a number between 1 and 65535",
        ));
    }
    Ok(port)
}

fn valid_host_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        OOB_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn builtin_config() -> OobConfig {
        OobConfig {
            enabled: true,
            callback_origin: String::new(),
            loopback_only: true,
        }
    }

    fn collector_get(origin: SocketAddr, target: &str) {
        let mut stream = TcpStream::connect(origin).expect("collector connect");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: collector\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(request.as_bytes());
        let mut buffer = [0u8; 128];
        let _ = stream.read(&mut buffer);
    }

    fn unique_marker(seed: u64) -> String {
        format!("cumo-sqlo-{seed:016x}")
    }

    fn wait_for(mut predicate: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if predicate() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn loopback_config() -> OobConfig {
        OobConfig {
            enabled: true,
            callback_origin: "127.0.0.1:8080".to_string(),
            loopback_only: true,
        }
    }

    fn mysql_probe() -> OobProbe {
        let mut plan = probes(&loopback_config(), Dialect::Mysql, "run-nonce", 0).unwrap();
        assert_eq!(plan.len(), 1);
        plan.remove(0)
    }

    fn record(marker: &str, received_ms: u64) -> CallbackRecord {
        CallbackRecord {
            received_at: Duration::from_millis(received_ms),
            origin: "127.0.0.1:8080".to_string(),
            path_or_host: format!("{marker}.127.0.0.1"),
            marker: marker.to_string(),
        }
    }

    const DIALECTS: [Dialect; 7] = [
        Dialect::Mysql,
        Dialect::Postgresql,
        Dialect::Mssql,
        Dialect::Oracle,
        Dialect::Sqlite,
        Dialect::H2,
        Dialect::Generic,
    ];

    #[test]
    fn disabled_config_emits_no_probes() {
        let config = OobConfig::default();
        assert!(!config.enabled);
        assert!(config.loopback_only);
        assert!(config.validate().is_ok());
        for dialect in DIALECTS {
            assert!(probes(&config, dialect, "nonce", 0).unwrap().is_empty());
        }
        // A disabled config does not validate its origin.
        let disabled = OobConfig {
            enabled: false,
            callback_origin: "not a valid origin".to_string(),
            loopback_only: true,
        };
        assert!(disabled.validate().is_ok());
        assert!(
            probes(&disabled, Dialect::Mysql, "nonce", 0)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn loopback_only_rejects_non_loopback_origins() {
        for origin in [
            "203.0.113.5:8080",
            "http://203.0.113.5:8080/callback",
            "oob.example.com:53",
            "localhost:8080",
        ] {
            let config = OobConfig {
                enabled: true,
                callback_origin: origin.to_string(),
                loopback_only: true,
            };
            let error = probes(&config, Dialect::Mysql, "nonce", 0).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("loopback"), "{origin}: {message}");
        }
    }

    #[test]
    fn loopback_origins_are_accepted() {
        for origin in [
            "127.0.0.1:8080",
            "http://127.0.0.2:9000/cb",
            "[::1]:8080",
            "::1",
        ] {
            let config = OobConfig {
                enabled: true,
                callback_origin: origin.to_string(),
                loopback_only: true,
            };
            assert!(config.validate().is_ok(), "{origin}");
        }
    }

    #[test]
    fn external_origin_requires_explicit_opt_out_and_supplied_origin() {
        let config = OobConfig {
            enabled: true,
            callback_origin: "oob.example.com:53".to_string(),
            loopback_only: false,
        };
        assert!(config.validate().is_ok());
        let plan = probes(&config, Dialect::Mysql, "nonce", 0).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].supported);
        assert!(plan[0].payload.contains("oob.example.com"));
        assert!(!plan[0].payload.contains(';'));
        assert!(EXTERNAL_CALLBACK_NOTE.contains("marker"));

        let missing = OobConfig {
            enabled: true,
            callback_origin: String::new(),
            loopback_only: false,
        };
        assert_eq!(
            missing.validate().unwrap_err(),
            OobConfigError::MissingCallbackOrigin
        );
    }

    #[test]
    fn malformed_origins_are_rejected_with_specific_reasons() {
        let cases = [
            ("http://user@127.0.0.1:8080", OobConfigError::OriginUserInfo),
            (
                "http://127.0.0.1:8080?x=1",
                OobConfigError::OriginQueryOrFragment,
            ),
            ("ftp://127.0.0.1:8080", OobConfigError::UnsupportedScheme),
            ("127.0.0.1:", OobConfigError::InvalidCallbackOrigin("port")),
            ("127.0.0.1:0", OobConfigError::InvalidCallbackOrigin("port")),
            ("[::1", OobConfigError::InvalidCallbackOrigin("IPv6")),
        ];
        for (origin, expected) in cases {
            let config = OobConfig {
                enabled: true,
                callback_origin: origin.to_string(),
                loopback_only: false,
            };
            let error = config.validate().unwrap_err();
            match expected {
                OobConfigError::InvalidCallbackOrigin(_) => {
                    assert!(
                        matches!(error, OobConfigError::InvalidCallbackOrigin(_)),
                        "{origin}: {error:?}"
                    );
                }
                expected => assert_eq!(error, expected, "{origin}"),
            }
        }
    }

    #[test]
    fn probe_matrix_marks_oracle_and_explicit_mysql_supported() {
        let _guard = lock();
        let config = loopback_config();
        let mysql = probes(&config, Dialect::Mysql, "matrix", 0)
            .unwrap()
            .remove(0);
        assert!(mysql.supported);
        assert!(mysql.reason.is_none());
        assert!(payload_is_inert(&mysql.payload));

        let oracle = probes(&config, Dialect::Oracle, "matrix", 0)
            .unwrap()
            .remove(0);
        assert!(oracle.supported);
        assert!(oracle.reason.is_none());
        assert!(oracle.payload.contains("utl_http.request"));
        assert!(payload_is_inert(&oracle.payload));

        for (dialect, needle) in [
            (Dialect::Postgresql, "extension"),
            (Dialect::Mssql, "procedure"),
            (Dialect::Sqlite, "primitive"),
            (Dialect::H2, "primitive"),
            (Dialect::Generic, "primitive"),
        ] {
            let probe = probes(&config, dialect, "matrix", 0).unwrap().remove(0);
            assert!(!probe.supported, "{dialect:?} must not be supported");
            assert!(probe.payload.is_empty(), "{dialect:?} emitted a payload");
            let reason = probe.reason.as_deref().unwrap_or("");
            assert!(reason.contains(needle), "{dialect:?}: {reason}");
        }
    }

    #[test]
    fn empty_loopback_origin_uses_the_builtin_http_collector() {
        let _guard = lock();
        let config = builtin_config();
        config.validate().expect("built-in collector origin");
        let address = builtin_origin().expect("built-in collector");
        assert!(address.ip().is_loopback());

        let oracle = probes(&config, Dialect::Oracle, "builtin", 0)
            .unwrap()
            .remove(0);
        assert!(oracle.supported);
        assert!(oracle.payload.contains(&format!("http://{address}/")));
        assert!(oracle.payload.contains(&oracle.marker));
        assert!(!oracle.payload.contains(';'));
        assert!(payload_is_inert(&oracle.payload));

        let mysql = probes(&config, Dialect::Mysql, "builtin", 0)
            .unwrap()
            .remove(0);
        assert!(!mysql.supported);
        assert!(mysql.payload.is_empty());
        assert!(mysql.reason.as_deref().unwrap_or("").contains("DNS/SMB"));
    }

    #[test]
    fn collector_records_marker_path_and_filters_by_timestamp() {
        let _guard = lock();
        let origin = builtin_origin().expect("built-in collector");
        let marker = unique_marker(0x1234);
        let before = Instant::now();
        collector_get(origin, &format!("/{marker}"));
        assert!(
            wait_for(|| {
                markers_since(before)
                    .iter()
                    .any(|record| record.marker == marker)
            }),
            "collector did not record the marker"
        );
        let cutoff = Instant::now();
        let records = markers_since(before);
        let record = records
            .iter()
            .find(|record| record.marker == marker)
            .expect("recorded marker");
        assert_eq!(record.path_or_host, format!("/{marker}"));
        assert!(origin_is_loopback(&record.origin));
        // The record predates the response, so a later cutoff excludes it.
        assert!(
            markers_since(cutoff)
                .iter()
                .all(|record| record.marker != marker)
        );
    }

    #[test]
    fn collector_ignores_oversized_and_malformed_requests() {
        let _guard = lock();
        let origin = builtin_origin().expect("built-in collector");
        let before = Instant::now();

        let oversized_marker = unique_marker(0xbeef);
        let oversized_target = format!(
            "/{}{oversized_marker}",
            "a".repeat(MAX_COLLECTOR_REQUEST_BYTES + 64)
        );
        let mut stream = TcpStream::connect(origin).expect("collector connect");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = stream.write_all(
            format!("GET {oversized_target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        let mut buffer = [0u8; 64];
        let _ = stream.read(&mut buffer);

        let malformed_marker = unique_marker(0xcafe);
        collector_get(origin, &format!("/{malformed_marker}"));
        assert!(wait_for(|| {
            markers_since(before)
                .iter()
                .any(|record| record.marker == malformed_marker)
        }));

        // A non-GET request carrying the same shape is never recorded.
        let post_marker = unique_marker(0xf00d);
        let mut stream = TcpStream::connect(origin).expect("collector connect");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = stream.write_all(
            format!("POST /{post_marker} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        let _ = stream.read(&mut buffer);

        std::thread::sleep(Duration::from_millis(50));
        let records = markers_since(before);
        assert!(
            records
                .iter()
                .all(|record| record.marker != oversized_marker),
            "an oversized request must not be recorded"
        );
        assert!(
            records.iter().all(|record| record.marker != post_marker),
            "a non-GET request must not be recorded"
        );
    }

    #[test]
    fn collector_record_log_is_bounded() {
        let _guard = lock();
        let origin = builtin_origin().expect("built-in collector");
        let before = Instant::now();
        for index in 0..(MAX_CALLBACK_RECORDS as u64 + 32) {
            collector_get(origin, &format!("/{}", unique_marker(index)));
        }
        let records = markers_since(before);
        assert!(records.len() <= MAX_CALLBACK_RECORDS);
        assert!(!records.is_empty());
    }

    #[test]
    fn oracle_payload_has_no_separator_or_stacked_call() {
        let _guard = lock();
        let config = builtin_config();
        let probe = probes(&config, Dialect::Oracle, "oracle", 0)
            .unwrap()
            .remove(0);
        let lowered = probe.payload.to_ascii_lowercase();
        assert!(lowered.contains("utl_http.request("), "{}", probe.payload);
        assert!(lowered.contains(" is not null"), "{}", probe.payload);
        assert!(probe.payload.contains("http://127.0.0.1:"));
        assert!(!probe.payload.contains(';'));
        assert!(ORACLE_PRIVILEGE_NOTE.contains("EXECUTE"));
        assert!(payload_is_inert(&probe.payload));
    }

    #[test]
    fn report_rows_are_bounded_and_never_retain_payloads() {
        let probe = {
            let config = builtin_config();
            probes(&config, Dialect::Oracle, "rows", 0)
                .unwrap()
                .remove(0)
        };
        let confirmed = OobRow::new("/sql", "q", &probe.marker, OobOutcome::Confirmed);
        assert!(confirmed.is_valid());
        assert_eq!(confirmed.confidence, OobConfidence::Confirmed);
        assert_eq!(confirmed.marker_hash.len(), 64);
        assert!(!confirmed.evidence.contains("utl_http"));
        assert!(confirmed.evidence.len() <= MAX_EVIDENCE_BYTES);

        let inconclusive = OobRow::new("/sql", "q", &probe.marker, OobOutcome::Inconclusive);
        assert!(inconclusive.is_valid());
        assert_eq!(inconclusive.confidence, OobConfidence::Inconclusive);
        assert!(!inconclusive.evidence.contains(&probe.marker));

        let mut oversized = confirmed.clone();
        oversized.evidence = "a".repeat(MAX_EVIDENCE_BYTES + 1);
        assert!(!oversized.is_valid());
        let mut bad_hash = confirmed.clone();
        bad_hash.marker_hash = "z".repeat(64);
        assert!(!bad_hash.is_valid());
    }

    #[test]
    fn markers_are_deterministic_per_run_and_index() {
        let config = loopback_config();
        let first = probes(&config, Dialect::Mysql, "run", 1)
            .unwrap()
            .remove(0)
            .marker;
        let again = probes(&config, Dialect::Mysql, "run", 1)
            .unwrap()
            .remove(0)
            .marker;
        let other_index = probes(&config, Dialect::Mysql, "run", 2)
            .unwrap()
            .remove(0)
            .marker;
        let other_nonce = probes(&config, Dialect::Mysql, "run-2", 1)
            .unwrap()
            .remove(0)
            .marker;
        assert_eq!(first, again);
        assert_ne!(first, other_index);
        assert_ne!(first, other_nonce);
        assert!(first.starts_with("cumo-sqlo-"));
        assert!(first.len() <= MAX_CALLBACK_MARKER_BYTES);
        assert!(first.bytes().all(|byte| byte.is_ascii_graphic()));
    }

    #[test]
    fn mysql_payload_is_inert_and_only_carries_marker_and_host() {
        let probe = mysql_probe();
        let lowered = probe.payload.to_ascii_lowercase();
        assert!(lowered.contains("load_file("), "{}", probe.payload);
        assert!(lowered.contains(" is null"), "{}", probe.payload);
        assert!(probe.payload.contains(&probe.marker));
        assert!(probe.payload.contains("127.0.0.1"));
        assert!(!probe.payload.contains(';'));
        for fragment in FORBIDDEN_PAYLOAD_FRAGMENTS {
            assert!(
                !lowered.contains(fragment),
                "payload contains forbidden token {fragment}: {}",
                probe.payload
            );
        }
        assert!(payload_is_inert(&probe.payload));
        assert!(payload_is_inert(""));
        assert!(!payload_is_inert("; drop table users"));
        assert!(!payload_is_inert("select @@version"));
    }

    #[test]
    fn exact_marker_within_deadline_confirms() {
        let probe = mysql_probe();
        let deadline = Duration::from_secs(1);
        assert_eq!(
            correlate(&probe, &[record(&probe.marker, 250)], deadline),
            OobOutcome::Confirmed
        );
        // The deadline is inclusive.
        assert_eq!(
            correlate(&probe, &[record(&probe.marker, 1_000)], deadline),
            OobOutcome::Confirmed
        );
    }

    #[test]
    fn wrong_or_expired_marker_is_inconclusive() {
        let probe = mysql_probe();
        let deadline = Duration::from_secs(1);
        assert_eq!(
            correlate(
                &probe,
                &[record("cumo-sqlo-deadbeefdeadbeef", 250)],
                deadline
            ),
            OobOutcome::Inconclusive
        );
        assert_eq!(
            correlate(&probe, &[record(&probe.marker, 1_001)], deadline),
            OobOutcome::Inconclusive
        );
        assert_eq!(correlate(&probe, &[], deadline), OobOutcome::Inconclusive);

        let mut external = record(&probe.marker, 250);
        external.origin = "203.0.113.9:8080".to_string();
        assert_eq!(
            correlate(&probe, &[external], deadline),
            OobOutcome::Inconclusive
        );

        // An unsupported probe can never confirm even with a matching record.
        let mut unsupported = probe.clone();
        unsupported.supported = false;
        assert_eq!(
            correlate(&unsupported, &[record(&probe.marker, 250)], deadline),
            OobOutcome::Inconclusive
        );
    }

    #[test]
    fn duplicate_markers_are_ignored() {
        let probe = mysql_probe();
        let mut callbacks = vec![
            record("unrelated-marker", 10),
            record(&probe.marker, 100),
            record(&probe.marker, 200),
            record(&probe.marker, 200),
        ];
        for _ in 0..10 {
            callbacks.push(record(&probe.marker, 300));
        }
        let outcomes = collect(
            std::slice::from_ref(&probe),
            &callbacks,
            Duration::from_secs(1),
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].marker, probe.marker);
        assert_eq!(outcomes[0].outcome, OobOutcome::Confirmed);
    }

    #[test]
    fn callback_records_are_bounded_and_oversized_fields_rejected() {
        let probe = mysql_probe();
        let valid = record(&probe.marker, 1);
        assert!(callback_record_is_valid(&valid));

        let mut oversized_origin = valid.clone();
        oversized_origin.origin = "1".repeat(MAX_CALLBACK_ORIGIN_BYTES + 1);
        assert!(!callback_record_is_valid(&oversized_origin));
        assert_eq!(
            correlate(&probe, &[oversized_origin], Duration::from_secs(1)),
            OobOutcome::Inconclusive
        );

        let mut oversized_host = valid.clone();
        oversized_host.path_or_host = "a".repeat(MAX_CALLBACK_HOST_BYTES + 1);
        assert!(!callback_record_is_valid(&oversized_host));

        let mut oversized_marker = valid.clone();
        oversized_marker.marker = "a".repeat(MAX_CALLBACK_MARKER_BYTES + 1);
        assert!(!callback_record_is_valid(&oversized_marker));

        let mut contains_control = valid.clone();
        contains_control.marker = format!("{}\n", probe.marker);
        assert!(!callback_record_is_valid(&contains_control));

        let mut empty_marker = valid.clone();
        empty_marker.marker.clear();
        assert!(!callback_record_is_valid(&empty_marker));

        // Records beyond the cap are ignored, so a late match cannot confirm.
        let mut many = vec![record("unrelated", 1); MAX_CALLBACK_RECORDS];
        many.push(record(&probe.marker, 1));
        assert_eq!(
            correlate(&probe, &many, Duration::from_secs(1)),
            OobOutcome::Inconclusive
        );
    }

    #[test]
    fn ipv6_loopback_origin_cannot_use_mysql_dns_shape() {
        let config = OobConfig {
            enabled: true,
            callback_origin: "[::1]:8080".to_string(),
            loopback_only: true,
        };
        assert!(config.validate().is_ok());
        let probe = probes(&config, Dialect::Mysql, "nonce", 0)
            .unwrap()
            .remove(0);
        assert!(!probe.supported);
        assert!(probe.payload.is_empty());
        assert!(probe.reason.as_deref().unwrap_or("").contains("IPv6"));
    }
}
