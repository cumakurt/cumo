// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in, fixed-target read-only diagnostics; response contents never enter results.
use crate::{
    native_http::WorkflowResponse as Response,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    io::Read,
    time::{Duration, Instant},
};

const CF_LOGIN: &str = "/CFIDE/administrator/enter.cfm";
const CF_DIRECT: &str = "/opt/coldfusion9/cfusion/lib/neo-runtime.xml";
const CF_MISSING: &str = "/CFIDE/administrator/enter.cfm?locale=..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fopt%2Fcoldfusion9%2Fcfusion%2Flib%2Fcumo-missing-runtime.xml%00en";
const CF_TRAVERSAL: &str = "/CFIDE/administrator/enter.cfm?locale=..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fopt%2Fcoldfusion9%2Fcfusion%2Flib%2Fneo-runtime.xml%00en";
const FIELDS: &str = "/index.php?option=com_fields&view=fields&layout=modal";
const MALWARE_MISSING: &str = "/cumo-missing-malware-host";
const MALWARE_PATH: &str = "/ts/in.cgi?open2";
const PROXY_MISSING: &str = "/@cumo-missing-host.invalid";
const PROXY_REWRITES: [&str; 3] = ["/@localhost", "/:@localhost", "/:@localhost:80"];
const MISFORTUNE_PHRASE: &str = "/cumo_misfortune_probe' was not found on the RomPager server.";
const IIS_WEBDAV_MISSING: &str = "/cumo-missing-iis-webdav";
/// Fixed well-known folders only (≤16); never the ~900-entry reference wordlist.
const IIS_WEBDAV_FOLDERS: [&str; 16] = [
    "/webdav",
    "/secret",
    "/exchange",
    "/public",
    "/remote",
    "/share",
    "/uploads",
    "/files",
    "/dav",
    "/intranet",
    "/private",
    "/secure",
    "/backup",
    "/data",
    "/docs",
    "/aspnet_client",
];
const MAX_REQUESTS: usize = 56;
const MAX_BYTES: usize = 256 * 1024;
struct Probes<'a, 'b> {
    endpoint: Endpoint<'a>,
    deadline: Instant,
    requests: usize,
    bytes: usize,
    active: &'b mut dyn FnMut() -> bool,
}
impl Probes<'_, '_> {
    /// Give the next check its own deadline so a slow earlier check cannot starve the rest.
    /// The global request and byte caps still bound the whole run.
    fn renew(&mut self, budget: Duration) {
        self.deadline = Instant::now() + budget;
    }
    fn exchange(&mut self, path: &str, method: &str) -> Result<Response, Error> {
        if !(self.active)() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if self.requests >= MAX_REQUESTS || self.bytes >= MAX_BYTES {
            return Err(Error::ByteLimit);
        }
        self.requests += 1;
        let response = crate::native_http::workflow_resource(
            self.endpoint,
            path,
            method,
            self.deadline,
            self.active,
        )?;
        self.bytes += response.body.len();
        if self.bytes > MAX_BYTES {
            return Err(Error::ByteLimit);
        }
        Ok(response)
    }
    fn get(&mut self, path: &str) -> Result<Response, Error> {
        self.exchange(path, "GET")
    }
}
fn row(id: &str, title: &str, evidence: &str) -> ResultRow {
    ResultRow { id: id.into(), title: title.into(), status: "not_assessed".into(), severity: "info".into(), evidence: evidence.into(), recommendation: "Independently verify application version and routing, apply vendor fixes and restrict administrative endpoints".into(), ..Default::default() }
}
fn note(row: &mut ResultRow, label: &str, response: &Result<Response, Error>) {
    let outcome = match response {
        Ok(r) => format!("HTTP {}", r.status),
        Err(e) => e.reason().into(),
    };
    row.details
        .entry("Bounded comparisons".into())
        .or_default()
        .push(format!("{label}: {outcome}"));
}
fn text(response: &Response) -> Option<&str> {
    if response.ambiguous.contains("content-type") || response.body.len() > 65536 {
        return None;
    }
    let mime = response
        .headers
        .get("content-type")?
        .split(';')
        .next()?
        .trim();
    if !matches!(
        mime,
        "text/html" | "text/plain" | "text/xml" | "application/xml"
    ) {
        return None;
    }
    std::str::from_utf8(&response.body).ok()
}
fn cf_config(response: &Response) -> bool {
    let Some(body) = text(response) else {
        return false;
    };
    if body.matches("<wddxPacket").count() != 1 || body.matches("</wddxPacket>").count() != 1 {
        return false;
    }
    let Some(start) = body.find("<wddxPacket") else {
        return false;
    };
    let Some(end) = body.find("</wddxPacket>") else {
        return false;
    };
    if end < start {
        return false;
    }
    let Some(root) = crate::native_xml::parse(&body.as_bytes()[start..end + "</wddxPacket>".len()])
    else {
        return false;
    };
    if root.name != "wddxPacket" || !root.uri.is_empty() {
        return false;
    }
    let Some(data) = root.child("", "data") else {
        return false;
    };
    let Some(config) = data.child("", "struct") else {
        return false;
    };
    ["requesttimeout", "applicationtimeout"].iter().all(|key| {
        config.children.iter().any(|field| {
            field.name == "var"
                && field
                    .attributes
                    .get(&(String::new(), "name".into()))
                    .is_some_and(|name| name.eq_ignore_ascii_case(key))
                && field.children.len() == 1
        })
    })
}
fn coldfusion(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-coldfusion-traversal",
        "ColdFusion fixed configuration traversal comparison",
        "A ColdFusion administrator login shape gates fixed /opt/coldfusion9/cfusion/lib/neo-runtime.xml direct-path, nonexistent-locale and locale-traversal GETs. Only a complete WDDX configuration shape unique to the traversal is a risk indicator associated with CVE-2010-2861; filesystem origin, installed version and the CVE are unconfirmed. Configuration contents, passwords, hashes, cookies and headers are discarded; password.properties, credentials, authentication, redirects and arbitrary files are never requested.",
    );
    let login = probes.get(CF_LOGIN);
    note(&mut result, "Administrator product gate", &login);
    let Ok(login) = login else {
        return result;
    };
    result.status = "observed".into();
    let gate = text(&login).is_some_and(|body| {
        let body = body.to_ascii_lowercase();
        body.contains("coldfusion")
            && body.contains("<form")
            && body.contains("enter.cfm")
            && body.contains("type=\"password\"")
    });
    if login.status != 200 || !gate || cf_config(&login) {
        return result;
    }
    let direct = probes.get(CF_DIRECT);
    let missing = probes.get(CF_MISSING);
    note(&mut result, "Direct configuration control", &direct);
    note(&mut result, "Nonexistent locale control", &missing);
    if !matches!((&direct, &missing), (Ok(a), Ok(b)) if matches!(a.status, 403|404|410) && text(a).is_some() && !cf_config(a) && matches!(b.status, 200|400|404|500) && text(b).is_some() && !cf_config(b))
    {
        return result;
    }
    let traversal = probes.get(CF_TRAVERSAL);
    note(
        &mut result,
        "Fixed configuration locale traversal",
        &traversal,
    );
    if matches!(&traversal, Ok(r) if r.status == 200 && cf_config(r)) {
        result.status = "risk_indicator".into();
        result.severity = "medium".into();
    }
    result
}
fn xpath(response: &Response, marker: &str) -> bool {
    if !matches!(response.status, 200 | 500) {
        return false;
    }
    text(response).is_some_and(|body| {
        [
            format!("XPATH syntax error: '~{marker}'"),
            format!("XPATH syntax error: &#039;~{marker}&#039;"),
            format!("XPATH syntax error: &apos;~{marker}&apos;"),
        ]
        .iter()
        .any(|expected| body.matches(expected).count() == 1)
    })
}
fn has_xpath(response: &Response) -> bool {
    text(response).is_some_and(|body| body.to_ascii_lowercase().contains("xpath syntax error"))
}
fn expression() -> Option<(String, String)> {
    let mut random = [0; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .ok()?;
    let a = u64::from_be_bytes([
        0, 0, random[0], random[1], random[2], random[3], random[4], random[5],
    ]);
    let b = u64::from_be_bytes([
        0, 0, random[6], random[7], random[8], random[9], random[10], random[11],
    ]);
    let marker = (a + b).to_string();
    let expression = format!("updatexml(1,concat(0x7e,({a}%2B{b})),1)");
    (!expression.contains(&marker)).then_some((expression, marker))
}
fn joomla(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-joomla-fields-sqli",
        "Joomla fields read-only SQL expression diagnostic",
        "A Joomla generator and com_fields form gate two independently generated arithmetic XPath diagnostic expressions plus normal ordering and missing-component controls. Only two exact computed markers absent from the requests, with clean controls, produce a risk indicator associated with CVE-2017-8917. Installed version, database origin and the CVE remain unconfirmed. No database records, identity functions, credentials, cookies, writes, runtime/OS commands, redirects or arbitrary payloads; raw responses and markers are discarded.",
    );
    let root = probes.get("/");
    note(&mut result, "Joomla product gate", &root);
    let Ok(root) = root else {
        return result;
    };
    result.status = "observed".into();
    if root.status != 200
        || !text(&root).is_some_and(|b| b.contains("<meta name=\"generator\" content=\"Joomla!"))
    {
        return result;
    }
    let baseline = probes.get(FIELDS);
    note(&mut result, "Fields component gate", &baseline);
    if !matches!(&baseline, Ok(r) if r.status == 200 && !has_xpath(r) && text(r).is_some_and(|b| b.contains("adminForm") && b.contains("com_fields") && b.contains("<form")))
    {
        return result;
    }
    let ordering = probes.get(&format!("{FIELDS}&list%5Bfullordering%5D=a.id%20ASC"));
    note(&mut result, "Normal ordering control", &ordering);
    if !matches!(&ordering, Ok(r) if r.status == 200 && text(r).is_some() && !has_xpath(r)) {
        return result;
    }
    for _ in 0..2 {
        let Some((expression, marker)) = expression() else {
            return result;
        };
        let control = probes.get(&format!("/index.php?option=com_cumo_missing&view=fields&layout=modal&list%5Bfullordering%5D={expression}"));
        note(
            &mut result,
            "Missing component expression control",
            &control,
        );
        if !matches!(&control, Ok(r) if matches!(r.status, 200|400|404|500) && text(r).is_some() && !has_xpath(r) && !text(r).unwrap_or("").contains(&marker))
        {
            return result;
        }
        let diagnostic = probes.get(&format!("{FIELDS}&list%5Bfullordering%5D={expression}"));
        note(&mut result, "Computed expression diagnostic", &diagnostic);
        if !matches!(&diagnostic, Ok(r) if xpath(r, &marker)) {
            return result;
        }
    }
    result.status = "risk_indicator".into();
    result.severity = "medium".into();
    result
}
fn apache_range(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-apache-range-filter",
        "Apache overlapping byte-range comparison",
        "Selected-root HEAD with Range bytes=0-100 gates an eleven-range overlapping HEAD. Only a second 206 after a first 206 is a qualified risk indicator associated with CVE-2011-3192; a 200 on the overlap control is observed without that indicator. Missing-path HEAD with the simple Range must not return 206. Bodies are discarded for HEAD; this is not a load/DoS test, confirmed Apache version or confirmed CVE. No credentials, cookies, redirects or write methods.",
    );
    let missing = probes.exchange("/cumo-missing-range-probe", "HEAD-range-simple");
    note(&mut result, "Missing-path simple Range control", &missing);
    if !matches!(&missing, Ok(r) if matches!(r.status, 400 | 403 | 404 | 410 | 500) && r.status != 206)
    {
        return result;
    }
    let simple = probes.exchange("/", "HEAD-range-simple");
    note(&mut result, "Simple Range capability", &simple);
    let Ok(simple) = simple else {
        return result;
    };
    result.status = "observed".into();
    // CVE-2011-3192 is Apache-specific; a 206 from another server is not applicable.
    if simple.status != 206 || !server_is_apache(&simple) {
        return result;
    }
    let overlap = probes.exchange("/", "HEAD-range-overlap");
    note(&mut result, "Eleven-range overlapping HEAD", &overlap);
    if matches!(&overlap, Ok(r) if r.status == 206) {
        result.status = "risk_indicator".into();
        result.severity = "medium".into();
    }
    result
}
fn server_is_apache(response: &Response) -> bool {
    response
        .headers
        .get("server")
        .is_some_and(|value| value.to_ascii_lowercase().contains("apache"))
}
fn httpsys_range(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-httpsys-range",
        "HTTP.sys oversized Range comparison",
        "Selected-root GET with Range bytes=0-18446744073709551615 is compared to a missing-path control using the same header. Risk requires status 416, a Microsoft Server advertisement and the exact 'Requested Range Not Satisfiable' body phrase without the patched 'invalid header name' phrase. Missing-path must not match that risk shape. Bodies are discarded after phrase checks; this is a qualified CVE-2015-1635 indicator, not confirmed RCE, patch status or version. No credentials, cookies, redirects or write methods.",
    );
    let missing = probes.exchange("/cumo-missing-range-probe", "GET-range-huge");
    note(
        &mut result,
        "Missing-path oversized Range control",
        &missing,
    );
    if !matches!(&missing, Ok(r) if matches!(r.status, 400 | 403 | 404 | 410 | 500) && !httpsys_risk(r))
    {
        return result;
    }
    let diagnostic = probes.exchange("/", "GET-range-huge");
    note(&mut result, "Oversized Range diagnostic", &diagnostic);
    let Ok(diagnostic) = diagnostic else {
        return result;
    };
    result.status = "observed".into();
    if text(&diagnostic).is_some_and(|body| body.contains("The request has an invalid header name"))
    {
        return result;
    }
    if httpsys_risk(&diagnostic) {
        result.status = "risk_indicator".into();
        result.severity = "medium".into();
    }
    result
}
fn httpsys_risk(response: &Response) -> bool {
    if response.status != 416 {
        return false;
    }
    let server = response
        .headers
        .get("server")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    if !server.contains("microsoft") {
        return false;
    }
    text(response).is_some_and(|body| {
        body.contains("Requested Range Not Satisfiable")
            && !body.contains("The request has an invalid header name")
    })
}
fn malware_host(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-malware-host",
        "Known compromised-host path redirect comparison",
        "A missing-path GET control that is not HTTP 302 gates one GET to /ts/in.cgi?open2. Only a 302 whose Location points at a host other than the target, after a non-302 missing control, is a qualified malware-host risk indicator associated with a known compromised-server signature. Same-host redirects (e.g. to a login page) and always-302 catchalls stay unassessed. Bodies and cookies are discarded; the Location host is compared then discarded; no credentials, redirects followed or write methods.",
    );
    let missing = probes.get(MALWARE_MISSING);
    note(&mut result, "Missing-path redirect control", &missing);
    if !matches!(&missing, Ok(r) if matches!(r.status, 400 | 403 | 404 | 410 | 500) && r.status != 302)
    {
        return result;
    }
    let diagnostic = probes.get(MALWARE_PATH);
    note(&mut result, "Known compromise-path diagnostic", &diagnostic);
    let Ok(diagnostic) = diagnostic else {
        return result;
    };
    result.status = "observed".into();
    // A same-host redirect (a login page, canonical slash) is normal routing; only an
    // off-host redirect matches the compromised-host signature.
    let target_host = probes.endpoint.host.to_ascii_lowercase();
    if diagnostic.status == 302
        && location_host(&diagnostic).is_some_and(|host| host != target_host)
    {
        result.status = "risk_indicator".into();
        result.severity = "medium".into();
    }
    result
}
/// Host of an absolute `Location` header, lowercased and without userinfo or port. A relative
/// redirect has no authority and stays on the same host, so it returns `None`.
fn location_host(response: &Response) -> Option<String> {
    let location = response.headers.get("location")?;
    let authority = location.split_once("://").map(|(_, rest)| rest)?;
    let host = authority.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, after)| after);
    let host = host.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}
fn proxy_loopback_bypass(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-proxy-loopback-bypass",
        "Apache reverse-proxy loopback rewrite comparison",
        "A same-shape rewrite control (/@cumo-missing-host.invalid) gates up to three fixed loopback rewrite GETs (/@localhost, /:@localhost, /:@localhost:80) against the selected endpoint only. Only a 200 rewrite whose body differs from the same-shape control is a qualified CVE-2011-3368-associated risk indicator; a single-page-app catch-all returning the same body for both is not. No RFC1918 timing probes, no third-party hosts, no credentials, cookies, redirects or write methods; bodies are hashed then discarded.",
    );
    let control = probes.get(PROXY_MISSING);
    note(&mut result, "Same-shape rewrite control", &control);
    let Ok(control) = control else {
        return result;
    };
    result.status = "observed".into();
    // A catch-all route answers both the control and the rewrite with the same page; only a
    // body that differs from the matched same-shape control indicates an actual proxy rewrite.
    let control_hash = crate::operations::hash(&control.body);
    for path in PROXY_REWRITES {
        let rewrite = probes.get(path);
        note(&mut result, &format!("Loopback rewrite {path}"), &rewrite);
        if matches!(&rewrite, Ok(r) if r.status == 200 && crate::operations::hash(&r.body) != control_hash)
        {
            result.status = "risk_indicator".into();
            result.severity = "medium".into();
            break;
        }
    }
    result
}
fn misfortune_cookie(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-misfortune-cookie",
        "RomPager misfortune-cookie path overwrite comparison",
        "A plain GET / control that lacks the RomPager misfortune phrase gates one GET / with the fixed Cookie C107373883=/cumo_misfortune_probe. Only the exact RomPager not-found phrase tying that probe path is a qualified CVE-2014-9222-associated risk indicator. Bodies are discarded after the phrase check; no credentials, arbitrary cookies, redirects or write methods.",
    );
    let control = probes.get("/");
    note(&mut result, "Root control without Cookie", &control);
    if !matches!(&control, Ok(r) if matches!(r.status, 200 | 400 | 403 | 404 | 410 | 500) && text(r).is_some_and(|body| !body.contains(MISFORTUNE_PHRASE)))
    {
        return result;
    }
    let diagnostic = probes.exchange("/", "GET-misfortune-cookie");
    note(
        &mut result,
        "Fixed misfortune Cookie diagnostic",
        &diagnostic,
    );
    let Ok(diagnostic) = diagnostic else {
        return result;
    };
    result.status = "observed".into();
    if text(&diagnostic).is_some_and(|body| body.contains(MISFORTUNE_PHRASE)) {
        result.status = "risk_indicator".into();
        result.severity = "medium".into();
    }
    result
}
/// IIS 5.1/6.0 WebDAV unicode overlong slash: `/secret` → `/s%c0%afecret`.
fn iis_webdav_encoded(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'/' || !bytes[1].is_ascii_alphanumeric() {
        return None;
    }
    let mut encoded = String::with_capacity(path.len() + 6);
    encoded.push('/');
    encoded.push(bytes[1] as char);
    encoded.push_str("%c0%af");
    encoded.push_str(&path[2..]);
    (encoded.len() <= 1024 && encoded.bytes().all(|b| b.is_ascii_graphic())).then_some(encoded)
}
fn iis_webdav_absent(status: u16) -> bool {
    matches!(status, 400 | 403 | 404 | 410 | 500)
}
fn iis_webdav_success(status: u16) -> bool {
    (200..300).contains(&status)
}
fn iis_webdav(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-iis-webdav-vuln",
        "IIS WebDAV unicode authentication bypass comparison",
        "Matched missing-folder PROPFIND controls gate up to sixteen fixed well-known folder PROPFINDs. Only a 2xx response to the MS09-020 overlong-slash encoding after HTTP 401 on the same normal path is a qualified MS09-020-associated risk indicator. Bodies are discarded after status classification; no credentials, writes, uploads, arbitrary folder wordlists or confirmed IIS version/patch status.",
    );
    let missing = probes.exchange(IIS_WEBDAV_MISSING, "PROPFIND");
    note(&mut result, "Missing-folder PROPFIND control", &missing);
    let Some(encoded_missing_path) = iis_webdav_encoded(IIS_WEBDAV_MISSING) else {
        return result;
    };
    let encoded_missing = probes.exchange(&encoded_missing_path, "PROPFIND");
    note(
        &mut result,
        "Encoded missing-folder control",
        &encoded_missing,
    );
    if !matches!(
        (&missing, &encoded_missing),
        (Ok(a), Ok(b)) if iis_webdav_absent(a.status) && iis_webdav_absent(b.status)
    ) {
        return result;
    }
    result.status = "observed".into();
    for folder in IIS_WEBDAV_FOLDERS {
        let Some(encoded_path) = iis_webdav_encoded(folder) else {
            continue;
        };
        let normal = probes.exchange(folder, "PROPFIND");
        note(&mut result, &format!("Folder PROPFIND {folder}"), &normal);
        if !matches!(&normal, Ok(r) if r.status == 401) {
            continue;
        }
        let bypass = probes.exchange(&encoded_path, "PROPFIND");
        note(
            &mut result,
            &format!("Encoded folder PROPFIND {folder}"),
            &bypass,
        );
        if matches!(&bypass, Ok(r) if iis_webdav_success(r.status)) {
            result.status = "risk_indicator".into();
            result.severity = "medium".into();
            break;
        }
    }
    result
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    // Each check gets its own deadline; a single 2 s cap for the whole run left later checks
    // permanently not_assessed.
    let per_check = timeout.saturating_mul(4).min(Duration::from_secs(2));
    let mut probes = Probes {
        endpoint,
        deadline: Instant::now() + per_check,
        requests: 0,
        bytes: 0,
        active,
    };
    let checks: [fn(&mut Probes<'_, '_>) -> ResultRow; 8] = [
        coldfusion,
        joomla,
        apache_range,
        httpsys_range,
        malware_host,
        proxy_loopback_bypass,
        misfortune_cookie,
        iis_webdav,
    ];
    checks
        .iter()
        .map(|check| {
            probes.renew(per_check);
            check(&mut probes)
        })
        .collect()
}
#[cfg(test)]
#[path = "native_http_readonly_vulns_tests.rs"]
mod tests;
