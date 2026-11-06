// SPDX-License-Identifier: AGPL-3.0-only
//! Unauthenticated protocol observations. Credentials are never sent.
use crate::{fingerprint::Fingerprint, model::WebPage, tls::TlsStream};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

pub fn run(
    host: &str,
    ip: &str,
    port: u16,
    name: &str,
    prior_evidence: &str,
    pages: &[WebPage],
    interface: &str,
) -> Fingerprint {
    let mut result = Fingerprint::default();
    let deadline = Instant::now() + Duration::from_millis(9500);
    neighbor_details(ip, &mut result);
    banner_products(prior_evidence, &mut result);
    crate::identification::banner(prior_evidence, &mut result);
    let schemes: Vec<String> = pages
        .iter()
        .filter(|page| page.scheme == "http" || page.scheme == "https")
        .map(|page| page.scheme.clone())
        .fold(Vec::new(), |mut schemes, scheme| {
            if !schemes.contains(&scheme) {
                schemes.push(scheme);
            }
            schemes
        });
    if schemes.is_empty()
        && let Err(error) = observe_banner(host, ip, port, name, deadline, &mut result, interface)
    {
        result.errors.push(format!("Banner observation: {error}"));
    }
    for scheme in schemes {
        let path = pages
            .iter()
            .find(|p| p.scheme == scheme)
            .and_then(|p| crate::targets::Target::parse(&p.url).ok())
            .map(|t| t.path)
            .unwrap_or_else(|| "/".into());
        if let Err(error) = observe_http(
            host,
            ip,
            port,
            (&scheme, &path),
            deadline,
            &mut result,
            interface,
        ) {
            result.errors.push(format!(
                "{} fingerprint: {error}",
                scheme.to_ascii_uppercase()
            ));
        }
    }
    if name.to_ascii_lowercase().contains("rdp") || port == 3389 {
        match observe_rdp(host, ip, port, deadline, &mut result, interface) {
            Ok(()) => evidence(
                &mut result,
                "Fingerprinting stops after RDP security negotiation; extended protocol checks report any separate pre-authentication metadata assessment",
            ),
            Err(error) => result.errors.push(format!("RDP negotiation: {error}")),
        }
    }
    if result.technologies.is_empty() {
        result.errors.push(
            "No supported product signature observed; device manufacturer and OS remain unknown"
                .into(),
        );
    }
    result
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("fingerprint observation budget exhausted".into());
    }
    Ok(left.min(Duration::from_millis(1200)))
}

fn connect(ip: &str, port: u16, deadline: Instant, interface: &str) -> Result<TcpStream, String> {
    let timeout = remaining(deadline)?;
    let address = (ip, port)
        .to_socket_addrs_first()
        .ok_or_else(|| "no address".to_owned())?;
    let stream = crate::net_policy::tcp_connect(address, timeout, interface)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

trait First {
    fn to_socket_addrs_first(&self) -> Option<std::net::SocketAddr>;
}
impl First for (&str, u16) {
    fn to_socket_addrs_first(&self) -> Option<std::net::SocketAddr> {
        use std::net::ToSocketAddrs;
        self.to_socket_addrs().ok()?.next()
    }
}

fn receive(stream: &mut impl Read, limit: usize, deadline: Instant) -> Vec<u8> {
    let mut data = Vec::new();
    while data.len() < limit {
        if remaining(deadline).is_err() {
            break;
        }
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(size) => data.extend_from_slice(&chunk[..size.min(limit - data.len())]),
        }
    }
    data
}

fn evidence(result: &mut Fingerprint, value: &str) {
    let value = value.chars().take(4096).collect::<String>();
    if !value.is_empty() && !result.evidence.iter().any(|item| item == &value) {
        result.evidence.push(value);
    }
}

fn technology(result: &mut Fingerprint, name: &str, version: Option<&str>, proof: &str) {
    let item = crate::fingerprint::Technology {
        name: name.chars().take(120).collect(),
        version: version.map(|version| version.chars().take(120).collect()),
        evidence: proof.chars().take(1000).collect(),
    };
    if !result.technologies.iter().any(|existing| {
        existing.name == item.name
            && existing.version == item.version
            && existing.evidence == item.evidence
    }) {
        result.technologies.push(item);
    }
}

fn product(
    result: &mut Fingerprint,
    name: &str,
    version: Option<&str>,
    proof: &str,
    vendor: Option<&str>,
) {
    technology(result, name, version, proof);
    if result.product.is_none() {
        result.product = Some(name.to_owned());
        result.version = version.map(str::to_owned);
        if let Some(vendor) = vendor {
            result.vendor = Some(vendor.to_owned());
            evidence(
                result,
                &format!(
                    "Software vendor inferred from observed product {name}: {vendor}; this does not identify device manufacturer"
                ),
            );
        }
    }
}

fn banner_products(banner: &str, result: &mut Fingerprint) {
    if let Some(rest) = banner.split("SSH-").nth(1)
        && let Some(ident) = rest.get(2..)
        && rest.as_bytes().get(1) == Some(&b'.')
    {
        let ident =
            ident.trim_start_matches(|ch: char| ch.is_ascii_digit() || ch == '.' || ch == '-');
        let line_end = ident.find(['\r', '\n']).unwrap_or(ident.len());
        let line = &ident[..line_end];
        let token = line.split_whitespace().next().unwrap_or("");
        if !token.is_empty() {
            result.service_name = Some("SSH".into());
            let (name, version) = if let Some(value) = token.strip_prefix("OpenSSH_") {
                (
                    "OpenSSH",
                    Some(value.split_whitespace().next().unwrap_or(value)),
                )
            } else if let Some(value) = token.to_ascii_lowercase().strip_prefix("dropbear_") {
                ("dropbear", Some(&token[token.len() - value.len()..]))
            } else {
                (token, None)
            };
            let shown = banner
                .lines()
                .find(|line| line.contains("SSH-"))
                .unwrap_or(banner);
            product(
                result,
                name,
                version,
                &format!("Observed SSH identification: {shown}"),
                None,
            );
            if line.contains("Ubuntu") || line.contains("Debian") {
                evidence(
                    result,
                    &format!(
                        "SSH package distribution marker (not verified host OS): {}",
                        line.trim()
                    ),
                );
            }
        }
    }
    for (needle, name, vendor) in [
        (
            "Microsoft ESMTP MAIL Service",
            "Microsoft SMTP",
            Some("Microsoft"),
        ),
        ("Postfix", "Postfix", None),
        ("Exim", "Exim", None),
        ("vsFTPd", "vsFTPd", None),
        ("ProFTPD", "ProFTPD", None),
    ] {
        if let Some(index) = banner
            .to_ascii_lowercase()
            .find(&needle.to_ascii_lowercase())
        {
            let version = version_after(&banner[index + needle.len()..]);
            product(
                result,
                name,
                version.as_deref(),
                &format!(
                    "Observed server banner: {}",
                    banner.chars().take(600).collect::<String>()
                ),
                vendor,
            );
        }
    }
}

fn version_after(text: &str) -> Option<String> {
    let text = text.trim_start();
    let mut version = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() || ch == '.' || ch == '-' {
            version.push(ch);
        } else {
            break;
        }
    }
    if version.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        Some(version)
    } else {
        None
    }
}

/// Extract `3.5.1` from URLs like `/jquery-3.5.1.min.js` or `jquery/3.5.1/jquery.min.js`.
fn script_library_version(script: &str, library: &str) -> Option<String> {
    let lower = script.to_ascii_lowercase();
    let marker = library.to_ascii_lowercase();
    let index = lower.find(&marker)?;
    let after = &lower[index + marker.len()..];
    let trimmed = after.trim_start_matches(['-', '_', '/', '.', '@']);
    version_after(trimmed)
}

fn observe_banner(
    host: &str,
    ip: &str,
    port: u16,
    name: &str,
    deadline: Instant,
    result: &mut Fingerprint,
    interface: &str,
) -> Result<(), String> {
    let mut stream = connect(ip, port, deadline, interface)?;
    let lower = name.to_ascii_lowercase();
    let implicit_tls = lower == "smtps" || lower == "ftps" || port == 465 || port == 990;
    if implicit_tls {
        let secured = TlsStream::wrap_socket(stream, host, false, &[])
            .map_err(|error| format!("{error:?}"))?;
        tls_details(&secured, result, host);
        return Ok(());
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500).min(remaining(deadline)?)));
    let mut raw = [0u8; 4096];
    let size = stream.read(&mut raw).unwrap_or(0);
    for row in crate::native_banner::assess(&raw[..size]) {
        if !result
            .protocol_checks
            .iter()
            .any(|previous| previous.id == row.id)
        {
            result.protocol_checks.push(row);
        }
    }
    let detected = crate::service_detect::greeting(&raw[..size]);
    if detected.service_name.as_deref() == Some("MySQL") {
        crate::service_detect::merge(result, detected);
        return Ok(());
    }
    let banner = String::from_utf8_lossy(&raw[..size]).trim().to_owned();
    if !banner.is_empty() {
        evidence(result, &format!("TCP greeting: {banner}"));
        banner_products(&banner, result);
    }
    if banner.starts_with("220")
        && (lower.contains("smtp") || contains_any(&banner, &["ESMTP", "SMTP", "Postfix", "Exim"]))
    {
        if let Some(hostname) = banner.split_whitespace().nth(1) {
            result.hostname = Some(hostname.to_owned());
        }
        stream
            .write_all(b"EHLO cumo.invalid\r\n")
            .map_err(|error| error.to_string())?;
        let reply = read_some(&mut stream, deadline);
        evidence(
            result,
            &format!(
                "SMTP EHLO capabilities: {}",
                String::from_utf8_lossy(&reply)
            ),
        );
        if reply.starts_with(b"250") {
            result.service_name = Some(if implicit_tls { "SMTPS" } else { "SMTP" }.into());
            technology(
                result,
                "SMTP",
                None,
                "Observed 220 greeting and EHLO response",
            );
        }
    } else if banner.starts_with("220")
        && (lower.contains("ftp") || contains_any(&banner, &["FTP", "vsFTP", "ProFTPD"]))
    {
        stream
            .write_all(b"SYST\r\n")
            .map_err(|error| error.to_string())?;
        let reply = read_some(&mut stream, deadline);
        evidence(
            result,
            &format!(
                "FTP SYST (unauthenticated): {}",
                String::from_utf8_lossy(&reply)
            ),
        );
        result.service_name = Some(if implicit_tls { "FTPS" } else { "FTP" }.into());
        technology(
            result,
            "FTP",
            None,
            "Observed FTP greeting; SYST response recorded",
        );
    }
    Ok(())
}

fn read_some(stream: &mut TcpStream, deadline: Instant) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(
        remaining(deadline).unwrap_or(Duration::from_millis(200)),
    ));
    let mut buffer = [0u8; 8192];
    let size = stream.read(&mut buffer).unwrap_or(0);
    buffer[..size].to_vec()
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    let lower = text.to_ascii_lowercase();
    needles
        .iter()
        .any(|needle| lower.contains(&needle.to_ascii_lowercase()))
}

fn observe_http(
    host: &str,
    ip: &str,
    port: u16,
    endpoint: (&str, &str),
    deadline: Instant,
    result: &mut Fingerprint,
    interface: &str,
) -> Result<(), String> {
    let (scheme, path) = endpoint;
    let stream = connect(ip, port, deadline, interface)?;
    let mut plain = if scheme == "https" {
        let secured = TlsStream::wrap_socket(stream, host, false, &[])
            .map_err(|error| format!("{error:?}"))?;
        tls_details(&secured, result, host);
        HttpIo::Tls(secured)
    } else {
        HttpIo::Tcp(stream)
    };
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}:{port}\r\nUser-Agent: Cumo/0.1\r\nAccept: text/html\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    plain
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    let (data, eof) = read_http(&mut plain, deadline);
    let text = String::from_utf8_lossy(&data);
    let (header, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), ""));
    if !header.starts_with("HTTP/") {
        return Err("No HTTP status line".into());
    }
    if let Some(row) = crate::native_http_metadata::errors(path, &data)
        && !result
            .protocol_checks
            .iter()
            .any(|existing| existing.id == row.id)
    {
        result.protocol_checks.push(row);
    }
    for row in crate::native_http::context_checks(&data) {
        if !result.protocol_checks.iter().any(|old| old.id == row.id) {
            result.protocol_checks.push(row);
        }
    }
    if path.contains('?')
        && let Some(row) = crate::native_http::jsonp_check(path, &data, eof)
        && !result.protocol_checks.iter().any(|old| old.id == row.id)
    {
        result.protocol_checks.push(row);
    }
    crate::factory_credentials::observe_http(header, body, result);
    result.service_name = Some(scheme.to_ascii_uppercase());
    evidence(
        result,
        &format!(
            "{} response: {}",
            scheme.to_ascii_uppercase(),
            header.lines().next().unwrap_or("")
        ),
    );
    for line in header.lines().skip(1) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key_lower = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if matches!(
            key_lower.as_str(),
            "server" | "x-powered-by" | "x-generator" | "via" | "content-type"
        ) {
            evidence(result, &format!("HTTP {key}: {value}"));
        }
        if key_lower == "set-cookie" {
            let cookie = value.split('=').next().unwrap_or("").trim();
            evidence(result, &format!("HTTP cookie name: {cookie}"));
            for (prefix, tech) in [
                ("PHPSESSID", "PHP"),
                ("JSESSIONID", "Java Servlet"),
                ("ASP.NET_SessionId", "ASP.NET"),
            ] {
                if cookie.eq_ignore_ascii_case(prefix) {
                    technology(result, tech, None, &format!("HTTP cookie name: {cookie}"));
                }
            }
        }
        if key_lower == "server" || key_lower == "x-powered-by" {
            for (marker, vendor) in [
                ("nginx", None),
                ("Apache", None),
                ("Microsoft-IIS", Some("Microsoft")),
                ("PHP", None),
                ("OpenResty", None),
                ("Jetty", None),
                ("Express", None),
                ("ASP.NET", Some("Microsoft")),
                ("Caddy", None),
                ("lighttpd", None),
                ("Traefik", None),
                ("Varnish", None),
                ("Cowboy", None),
                ("Werkzeug", None),
                ("gunicorn", None),
                ("uvicorn", None),
            ] {
                if let Some(index) = value
                    .to_ascii_lowercase()
                    .find(&marker.to_ascii_lowercase())
                {
                    let version =
                        version_after(value[index + marker.len()..].trim_start_matches('/'));
                    let shown = if marker.eq_ignore_ascii_case("nginx") {
                        "nginx"
                    } else if marker.eq_ignore_ascii_case("lighttpd") {
                        "lighttpd"
                    } else {
                        marker
                    };
                    product(
                        result,
                        shown,
                        version.as_deref(),
                        &format!("HTTP {key}: {value}"),
                        vendor,
                    );
                }
            }
            let lower = value.to_ascii_lowercase();
            if lower.contains("django") {
                technology(result, "Django", None, &format!("HTTP {key}: {value}"));
            }
            if lower.contains("flask") || lower.contains("werkzeug") {
                technology(result, "Flask", None, &format!("HTTP {key}: {value}"));
            }
            if lower.contains("laravel") {
                technology(result, "Laravel", None, &format!("HTTP {key}: {value}"));
            }
            if lower.contains("passenger") || lower.contains("phusion") {
                technology(
                    result,
                    "Ruby on Rails",
                    None,
                    &format!("HTTP {key}: {value}"),
                );
            }
        }
        if key_lower == "x-generator" || key_lower == "x-powered-by" {
            let lower = value.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("wordpress") {
                let version = version_after(rest.trim_start_matches(['/', ' ']));
                technology(
                    result,
                    "WordPress",
                    version.as_deref(),
                    &format!("HTTP {key}: {value}"),
                );
            }
        }
    }
    if let Some(title) = between_ignore_case(body, "<title>", "</title>") {
        let title = title.trim();
        if !title.is_empty() {
            evidence(
                result,
                &format!(
                    "HTML title: {}",
                    title.chars().take(500).collect::<String>()
                ),
            );
        }
    }
    if let Some(xml) = crate::native_http::feed_body(&data, eof)
        && let Some(row) = crate::native_feed::assess(&xml)
        && !result
            .protocol_checks
            .iter()
            .any(|existing| existing.id == row.id)
    {
        result.protocol_checks.push(row);
    }
    let complete_html = crate::native_http::html_body(&data, eof);
    if let Some(html) = complete_html.as_ref()
        && let Some(row) = crate::native_directory::assess(path, html)
        && !result
            .protocol_checks
            .iter()
            .any(|existing| existing.id == row.id)
    {
        result.protocol_checks.push(row);
    }
    if let Some(html) = complete_html.as_deref()
        && let Some(row) = crate::native_forms::assess(html)
        && !result
            .protocol_checks
            .iter()
            .any(|existing| existing.id == row.id)
    {
        result.protocol_checks.push(row);
    }
    if let Some(html) = complete_html.as_deref()
        && let Some(row) = crate::native_comments::assess(html)
        && !result
            .protocol_checks
            .iter()
            .any(|existing| existing.id == row.id)
    {
        result.protocol_checks.push(row);
    }
    if let Some(html) = complete_html.as_deref() {
        if let Some(row) = crate::native_output_context::assess(path, html)
            && !result.protocol_checks.iter().any(|old| old.id == row.id)
        {
            result.protocol_checks.push(row);
        }
        if let Some(row) = crate::native_agent_document::assess(path, html)
            && !result.protocol_checks.iter().any(|old| old.id == row.id)
        {
            result.protocol_checks.push(row);
        }
        for row in crate::native_web_inventory::html(host, port, scheme, html) {
            if !result.protocol_checks.iter().any(|old| old.id == row.id) {
                result.protocol_checks.push(row);
            }
        }
        for row in crate::native_http_context::html(path, host, port, scheme, html) {
            if !result.protocol_checks.iter().any(|old| old.id == row.id) {
                result.protocol_checks.push(row);
            }
        }
    }
    if let Some(generator) = complete_html.as_deref().and_then(meta_generator) {
        evidence(result, &format!("HTML meta generator: {generator}"));
        if !result
            .protocol_checks
            .iter()
            .any(|row| row.id == "native-http-generator")
        {
            result.protocol_checks.push(crate::protocol_checks::ResultRow {
                id:"native-http-generator".into(),title:"HTML generator advertisement".into(),status:"observed".into(),severity:"info".into(),
                evidence:"An exact generator meta tag was parsed from a complete bounded HTTP 200 HTML response on the selected endpoint/path. Comments, raw-text content and ambiguous/truncated tags were excluded. This advertisement does not verify installed software, version applicability or a vulnerability; no script or returned link was executed".into(),
                recommendation:"Independently verify advertised software and applicable security updates".into(),
                details:std::collections::BTreeMap::from([("Generator advertisement".into(),vec![generator.clone()])]),
            });
        }
        for marker in GENERATOR_MARKERS {
            if generator
                .to_ascii_lowercase()
                .starts_with(&marker.to_ascii_lowercase())
            {
                let version = version_after(&generator[marker.len().min(generator.len())..]);
                technology(
                    result,
                    marker,
                    version.as_deref(),
                    &format!("HTML meta generator: {generator}"),
                );
            }
        }
    }
    for script in script_sources(body) {
        for (marker, tech) in [
            ("/_next/", "Next.js"),
            ("/wp-includes/", "WordPress"),
            ("/wp-content/", "WordPress"),
            ("/sites/default/", "Drupal"),
            ("/static/js/main.", "React"),
            ("vue.", "Vue.js"),
            ("angular", "Angular"),
        ] {
            if script.to_ascii_lowercase().contains(marker) {
                technology(
                    result,
                    tech,
                    None,
                    &format!("HTML script URL contains {marker}: {script}"),
                );
            }
        }
        if let Some(version) = script_library_version(&script, "jquery") {
            technology(
                result,
                "jQuery",
                Some(&version),
                &format!("HTML script URL: {script}"),
            );
        }
        if let Some(version) = script_library_version(&script, "bootstrap") {
            technology(
                result,
                "Bootstrap",
                Some(&version),
                &format!("HTML script URL: {script}"),
            );
        }
        if let Some(version) = script_library_version(&script, "lodash") {
            technology(
                result,
                "lodash",
                Some(&version),
                &format!("HTML script URL: {script}"),
            );
        }
        if let Some(version) = script_library_version(&script, "react") {
            technology(
                result,
                "React",
                Some(&version),
                &format!("HTML script URL: {script}"),
            );
        }
    }
    crate::identification::http(header, body, result);
    if let Some(fid) = &result.fid {
        result.web_fids.insert(
            crate::targets::http_url(scheme, host, port, path),
            fid.clone(),
        );
    }
    Ok(())
}

enum HttpIo {
    Tcp(TcpStream),
    Tls(TlsStream),
}
impl Read for HttpIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}
impl Write for HttpIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

fn read_http(stream: &mut HttpIo, deadline: Instant) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    while data.len() < 65536 && Instant::now() < deadline {
        let mut chunk = [0u8; 4096];
        let capacity = (65536 - data.len()).min(chunk.len());
        match stream.read(&mut chunk[..capacity]) {
            Ok(0) => return (data, true),
            Err(_) => break,
            Ok(size) => data.extend_from_slice(&chunk[..size]),
        }
    }
    (data, false)
}

fn between_ignore_case<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let lower = text.to_ascii_lowercase();
    let from = lower.find(&start.to_ascii_lowercase())? + start.len();
    let to = lower[from..].find(&end.to_ascii_lowercase())? + from;
    Some(&text[from..to])
}

/// Product names accepted from an exact HTML `generator` meta advertisement.
///
/// The list covers Cumo's own families plus the CMS, forum, wiki and shop
/// products that publish a generator tag and carry a vendor version table.
/// A match only names the technology; a version still has to match a catalog
/// version name exactly before any candidate is produced.
const GENERATOR_MARKERS: &[&str] = &[
    // Static-site and application generators.
    "WordPress",
    "Drupal",
    "Joomla",
    "Next.js",
    "Hugo",
    "Ghost",
    "Gatsby",
    "VitePress",
    "Docusaurus",
    "Shopify",
    "Magento",
    // Catalog-backed content platforms.
    "ATutor",
    "AbanteCart",
    "Ampache",
    "Chamilo",
    "Claroline",
    "ClipBucket",
    "Collabtive",
    "Contao",
    "Coppermine",
    "CubeCart",
    "Dolibarr",
    "Dolphin",
    "Dotclear",
    "Elgg",
    "EspoCRM",
    "Family Connections",
    "FluxBB",
    "Form Tools",
    "Frontaccounting",
    "GibbonEdu",
    "Hesk",
    "LimeSurvey",
    "MODX",
    "MediaWiki",
    "Mibew Messenger",
    "Moodle",
    "MyBB",
    "Omeka",
    "Opencart",
    "Osclass",
    "PHP Address Book",
    "PHP-Fusion",
    "Ph7CMS",
    "Piwigo",
    "PmWiki",
    "Podcast Generator",
    "PrestaShop",
    "ProjectSend",
    "Question2Answer",
    "ReviveAdserver",
    "Roundcube",
    "Rukovoditel",
    "Seo Panel",
    "Serendipity",
    "TCExam",
    "TYPO3",
    "Vanilla Forums",
    "WeBid",
    "WebERP",
    "XOOPS",
    "YOURLS",
    "YetiForce CRM",
    "ZenCart",
    "Zenphoto",
    "Zikula",
    "b2evolution",
    "concrete5",
    "e107",
    "osCommerce",
    "osTicket",
    "ownCloud",
    "phpBB",
    "phpList",
    "phpMyFAQ",
    "qdPM",
];

fn meta_generator(body: &str) -> Option<String> {
    crate::native_html::generator(body)
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let position = lower.find(&format!("{name}="))? + name.len() + 1;
    let rest = &tag[position..];
    let quote = rest.chars().next()?;
    if quote == '"' || quote == '\'' {
        rest[1..].split(quote).next().map(str::to_owned)
    } else {
        Some(rest.split_whitespace().next()?.to_owned())
    }
}

fn script_sources(body: &str) -> Vec<String> {
    let lower = body.to_ascii_lowercase();
    let mut sources = Vec::new();
    let mut offset = 0;
    while let Some(found) = lower[offset..].find("<script") {
        let start = offset + found;
        let end = lower[start..]
            .find('>')
            .map(|index| start + index)
            .unwrap_or(lower.len());
        if let Some(src) = attribute(&body[start..end], "src") {
            sources.push(src.chars().take(400).collect());
        }
        offset = end + 1;
        if offset >= lower.len() {
            break;
        }
    }
    sources
}

fn observe_rdp(
    host: &str,
    ip: &str,
    port: u16,
    deadline: Instant,
    result: &mut Fingerprint,
    interface: &str,
) -> Result<(), String> {
    let mut stream = connect(ip, port, deadline, interface)?;
    stream
        .write_all(&crate::native_rdp::negotiation_request(3))
        .map_err(|error| error.to_string())?;
    let raw = receive(&mut stream, 8192, deadline);
    let negotiation = crate::native_rdp::negotiation(&raw, 3)
        .map_err(|_| "No valid RDP X.224 negotiation response observed".to_string())?;
    result.service_name = Some("RDP".into());
    let (value, label, selected) = match negotiation {
        crate::native_rdp::Negotiation::Selected { protocol, .. } => {
            (protocol, "selected security protocol", true)
        }
        crate::native_rdp::Negotiation::Legacy => (0, "selected security protocol", true),
        crate::native_rdp::Negotiation::Rejected(code) => (code, "negotiation failure code", false),
    };
    let proof = format!("RDP X.224 {label}: {value}; response: {}", hex_encode(&raw));
    evidence(result, &proof);
    technology(result, "RDP", None, &proof);
    if selected && matches!(value, 1 | 2 | 8) {
        let secured = TlsStream::wrap_socket(stream, host, false, &[])
            .map_err(|error| format!("{error:?}"))?;
        tls_details(&secured, result, host);
    }
    Ok(())
}

fn tls_details(stream: &TlsStream, result: &mut Fingerprint, host: &str) {
    let (protocol, cipher) = stream.description();
    evidence(result, &format!("TLS protocol: {protocol}"));
    evidence(result, &format!("TLS cipher: {cipher}"));
    technology(
        result,
        "TLS",
        Some(&protocol),
        "Negotiated encrypted connection; certificate verification disabled for inventory",
    );
    let clock = stream.random_time_check();
    if let Some(previous) = result
        .protocol_checks
        .iter_mut()
        .find(|row| row.id == clock.id)
    {
        *previous = clock;
    } else {
        result.protocol_checks.push(clock);
    }
    let exchange = stream.key_exchange_check();
    if let Some(previous) = result
        .protocol_checks
        .iter_mut()
        .find(|row| row.id == exchange.id)
    {
        *previous = exchange;
    } else {
        result.protocol_checks.push(exchange);
    }
    if let Some(cert) = stream.peer_certificate(host) {
        for certificate_check in [
            crate::native_certificate::inventory(&cert.der),
            crate::native_roca::certificate(&cert.der),
        ] {
            if let Some(previous) = result
                .protocol_checks
                .iter_mut()
                .find(|row| row.id == certificate_check.id)
            {
                *previous = certificate_check;
            } else {
                result.protocol_checks.push(certificate_check);
            }
        }
        let info = cert.inventory();
        let hash = info.sha256.clone();
        result.certificate = Some(info);
        evidence(result, &format!("TLS certificate SHA-256: {hash}"));
        if !cert.subject.is_empty() {
            evidence(
                result,
                &format!("TLS certificate subject: {}", cert.subject),
            );
        }
        if !cert.issuer.is_empty() {
            evidence(result, &format!("TLS certificate issuer: {}", cert.issuer));
        }
    }
}

#[cfg(test)]
fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap_or(0))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn oui_vendor(mac: &str, paths: &[&str]) -> Option<String> {
    let first = u8::from_str_radix(mac.get(..2)?, 16).ok()?;
    if first & 3 != 0 {
        return None;
    }
    let prefix = mac.replace([':', '-'], "").to_ascii_uppercase();
    let prefix = prefix.get(..6)?;
    for path in paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let mut remaining = 16 * 1024 * 1024isize;
        for line in text.lines() {
            remaining -= line.len() as isize;
            if remaining < 0 {
                break;
            }
            let mut fields = line.split_whitespace();
            let Some(token) = fields.next() else { continue };
            let compact = token.replace('-', "").to_ascii_uppercase();
            if compact.len() == 6 && compact == prefix {
                if line.contains("(base 16)") || line.contains("(hex)") {
                    return line
                        .split(")")
                        .nth(1)
                        .map(|value| value.trim().chars().take(200).collect());
                }
                return fields
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(200)
                    .collect::<String>()
                    .into();
            }
        }
    }
    None
}

fn neighbor_details(ip: &str, result: &mut Fingerprint) {
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return;
    }
    let output = std::process::Command::new("ip")
        .args(["-j", "neigh", "show", "to", ip])
        .output();
    let Ok(output) = output else {
        result
            .errors
            .push("Local neighbor-cache observation unavailable".into());
        return;
    };
    if !output.status.success() || output.stdout.len() > 65536 {
        result.errors.push("No unique observed MAC in local neighbor cache; remote/routed targets may not expose a MAC".into());
        return;
    }
    let Ok(entries) = serde_json::from_slice::<Vec<serde_json::Value>>(&output.stdout) else {
        result
            .errors
            .push("Local neighbor-cache observation unavailable".into());
        return;
    };
    let mut macs = Vec::new();
    for entry in entries {
        let Some(mac) = entry.get("lladdr").and_then(|value| value.as_str()) else {
            continue;
        };
        let mac = mac.to_ascii_lowercase();
        let destination = entry
            .get("dst")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let states = entry
            .get("state")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let failed = match &states {
            serde_json::Value::String(state) => {
                matches!(state.to_ascii_uppercase().as_str(), "FAILED" | "INCOMPLETE")
            }
            serde_json::Value::Array(items) => items.iter().any(|item| {
                matches!(
                    item.as_str().unwrap_or("").to_ascii_uppercase().as_str(),
                    "FAILED" | "INCOMPLETE"
                )
            }),
            _ => false,
        };
        if destination == ip
            && is_mac(&mac)
            && mac != "00:00:00:00:00:00"
            && !failed
            && !macs.contains(&mac)
        {
            macs.push(mac);
        }
    }
    if macs.len() != 1 {
        result.errors.push("No unique observed MAC in local neighbor cache; remote/routed targets may not expose a MAC".into());
        return;
    }
    let mac = macs.remove(0);
    result.mac_address = Some(mac.clone());
    evidence(
        result,
        &format!(
            "Observed local kernel neighbor-cache MAC for {ip}: {mac}; cache can be stale; no ARP probe sent"
        ),
    );
    let paths = [
        "/usr/share/hwdata/oui.txt",
        "/usr/share/ieee-data/oui.txt",
        "/var/lib/ieee-data/oui.txt",
    ];
    if let Some(vendor) = oui_vendor(&mac, &paths) {
        result.hardware_vendor = Some(vendor.clone());
        evidence(
            result,
            &format!(
                "Network-interface OUI registrant from local database: {vendor}; this does not establish device manufacturer or software vendor"
            ),
        );
    } else {
        result.errors.push("Network-interface OUI vendor unavailable in local databases or MAC is locally administered/multicast".into());
    }
}

fn is_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|ch| ch.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_feed_http_inventory_rejects_incomplete_wrong_mime_and_denied_xml() {
        let xml = "<rss version='2.0'><channel><title>Public</title><link>https://outside.invalid/?private=discarded</link><description>Discarded</description><item/></channel></rss>";
        for (status, mime, extra, expected) in [
            (200, "application/rss+xml", 0, true),
            (200, "application/xml", 0, true),
            (200, "text/xml", 0, true),
            (200, "text/html", 0, false),
            (200, "application/rss+xml", 10, false),
            (403, "application/rss+xml", 0, false),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = Vec::new();
                while !input.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    assert_eq!(socket.read(&mut byte).unwrap(), 1);
                    input.push(byte[0]);
                    assert!(input.len() < 4096);
                }
                assert!(input.starts_with(b"GET /chosen.xml?private=redacted HTTP/1.1\r\n"));
                socket.write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",xml.len()+extra).as_bytes()).unwrap();
                socket.shutdown(std::net::Shutdown::Write).unwrap();
                let mut trailing = Vec::new();
                match socket.read_to_end(&mut trailing) {
                    Ok(_) => (),
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
                    Err(error) => panic!("unexpected socket error: {error}"),
                }
                assert!(trailing.is_empty());
                listener.set_nonblocking(true).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
                );
            });
            let mut result = Fingerprint::default();
            observe_http(
                "fixture.invalid",
                "127.0.0.1",
                port,
                ("http", "/chosen.xml?private=redacted"),
                Instant::now() + Duration::from_secs(2),
                &mut result,
                "",
            )
            .unwrap();
            server.join().unwrap();
            let row = result
                .protocol_checks
                .iter()
                .find(|row| row.id == "native-http-feed");
            assert_eq!(row.is_some(), expected);
            assert_eq!(
                result
                    .protocol_checks
                    .iter()
                    .any(|r| r.id == "native-http-errors"),
                status >= 400
            );
            if let Some(row) = row {
                assert!(crate::protocol_checks::validate(std::slice::from_ref(row)));
            }
        }
    }
    #[test]
    fn directory_index_uses_only_complete_selected_html_get_without_following_entries() {
        let body = "<html><head><title>Index of /scope/</title></head><body><h1>Index of /scope/</h1><pre><a href='../'>Parent</a><a href='report.txt'>Report</a></pre><form method='POST'><input type='hidden' name='csrf_token' value='PRIVATE_TOKEN'></form></body></html>";
        for (status, mime, extra, expected) in [
            (200, "text/html", 0, true),
            (200, "text/html", 20, false),
            (403, "text/html", 0, false),
            (200, "text/plain", 0, false),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(false).unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = Vec::new();
                while !input.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    assert_eq!(socket.read(&mut byte).unwrap(), 1);
                    input.push(byte[0]);
                    assert!(input.len() < 4096);
                }
                assert!(input.starts_with(b"GET /scope/?private=redacted HTTP/1.1\r\n"));
                socket.write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()+extra).as_bytes()).unwrap();
                socket.shutdown(std::net::Shutdown::Write).unwrap();
                let mut trailing = Vec::new();
                match socket.read_to_end(&mut trailing) {
                    Ok(_) => (),
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
                    Err(error) => panic!("unexpected socket error: {error}"),
                }
                assert!(trailing.is_empty());
                listener.set_nonblocking(true).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
                );
            });
            let mut result = Fingerprint::default();
            observe_http(
                "fixture.invalid",
                "127.0.0.1",
                port,
                ("http", "/scope/?private=redacted"),
                Instant::now() + Duration::from_secs(2),
                &mut result,
                "",
            )
            .unwrap();
            server.join().unwrap();
            let row = result
                .protocol_checks
                .iter()
                .find(|row| row.id == "native-http-directory-listing");
            assert_eq!(row.is_some(), expected);
            let forms = result
                .protocol_checks
                .iter()
                .find(|row| row.id == "native-http-form-token-metadata");
            assert_eq!(forms.is_some(), expected);
            if let Some(forms) = forms {
                assert!(
                    !serde_json::to_string(forms)
                        .unwrap()
                        .contains("PRIVATE_TOKEN")
                );
                assert!(crate::protocol_checks::validate(std::slice::from_ref(
                    forms
                )));
            }
            if let Some(row) = row {
                assert_eq!(row.details["Advertised file segments"], ["report.txt"]);
            }
        }
    }
    #[test]
    fn scoped_http_generator_inventory_excludes_inert_and_incomplete_metadata() {
        for (body, extra_length, expected) in [
            ("<meta content='Cumo &amp; test' name = generator>", 0, true),
            (
                "<!-- <meta name=generator content='WordPress 6.8'> -->",
                0,
                false,
            ),
            (
                "<meta name=not-generator content='WordPress 6.8'>",
                0,
                false,
            ),
            ("<meta name=generator content='WordPress 6.8'>", 10, false),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = Vec::new();
                let mut block = [0; 1024];
                while !input.windows(4).any(|part| part == b"\r\n\r\n") {
                    let size = socket.read(&mut block).unwrap();
                    assert!(size > 0 && input.len() < 4096);
                    input.extend(&block[..size]);
                }
                assert!(input.starts_with(b"GET /scoped?fixture=1 HTTP/1.1\r\n"));
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()+extra_length).as_bytes()).unwrap();
            });
            let mut fingerprint = Fingerprint::default();
            observe_http(
                "fixture.invalid",
                "127.0.0.1",
                port,
                ("http", "/scoped?fixture=1"),
                Instant::now() + Duration::from_secs(2),
                &mut fingerprint,
                "",
            )
            .unwrap();
            server.join().unwrap();
            let row = fingerprint
                .protocol_checks
                .iter()
                .find(|row| row.id == "native-http-generator");
            assert_eq!(row.is_some(), expected);
            if let Some(row) = row {
                assert_eq!(row.details["Generator advertisement"], ["Cumo & test"]);
            }
            assert!(
                !fingerprint
                    .technologies
                    .iter()
                    .any(|technology| technology.name == "WordPress")
            );
        }
    }
    use std::{io::Read, net::TcpListener, thread};
    #[test]
    fn enrichment_does_not_ignore_an_invalid_selected_interface() {
        let error = connect(
            "127.0.0.1",
            1,
            Instant::now() + Duration::from_millis(10),
            "bad/interface",
        )
        .unwrap_err();
        assert!(error.contains("interface"), "{error}");
    }

    fn serve(handler: fn(&mut TcpStream)) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut stream in listener.incoming().take(4).flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                handler(&mut stream);
            }
        });
        port
    }

    #[test]
    fn local_oui_rejects_randomized_and_unknown_prefixes() {
        let path = std::env::temp_dir().join(format!("cumo-oui-{}", std::process::id()));
        std::fs::write(&path, "001122 Fixture Interface Vendor\n").unwrap();
        let text = path.to_str().unwrap();
        assert_eq!(
            oui_vendor("00:11:22:33:44:55", &[text]).as_deref(),
            Some("Fixture Interface Vendor")
        );
        assert_eq!(oui_vendor("02:11:22:33:44:55", &[text]), None);
        assert_eq!(oui_vendor("00:99:88:33:44:55", &[text]), None);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets() {
        let http_port = serve(|stream| {
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let body = b"<title>Fixture</title><meta name=\"generator\" content=\"WordPress 6.8\"><script src=\"/_next/static/app.js\"></script>";
            let header = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Powered-By: PHP/8.3\r\nSet-Cookie: PHPSESSID=SECRET_TOKEN; path=/\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header);
            let _ = stream.write_all(body);
        });
        let page = WebPage {
            url: format!("http://fixture.invalid:{http_port}/"),
            scheme: "http".into(),
            status_code: 200,
            content_type: "text/html".into(),
            title: String::new(),
            screenshot: None,
            screenshot_error: None,
            authenticated: false,
        };
        let http = run(
            "fixture.invalid",
            "127.0.0.1",
            http_port,
            "HTTP",
            "",
            &[page],
            "",
        );
        assert_eq!(http.service_name.as_deref(), Some("HTTP"));
        assert_eq!(http.product.as_deref(), Some("nginx"));
        let generator = http
            .protocol_checks
            .iter()
            .find(|row| row.id == "native-http-generator")
            .unwrap();
        assert_eq!(
            generator.details["Generator advertisement"],
            ["WordPress 6.8"]
        );
        assert!(crate::protocol_checks::validate(&http.protocol_checks));
        let names: Vec<&str> = http
            .technologies
            .iter()
            .map(|item| item.name.as_str())
            .collect();
        for name in ["nginx", "PHP", "WordPress", "Next.js"] {
            assert!(names.contains(&name), "{names:?}");
        }
        assert!(
            !serde_json::to_string(&http)
                .unwrap()
                .contains("SECRET_TOKEN")
        );
        assert!(http.vendor.is_none() && http.operating_system.is_none());

        let ssh_port = serve(|stream| {
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n");
        });
        let ssh = run(
            "fixture.invalid",
            "127.0.0.1",
            ssh_port,
            "unknown",
            "",
            &[],
            "",
        );
        assert_eq!(ssh.service_name.as_deref(), Some("SSH"));
        assert_eq!(ssh.product.as_deref(), Some("OpenSSH"));
        assert_eq!(ssh.version.as_deref(), Some("9.6p1"));
        assert!(ssh.operating_system.is_none());

        let labeled = run("fixture.invalid", "127.0.0.1", ssh_port, "RDP", "", &[], "");
        assert_eq!(labeled.service_name.as_deref(), Some("SSH"));

        let smtp_port = serve(|stream| {
            let _ = stream.write_all(b"220 mail.fixture.invalid ESMTP Postfix\r\n");
            let mut request = [0u8; 128];
            if stream.read(&mut request).unwrap_or(0) > 0 && request.starts_with(b"EHLO") {
                let _ = stream.write_all(b"250-mail.fixture.invalid\r\n250 SIZE 1234\r\n");
            }
        });
        let smtp = run(
            "fixture.invalid",
            "127.0.0.1",
            smtp_port,
            "SMTP",
            "",
            &[],
            "",
        );
        assert_eq!(smtp.service_name.as_deref(), Some("SMTP"));
        assert_eq!(smtp.hostname.as_deref(), Some("mail.fixture.invalid"));
        assert_eq!(smtp.product.as_deref(), Some("Postfix"));
        assert!(
            smtp.evidence
                .iter()
                .any(|item| item.contains("SMTP EHLO capabilities:"))
        );

        let ftp_port = serve(|stream| {
            let _ = stream.write_all(b"220 ProFTPD 1.3.8 fixture\r\n");
            let mut request = [0u8; 64];
            let _ = stream.read(&mut request);
        });
        let ftp = run("fixture.invalid", "127.0.0.1", ftp_port, "FTP", "", &[], "");
        assert_eq!(ftp.service_name.as_deref(), Some("FTP"));
        assert_eq!(ftp.version.as_deref(), Some("1.3.8"));
        assert!(ftp.operating_system.is_none());

        let rdp_port = serve(|stream| {
            let mut request = [0u8; 64];
            let size = stream.read(&mut request).unwrap_or(0);
            if &request[..size] == hex_bytes("030000130ee000000000000100080003000000").as_slice() {
                let _ = stream.write_all(&hex_bytes("030000130ed000000000000200080000000000"));
            }
        });
        let rdp = run("fixture.invalid", "127.0.0.1", rdp_port, "RDP", "", &[], "");
        assert_eq!(rdp.service_name.as_deref(), Some("RDP"));
        assert!(
            rdp.evidence
                .iter()
                .any(|item| item.contains("RDP X.224 selected security protocol: 0"))
        );
        assert!(rdp.vendor.is_none());
    }
}

#[cfg(all(test, unix))]
#[path = "native_directory_real_tests.rs"]
mod directory_real_tests;

#[cfg(test)]
mod banner_inventory_tests {
    use super::*;
    use std::io::{Read, Write};
    #[test]
    fn existing_banner_observation_adds_redacted_rows_without_an_extra_connection_or_write() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .write_all(b"200 fixture greeting PRIVATE_DATA\r\n")
                .unwrap();
            assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
        });
        let mut result = Fingerprint::default();
        observe_banner(
            "localhost",
            "127.0.0.1",
            address.port(),
            "unverified",
            Instant::now() + Duration::from_secs(2),
            &mut result,
            "",
        )
        .unwrap();
        server.join().unwrap();
        assert!(
            result
                .protocol_checks
                .iter()
                .any(|r| r.id == "native-banner")
        );
        assert!(
            result
                .protocol_checks
                .iter()
                .any(|r| r.id == "native-fingerprint-strings")
        );
        assert!(crate::protocol_checks::validate(&result.protocol_checks));
        assert!(
            !serde_json::to_string(&result.protocol_checks)
                .unwrap()
                .contains("PRIVATE_DATA")
        );
    }
}
