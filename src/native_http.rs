// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded same-origin HTTP checks. No redirects, credentials, writes or crawling.
use crate::protocol_checks::ResultRow;
use std::{
    io::{Read, Write},
    net::SocketAddr,
    time::{Duration, Instant},
};
/// Upper bound for one discovery page fetch. Dynamic documents (for example a
/// directory index that performs blocking file-system work) can take seconds,
/// while injected probes keep their short clamp. The shared scan deadline still
/// bounds the total.
pub(crate) const CRAWL_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest single discovery body requested. Static bundles and generated pages
/// can exceed the old 32 KiB protocol-probe limit.
pub(crate) const CRAWL_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Some servers emit a stale `Content-Length` for generated pages (notably static
/// directory indexes) and then close the connection after sending the complete
/// document. A bounded shortfall at EOF is therefore accepted so the received
/// bytes can still be analysed; extra bytes are never ignored, and a large or
/// unresolved shortfall still rejects the response.
const MAX_CONTENT_LENGTH_SHORTFALL: usize = 4096;
#[derive(Default)]
struct Response {
    request_wire: Vec<u8>,
    response_wire: Vec<u8>,
    status: u16,
    collected_bytes: usize,
    headers: std::collections::BTreeMap<String, String>,
    body: Vec<u8>,
    cookies: Vec<String>,
    raw_headers: Vec<(String, String)>,
    ambiguous_headers: std::collections::BTreeSet<String>,
    request_time: u64,
    trace_marker: String,
    ipp_request_id: Option<u32>,
    bitcoin_request_id: Option<u32>,
}
pub(crate) struct HeaderMetadata {
    pub status: u16,
    pub headers: std::collections::BTreeMap<String, String>,
    pub ambiguous: std::collections::BTreeSet<String>,
}
pub(crate) fn response_head(bytes: &[u8]) -> Option<HeaderMetadata> {
    let response = parse_message(bytes, true, false)?;
    Some(HeaderMetadata {
        status: response.status,
        headers: response.headers,
        ambiguous: response.ambiguous_headers,
    })
}
pub(crate) fn read_stream_head(
    session: &mut crate::native_wire::Session<'_>,
) -> Result<Vec<u8>, crate::native_wire::Error> {
    let mut bytes = Vec::new();
    while bytes.len() < 16384 {
        bytes.push(session.exact(1)?[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return Ok(bytes);
        }
    }
    Err(crate::native_wire::Error::ByteLimit)
}
pub(crate) fn strict_stream_head(bytes: &[u8]) -> Option<HeaderMetadata> {
    if bytes.len() > 16384
        || !bytes.starts_with(b"HTTP/1.1 ")
        || !bytes.ends_with(b"\r\n\r\n")
        || bytes.iter().enumerate().any(|(index, byte)| match byte {
            b'\n' => index == 0 || bytes[index - 1] != b'\r',
            b'\r' => bytes.get(index + 1) != Some(&b'\n'),
            b'\t' => false,
            _ => byte.is_ascii_control(),
        })
    {
        return None;
    }
    response_head(bytes)
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Head,
    Diagnostic,
    CorsGet,
    CorsAlternateGet,
    CorsOptions,
    RefererHead,
    AgentHead,
    MobileHead,
    Get,
    MetricsGet,
    Options,
    Trace,
    HostlessGet,
    ServiceContent,
    XmlMethods,
    IppPrinters,
    IppJobStates,
    McmpPing,
    McmpDump,
    UpnpDescription,
    SvnProperties,
    SvnCollection,
    CitrixApps,
    CitrixServers,
    WebDavProperties,
    CouchbaseMetadata,
    VpnInit,
    BitcoinRpc,
    EpoMetadata,
    FrontpageOpenService,
    RangeSimpleHead,
    RangeOverlapHead,
    RangeHugeGet,
    MisfortuneCookieGet,
}
impl Method {
    fn head(self) -> bool {
        matches!(
            self,
            Self::Head
                | Self::RefererHead
                | Self::AgentHead
                | Self::MobileHead
                | Self::RangeSimpleHead
                | Self::RangeOverlapHead
        )
    }
    fn wire(self) -> &'static str {
        match self {
            Self::Head
            | Self::RefererHead
            | Self::AgentHead
            | Self::MobileHead
            | Self::RangeSimpleHead
            | Self::RangeOverlapHead => "HEAD",
            Self::Options | Self::CorsOptions => "OPTIONS",
            Self::Diagnostic => "CUMO-METADATA",
            Self::Trace => "TRACE",
            Self::McmpPing => "PING",
            Self::McmpDump => "DUMP",
            Self::SvnProperties | Self::SvnCollection | Self::WebDavProperties => "PROPFIND",
            Self::Get
            | Self::MetricsGet
            | Self::CorsGet
            | Self::CorsAlternateGet
            | Self::HostlessGet
            | Self::UpnpDescription
            | Self::CouchbaseMetadata
            | Self::EpoMetadata
            | Self::RangeHugeGet
            | Self::MisfortuneCookieGet => "GET",
            Self::FrontpageOpenService
            | Self::ServiceContent
            | Self::XmlMethods
            | Self::IppPrinters
            | Self::IppJobStates
            | Self::VpnInit
            | Self::BitcoinRpc
            | Self::CitrixApps
            | Self::CitrixServers => "POST",
        }
    }
}
trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}
pub fn html_body(bytes: &[u8], eof: bool) -> Option<String> {
    let response = parse_message(bytes, false, eof)?;
    if response.status != 200
        || response.ambiguous_headers.contains("content-type")
        || response.ambiguous_headers.contains("content-encoding")
    {
        return None;
    }
    let content_type = response
        .headers
        .get("content-type")?
        .split(';')
        .next()?
        .trim();
    if !content_type.eq_ignore_ascii_case("text/html") {
        return None;
    }
    std::str::from_utf8(&response.body).ok().map(str::to_owned)
}
pub fn feed_body(bytes: &[u8], eof: bool) -> Option<Vec<u8>> {
    let response = parse_message(bytes, false, eof)?;
    if response.status != 200
        || response.ambiguous_headers.contains("content-type")
        || response.ambiguous_headers.contains("content-encoding")
    {
        return None;
    }
    let mime = response
        .headers
        .get("content-type")?
        .split(';')
        .next()?
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "application/rss+xml" | "application/atom+xml" | "application/xml" | "text/xml"
    )
    .then_some(response.body)
}
pub fn context_checks(bytes: &[u8]) -> Vec<ResultRow> {
    parse_message(bytes, true, false)
        .map(|response| {
            crate::native_http_context::headers(
                response.status,
                &response.raw_headers,
                &response.ambiguous_headers,
            )
        })
        .unwrap_or_default()
}
pub fn jsonp_check(path: &str, bytes: &[u8], eof: bool) -> Option<ResultRow> {
    let response = parse_message(bytes, false, eof)?;
    if response.status != 200
        || response.ambiguous_headers.contains("content-type")
        || response.ambiguous_headers.contains("content-encoding")
    {
        return None;
    }
    let mime = response
        .headers
        .get("content-type")?
        .split(';')
        .next()?
        .trim();
    if !matches!(
        mime.to_ascii_lowercase().as_str(),
        "application/javascript" | "text/javascript"
    ) {
        return None;
    }
    crate::native_http_context::jsonp(path, &response.body)
}
#[cfg(test)]
fn parse(bytes: &[u8]) -> Option<Response> {
    parse_message(bytes, false, true)
}
fn parse_message(bytes: &[u8], header_only: bool, eof: bool) -> Option<Response> {
    parse_message_bounded(bytes, header_only, eof, 32768)
}
fn parse_message_bounded(
    bytes: &[u8],
    header_only: bool,
    eof: bool,
    body_limit: usize,
) -> Option<Response> {
    parse_message_bounded_with(bytes, header_only, eof, body_limit, false, false)
}
/// `accept_short_body` allows a bounded `Content-Length` shortfall at EOF for
/// discovery page fetches; probes and protocol sessions stay strict.
/// `truncate_body` keeps the first `body_limit` body bytes of a larger, otherwise
/// well-framed response instead of rejecting it.
fn parse_message_bounded_with(
    bytes: &[u8],
    header_only: bool,
    eof: bool,
    body_limit: usize,
    accept_short_body: bool,
    truncate_body: bool,
) -> Option<Response> {
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    if end > 16384 {
        return None;
    }
    let head = &bytes[..end];
    if head.iter().enumerate().any(|(index, byte)| match byte {
        b'\r' => head.get(index + 1) != Some(&b'\n'),
        b'\n' => index == 0 || head[index - 1] != b'\r',
        _ => false,
    }) {
        return None;
    }
    let headers = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = headers.split("\r\n");
    let first = lines.next()?;
    let mut status = first.split_whitespace();
    if !matches!(status.next()?, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }
    let code = status.next()?.parse::<u16>().ok()?;
    if !(200..=599).contains(&code) {
        return None;
    }
    let mut fields: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut cookies = Vec::new();
    let mut raw_headers = Vec::new();
    let mut ambiguous_headers = std::collections::BTreeSet::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.len() > 100
            || name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        if raw_headers.len() >= 128
            || value.len() > 8192
            || value.chars().any(|c| c.is_control() && c != '\t')
        {
            return None;
        }
        raw_headers.push((name.clone(), value.to_owned()));
        if name == "set-cookie" {
            if cookies.len() >= 16 {
                return None;
            }
            cookies.push(value.to_owned());
            continue;
        }
        if ambiguous_headers.contains(&name) {
            continue;
        }
        if let Some(previous) = fields.get_mut(&name) {
            if [
                "allow",
                "www-authenticate",
                "vary",
                "cache-control",
                "server",
                "via",
            ]
            .contains(&name.as_str())
            {
                previous.push_str(", ");
                previous.push_str(value);
            } else {
                fields.remove(&name);
                ambiguous_headers.insert(name);
            }
        } else {
            fields.insert(name, value.to_owned());
        }
    }
    let mut body = bytes[end + 4..].to_vec();
    if header_only || matches!(code, 204 | 304) {
        body.clear();
    } else if ambiguous_headers.contains("content-length")
        || ambiguous_headers.contains("transfer-encoding")
        || (fields.contains_key("content-length") && fields.contains_key("transfer-encoding"))
    {
        return None;
    } else if let Some(encoding) = fields.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return None;
        }
        let mut input = body.as_slice();
        let mut out = Vec::new();
        loop {
            let line = input.windows(2).position(|w| w == b"\r\n")?;
            if line > 1024 {
                return None;
            }
            let size_text = std::str::from_utf8(&input[..line])
                .ok()?
                .split(';')
                .next()?;
            if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let size = usize::from_str_radix(size_text, 16).ok()?;
            input = &input[line + 2..];
            let room = body_limit.saturating_sub(out.len());
            if truncate_body && size > room {
                out.extend_from_slice(input.get(..room)?);
                break;
            }
            if size == 0 {
                let mut count = 0;
                let mut total = 0;
                loop {
                    let end = input.windows(2).position(|w| w == b"\r\n")?;
                    if end == 0 {
                        input = &input[2..];
                        break;
                    }
                    count += 1;
                    total += end + 2;
                    if count > 32 || total > 8192 {
                        return None;
                    }
                    let trailer = std::str::from_utf8(&input[..end]).ok()?;
                    let (name, value) = trailer.split_once(':')?;
                    if name.is_empty()
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        || value.chars().any(|c| c.is_control() && c != '\t')
                        || [
                            "content-length",
                            "transfer-encoding",
                            "content-encoding",
                            "host",
                        ]
                        .iter()
                        .any(|field| name.eq_ignore_ascii_case(field))
                    {
                        return None;
                    }
                    input = &input[end + 2..];
                }
                if !input.is_empty() {
                    return None;
                }
                break;
            }
            if size > body_limit.saturating_sub(out.len())
                || input.len() < size.saturating_add(2)
                || input[size..size + 2] != *b"\r\n"
            {
                return None;
            }
            out.extend_from_slice(&input[..size]);
            input = &input[size + 2..];
        }
        body = out;
    } else if let Some(length) = fields.get("content-length") {
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let length = length.parse::<usize>().ok()?;
        if truncate_body && length > body_limit && body.len() >= body_limit {
            body.truncate(body_limit);
        } else if length > body_limit
            || (body.len() != length
                && !(accept_short_body
                    && eof
                    && body.len() < length
                    && length - body.len() <= MAX_CONTENT_LENGTH_SHORTFALL))
        {
            return None;
        }
    } else if truncate_body && body.len() >= body_limit {
        body.truncate(body_limit);
    } else if !eof || body.len() > body_limit {
        return None;
    }
    let collected_bytes = body.len();
    if ambiguous_headers.contains("content-encoding")
        || fields
            .get("content-encoding")
            .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        body.clear();
    }
    Some(Response {
        request_wire: Vec::new(),
        response_wire: Vec::new(),
        status: code,
        collected_bytes,
        headers: fields,
        body,
        cookies,
        raw_headers,
        ambiguous_headers,
        request_time: 0,
        trace_marker: String::new(),
        ipp_request_id: None,
        bitcoin_request_id: None,
    })
}
#[allow(clippy::too_many_arguments)]
fn request(
    address: SocketAddr,
    target: &crate::targets::Target,
    scheme: &str,
    interface: &str,
    request_target: (Method, &str, bool, bool),
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    accept_short_body: bool,
) -> Result<Response, String> {
    let body_limit = if request_target.0 == Method::MetricsGet {
        1_048_576
    } else {
        32768
    };
    request_with_budget(
        address,
        target,
        scheme,
        interface,
        request_target,
        RequestBudget {
            timeout,
            connect_timeout: timeout,
            body_limit,
            accept_short_body,
            truncate_body: false,
            extra_headers: String::new(),
        },
        active,
    )
}
struct RequestBudget {
    timeout: Duration,
    connect_timeout: Duration,
    body_limit: usize,
    /// Discovery pages tolerate a small `Content-Length` shortfall at EOF;
    /// probes use the default strict parsing.
    accept_short_body: bool,
    /// Active scanner probes keep a bounded body prefix instead of failing.
    truncate_body: bool,
    extra_headers: String,
}
fn request_with_budget(
    address: SocketAddr,
    target: &crate::targets::Target,
    scheme: &str,
    interface: &str,
    request_target: (Method, &str, bool, bool),
    budget: RequestBudget,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, String> {
    let _operation = crate::scan_runtime::live::operation()?;
    let timeout = budget.timeout;
    let deadline = Instant::now() + timeout;
    if !active() {
        return Err("HTTP diagnostic cancelled".into());
    }
    let (method, path, origin, ntlm) = request_target;
    let socket = crate::net_policy::tcp_connect(address, budget.connect_timeout, interface)?;
    let control = socket.try_clone().map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let mut io: Box<dyn Io> = if scheme == "https" {
        Box::new(
            crate::tls::TlsStream::wrap_socket_cancellable(
                socket,
                &target.host,
                deadline,
                &mut *active,
            )
            .map_err(|_| "TLS inventory handshake failed")?,
        )
    } else {
        Box::new(socket)
    };
    if path.contains(['\r', '\n', ' '])
        || !path.starts_with('/')
        || target.host.contains(['\r', '\n'])
    {
        return Err("Invalid pinned HTTP request target".into());
    }
    let host = crate::targets::authority(&target.host);
    let origin = if method == Method::CorsAlternateGet {
        "Origin: https://cumo-alternate.invalid\r\n"
    } else if origin || matches!(method, Method::CorsGet | Method::CorsOptions) {
        "Origin: https://cumo.invalid\r\n"
    } else {
        ""
    };
    let diagnostic = if method == Method::CorsOptions {
        "Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: X-Cumo-Metadata\r\n"
    } else if method == Method::RefererHead {
        "Referer: https://cumo-referrer.invalid/\r\n"
    } else {
        ""
    };
    let agent = if method == Method::MobileHead {
        crate::native_mobile::AGENT
    } else if method == Method::EpoMetadata {
        crate::native_epo::AGENT
    } else if method == Method::AgentHead {
        "Cumo-Compatibility/0.1"
    } else {
        "Cumo/0.1"
    };
    let authorization = if ntlm {
        format!(
            "Authorization: NTLM {}\r\n",
            crate::digest::base64_encode(&crate::auth_attempt::ntlm_type1())
        )
    } else {
        String::new()
    };
    let bitcoin_query = if method == Method::BitcoinRpc {
        Some(crate::native_bitcoin_rpc::query().ok_or("RPC request ID unavailable")?)
    } else {
        None
    };
    let mut trace_marker = String::new();
    if method == Method::Trace {
        let mut nonce = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut nonce))
            .map_err(|_| "Diagnostic marker generation failed")?;
        trace_marker = nonce.iter().map(|b| format!("{b:02x}")).collect();
    }
    let marker_header = if trace_marker.is_empty() {
        String::new()
    } else {
        format!("X-Cumo-Trace: {trace_marker}\r\n")
    };
    let ipp_query = if method == Method::IppPrinters {
        Some(crate::native_ipp::request().map_err(|error| error.reason().to_owned())?)
    } else if method == Method::IppJobStates {
        Some(
            crate::native_ipp_jobs::request(&crate::native_ipp_jobs::Scope {
                host: &target.host,
                port: address.port(),
                secure: scheme == "https",
            })
            .map_err(|error| error.reason().to_owned())?,
        )
    } else {
        None
    };
    let (content_headers, content) = if method == Method::ServiceContent {
        (
            format!(
                "Content-Type: text/xml; charset=utf-8\r\nSOAPAction: \"urn:vim25/6.5\"\r\nContent-Length: {}\r\n",
                crate::native_vim::BODY.len()
            ),
            crate::native_vim::BODY.as_bytes(),
        )
    } else if method == Method::FrontpageOpenService {
        const BODY: &[u8] = b"method=open+service%3A6.0.2.8165&service_name=%2F";
        (
            format!(
                "Content-Type: application/x-www-form-urlencoded\r\nX-Vermeer-Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                BODY.len()
            ),
            BODY,
        )
    } else if method == Method::XmlMethods {
        (
            format!(
                "Content-Type: text/xml\r\nContent-Length: {}\r\n",
                crate::native_xmlrpc::BODY.len()
            ),
            crate::native_xmlrpc::BODY.as_bytes(),
        )
    } else if method == Method::VpnInit {
        (
            format!(
                "Content-Type: text/xml; charset=utf-8\r\nX-Aggregate-Auth: 1\r\nX-Transcend-Version: 1\r\nContent-Length: {}\r\n",
                crate::native_vpn_init::BODY.len()
            ),
            crate::native_vpn_init::BODY.as_bytes(),
        )
    } else if matches!(method, Method::CitrixApps | Method::CitrixServers) {
        let body = if method == Method::CitrixApps {
            crate::native_citrix_xml::APPS
        } else {
            crate::native_citrix_xml::SERVERS
        };
        (
            format!(
                "Content-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n",
                body.len()
            ),
            body.as_bytes(),
        )
    } else if matches!(method, Method::WebDavProperties | Method::SvnCollection) {
        (
            format!(
                "Depth: 1\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n",
                crate::native_webdav::BODY.len()
            ),
            crate::native_webdav::BODY.as_bytes(),
        )
    } else if let Some(query) = &bitcoin_query {
        (
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                query.body.len()
            ),
            query.body.as_slice(),
        )
    } else if method == Method::SvnProperties {
        (
            format!(
                "Depth: 0\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n",
                crate::native_svn::BODY.len()
            ),
            crate::native_svn::BODY.as_bytes(),
        )
    } else if let Some(query) = &ipp_query {
        (
            format!(
                "Content-Type: application/ipp\r\nContent-Length: {}\r\n",
                query.body.len()
            ),
            query.body.as_slice(),
        )
    } else if method == Method::RangeSimpleHead {
        ("Range: bytes=0-100\r\n".into(), &[][..])
    } else if method == Method::RangeOverlapHead {
        (
            "Range: bytes=1-0,0-0,1-1,2-2,3-3,4-4,5-5,6-6,7-7,8-8,9-9,10-10\r\n".into(),
            &[][..],
        )
    } else if method == Method::RangeHugeGet {
        ("Range: bytes=0-18446744073709551615\r\n".into(), &[][..])
    } else if method == Method::MisfortuneCookieGet {
        (
            "Cookie: C107373883=/cumo_misfortune_probe\r\n".into(),
            &[][..],
        )
    } else {
        (
            if matches!(method, Method::McmpPing | Method::McmpDump) {
                "Content-Length: 0\r\n".into()
            } else {
                String::new()
            },
            &[][..],
        )
    };
    let wire = if method == Method::HostlessGet {
        format!(
            "GET {path} HTTP/1.0\r\nUser-Agent: {agent}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{} {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: {agent}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n{origin}{diagnostic}{authorization}{marker_header}{content_headers}{}\r\n",
            method.wire(),
            address.port(),
            budget.extra_headers
        )
    };
    let mut wire = wire.into_bytes();
    wire.extend_from_slice(content);
    let request_time = crate::store::now();
    if !active() || Instant::now() >= deadline {
        return Err("HTTP diagnostic cancelled or expired".into());
    }
    control
        .set_write_timeout(Some(
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))
        .map_err(|e| e.to_string())?;
    io.write_all(&wire).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    let mut eof = false;
    let mut block = [0u8; 4096];
    let body_limit = budget.body_limit;
    let wire_limit = body_limit + 16384;
    while bytes.len() < wire_limit && Instant::now() < deadline && active() {
        control
            .set_read_timeout(Some(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50))
                    .max(Duration::from_millis(1)),
            ))
            .map_err(|e| e.to_string())?;
        let n = match io.read(&mut block[..(wire_limit - bytes.len()).min(4096)]) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        if n == 0 {
            eof = true;
            break;
        }
        bytes.extend_from_slice(&block[..n]);
        if method.head() && bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if parse_message_bounded_with(
            &bytes,
            false,
            false,
            body_limit,
            budget.accept_short_body,
            budget.truncate_body,
        )
        .is_some()
        {
            break;
        }
    }
    if !active() {
        return Err("HTTP diagnostic cancelled".into());
    }
    let mut response = parse_message_bounded_with(
        &bytes,
        method.head(),
        eof,
        body_limit,
        budget.accept_short_body,
        budget.truncate_body,
    )
    .ok_or("HTTP response was incomplete or exceeded parser bounds")?;
    response.request_wire = wire;
    response.response_wire = bytes;
    response.request_time = request_time;
    response.trace_marker = trace_marker;
    response.ipp_request_id = ipp_query.map(|query| query.id);
    response.bitcoin_request_id = bitcoin_query.map(|query| query.id);
    Ok(response)
}
pub(crate) struct SelectedResource {
    pub status: u16,
    pub mime: Option<String>,
    pub location: Option<String>,
    pub body: Vec<u8>,
}
pub(crate) fn selected_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    body: bool,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<SelectedResource, crate::native_wire::Error> {
    use crate::native_wire::Error;
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Deadline)?;
    let target = crate::targets::Target {
        host: endpoint.host.into(),
        scheme: Some(if endpoint.tls { "https" } else { "http" }.into()),
        port: Some(endpoint.address.port()),
        path: path.into(),
    };
    let response = request(
        endpoint.address,
        &target,
        if endpoint.tls { "https" } else { "http" },
        endpoint.interface,
        (
            if body { Method::Get } else { Method::Head },
            path,
            false,
            false,
        ),
        remaining.min(Duration::from_millis(350)),
        active,
        false,
    )
    .map_err(|_| Error::InvalidResponse)?;
    Ok(SelectedResource {
        status: response.status,
        mime: (!response.ambiguous_headers.contains("content-type"))
            .then(|| response.headers.get("content-type").cloned())
            .flatten(),
        location: (!response.ambiguous_headers.contains("location")
            && response
                .raw_headers
                .iter()
                .filter(|(name, _)| name == "location")
                .count()
                == 1)
            .then(|| response.headers.get("location").cloned())
            .flatten(),
        body: response.body,
    })
}
/// Exporter metadata permits a larger complete text response without widening
/// the ordinary HTTP API/parser limits.
pub(crate) fn selected_metrics(
    endpoint: crate::native_wire::Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<SelectedResource, crate::native_wire::Error> {
    use crate::native_wire::Error;
    if !endpoint.is_unicast() || !active() {
        return Err(Error::Cancelled);
    }
    let target = crate::targets::Target {
        host: endpoint.host.into(),
        scheme: Some(if endpoint.tls { "https" } else { "http" }.into()),
        port: Some(endpoint.address.port()),
        path: "/metrics".into(),
    };
    let budget = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?;
    let response = request(
        endpoint.address,
        &target,
        if endpoint.tls { "https" } else { "http" },
        endpoint.interface,
        (Method::MetricsGet, "/metrics", false, false),
        budget,
        active,
        false,
    )
    .map_err(|_| Error::InvalidResponse)?;
    Ok(SelectedResource {
        status: response.status,
        mime: response.headers.get("content-type").cloned(),
        location: None,
        body: response.body,
    })
}

/// Only these fixed SOAP operations are sent; arbitrary SOAP bodies are not accepted.
pub(crate) fn sap_control_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    action: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<SelectedResource, crate::native_wire::Error> {
    use crate::native_wire::{Error, Session};
    if !endpoint.is_unicast()
        || !["GetVersionInfo", "GetInstanceProperties", "GetProcessList"].contains(&action)
        || crate::native_http_resources::validate_paths(&[path.to_owned()]).is_err()
        || endpoint.host.contains(['\r', '\n'])
    {
        return Err(Error::InvalidResponse);
    }
    let body = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><{action} xmlns=\"urn:SAPControl\"/></s:Body></s:Envelope>"
    );
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=utf-8\r\nSOAPAction: \"\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        crate::targets::authority(endpoint.host),
        endpoint.address.port(),
        body.len()
    );
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(request.as_bytes())?;
    let bytes = session.read_to_eof(32768)?;
    let response = parse_message(&bytes, false, true).ok_or(Error::InvalidResponse)?;
    Ok(SelectedResource {
        status: response.status,
        mime: response.headers.get("content-type").cloned(),
        location: None,
        body: response.body,
    })
}

/// Bounded read-only workflow response. Raw values stay in memory until projection.
pub(crate) struct WorkflowResponse {
    pub request_wire: Vec<u8>,
    pub response_wire: Vec<u8>,
    pub collected_bytes: usize,
    pub status: u16,
    pub headers: std::collections::BTreeMap<String, String>,
    pub ambiguous: std::collections::BTreeSet<String>,
    pub cookies: Vec<String>,
    pub body: Vec<u8>,
}
/// Explicit session traffic. Credentials are supplied only after endpoint/scope validation.
pub(crate) struct CredentialRequest<'a> {
    pub path: &'a str,
    pub method: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub content_type: &'a str,
}
/// Names reserved by this transport or by message framing. Declaring them would
/// duplicate derived headers, enable request smuggling or let a step take over
/// cookie/origin handling that the session runtime owns.
const RESERVED_CREDENTIAL_HEADERS: [&str; 18] = [
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "cookie",
    "origin",
    "user-agent",
    "accept-encoding",
];
/// Operators declare step headers explicitly, so any bounded lowercase HTTP
/// field name is accepted unless it is reserved above.
/// Only the exact canonical multipart content type emitted by the session permit is
/// forwarded. Files, extra parameters and non-token boundaries never reach framing.
pub(crate) fn canonical_multipart_content_type(value: &str) -> bool {
    let Some(boundary) = value.strip_prefix("multipart/form-data; boundary=") else {
        return false;
    };
    (!boundary.is_empty() && boundary.len() <= 70 && !boundary.ends_with(' '))
        && boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
}

pub(crate) fn credential_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
        && !RESERVED_CREDENTIAL_HEADERS.contains(&name)
}
pub(crate) fn credential_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    request: CredentialRequest<'_>,
    ca_pem: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    credential_request(endpoint, request, 32768, false, ca_pem, deadline, active)
}
/// Canonical crawler GETs may carry an admitted query and an explicit asset bound.
pub(crate) fn credential_discovery_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    request: CredentialRequest<'_>,
    body_limit: usize,
    ca_pem: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    if request.method != "GET" {
        return Err(crate::native_wire::Error::InvalidResponse);
    }
    credential_request(
        endpoint, request, body_limit, true, ca_pem, deadline, active,
    )
}
fn credential_request(
    endpoint: crate::native_wire::Endpoint<'_>,
    request: CredentialRequest<'_>,
    body_limit: usize,
    discovery: bool,
    ca_pem: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    use crate::native_wire::{Error, Session};
    let host = crate::targets::Target::parse(endpoint.host)
        .map_err(|_| Error::InvalidResponse)?
        .host;
    if !endpoint.is_unicast()
        || !(1024..=2097152).contains(&body_limit)
        || if discovery {
            !crate::web_scanner::valid_session_request(request.path)
        } else {
            !crate::web_assessment::valid_path(request.path)
        }
        || !["GET", "POST"].contains(&request.method)
        || (request.method == "GET"
            && (!request.body.is_empty() || !request.content_type.is_empty()))
        || (request.method == "POST" && request.content_type.is_empty())
        || !(["", "application/json", "application/x-www-form-urlencoded"]
            .contains(&request.content_type)
            || canonical_multipart_content_type(request.content_type))
        || request.body.len() > 8192
        || request.headers.len() > 4
        || request.headers.iter().any(|(name, value)| {
            !(credential_header_name(name) || name == "cookie" || name == "origin")
                || (name == "origin"
                    && (request.method != "POST"
                        || *value
                            != crate::targets::http_origin(
                                if endpoint.tls { "https" } else { "http" },
                                endpoint.host,
                                endpoint.address.port(),
                            )))
                || value.len() > 8192
                || value.bytes().any(|b| !b.is_ascii_graphic() && b != b' ')
        })
        || request
            .headers
            .iter()
            .map(|h| &h.0)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != request.headers.len()
        || (!endpoint.tls
            && (!endpoint.address.ip().is_loopback()
                || !host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())))
    {
        return Err(Error::InvalidResponse);
    }
    let mut bytes = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        request.method,
        request.path,
        crate::targets::authority(&host),
        endpoint.address.port()
    );
    for (name, value) in request.headers {
        bytes.push_str(&format!("{name}: {value}\r\n"));
    }
    if request.method == "POST" {
        bytes.push_str(&format!(
            "Content-Type: {}\r\nContent-Length: {}\r\n",
            request.content_type,
            request.body.len()
        ));
    }
    bytes.push_str("\r\n");
    if bytes.len() + request.body.len() > 16384 {
        return Err(Error::ByteLimit);
    }
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let mut io = Session::connect_http(endpoint, ca_pem, body_limit, deadline, active)?;
    io.send(bytes.as_bytes())?;
    if !request.body.is_empty() {
        io.send(request.body)?;
    }
    let mut request_wire = bytes.as_bytes().to_vec();
    request_wire.extend_from_slice(request.body);
    let mut bytes = Vec::new();
    let response = loop {
        if let Some(response) = parse_message_bounded(&bytes, false, false, body_limit) {
            break response;
        }
        if bytes.len() >= body_limit + 16384 {
            return Err(Error::ByteLimit);
        }
        match io.chunk((body_limit + 16384 - bytes.len()).min(8192)) {
            Ok(block) => bytes.extend_from_slice(&block),
            Err(Error::InvalidResponse) => {
                break parse_message_bounded(&bytes, false, true, body_limit)
                    .ok_or(Error::InvalidResponse)?;
            }
            Err(error) => return Err(error),
        }
    };
    drop(io);
    if !active() {
        return Err(Error::Cancelled);
    }
    if !response.ambiguous_headers.is_empty()
        || response
            .headers
            .get("content-encoding")
            .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(WorkflowResponse {
        request_wire,
        response_wire: bytes,
        collected_bytes: response.collected_bytes,
        status: response.status,
        headers: response.headers,
        ambiguous: response.ambiguous_headers,
        cookies: response.cookies,
        body: response.body,
    })
}
pub(crate) fn workflow_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    method: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    use crate::native_wire::Error;
    if !endpoint.is_unicast()
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 1024
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || path.contains(['#', '\\'])
    {
        return Err(Error::InvalidResponse);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    let budget = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?;
    let method = match method {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "HEAD-range-simple" => Method::RangeSimpleHead,
        "HEAD-range-overlap" => Method::RangeOverlapHead,
        "GET-range-huge" => Method::RangeHugeGet,
        "GET-misfortune-cookie" => Method::MisfortuneCookieGet,
        "PROPFIND" => Method::WebDavProperties,
        "OPTIONS" => Method::Options,
        "CUMO-METADATA" => Method::Diagnostic,
        "OPTIONS-origin" => Method::CorsOptions,
        "GET-origin" => Method::CorsGet,
        "GET-alternate-origin" => Method::CorsAlternateGet,
        _ => return Err(Error::InvalidResponse),
    };
    workflow_request(endpoint, path, method, budget, active)
}
/// Read-only screenshot broker: caller pins peer and checks origin before each request.
pub(crate) struct CaptureResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub wire_bytes: usize,
    pub body: Vec<u8>,
}

pub(crate) fn capture_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    headers: &[(String, String)],
    deadline: Instant,
) -> Result<CaptureResponse, String> {
    if !endpoint.is_unicast()
        || path.len() > 1024
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || headers.len() > 2
        || headers.iter().any(|(name, value)| {
            !["cookie", "authorization"].contains(&name.as_str())
                || value.len() > 8192
                || value.bytes().any(|b| b.is_ascii_control())
        })
    {
        return Err("Unsupported screenshot request".into());
    }
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .ok_or("Capture deadline expired")?
        .min(Duration::from_secs(3));
    let target = crate::targets::Target {
        host: endpoint.host.into(),
        scheme: Some(if endpoint.tls { "https" } else { "http" }.into()),
        port: Some(endpoint.address.port()),
        path: path.into(),
    };
    let response = request_with_budget(
        endpoint.address,
        &target,
        if endpoint.tls { "https" } else { "http" },
        "",
        (Method::Get, path, false, false),
        RequestBudget {
            timeout,
            connect_timeout: timeout.min(Duration::from_secs(1)),
            body_limit: 2097152,
            accept_short_body: false,
            truncate_body: false,
            extra_headers: headers
                .iter()
                .map(|(n, v)| format!("{n}: {v}\r\n"))
                .collect(),
        },
        &mut || Instant::now() < deadline,
    )?;
    // Preserve repeatable policy headers for Chromium. Keep rejecting
    // ambiguous framing, redirects and any other ambiguous header.
    if response.ambiguous_headers.iter().any(|name| {
        !matches!(
            name.as_str(),
            "x-frame-options" | "content-security-policy" | "content-security-policy-report-only"
        )
    }) || response
        .headers
        .get("content-encoding")
        .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
    {
        return Err("Unsupported screenshot response framing".into());
    }
    Ok(CaptureResponse {
        wire_bytes: response.response_wire.len(),
        status: response.status,
        headers: response
            .headers
            .into_iter()
            .chain(response.raw_headers.into_iter().filter(|(name, _)| {
                name == "set-cookie" || response.ambiguous_headers.contains(name)
            }))
            .collect(),
        body: response.body,
    })
}
/// Explicit browser-asset budget; existing workflow/protocol ceilings remain unchanged.
pub(crate) fn browser_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    body_limit: usize,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    page_resource(endpoint, path, body_limit, false, deadline, active)
}
/// Active web-scanner probe: the strict browser-resource framing and
/// [`CRAWL_TIMEOUT`] clamp, but an oversized body keeps its `body_limit` prefix
/// instead of failing the exchange.
pub(crate) fn probe_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    body_limit: usize,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    page_resource(endpoint, path, body_limit, true, deadline, active)
}
fn page_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    body_limit: usize,
    probe: bool,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    use crate::native_wire::Error;
    if !endpoint.is_unicast()
        || !(1024..=2097152).contains(&body_limit)
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 1024
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || path.contains(['#', '\\'])
    {
        return Err(Error::InvalidResponse);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?
        .min(CRAWL_TIMEOUT);
    let target = crate::targets::Target {
        host: endpoint.host.into(),
        scheme: Some(if endpoint.tls { "https" } else { "http" }.into()),
        port: Some(endpoint.address.port()),
        path: path.into(),
    };
    let response = request_with_budget(
        endpoint.address,
        &target,
        if endpoint.tls { "https" } else { "http" },
        endpoint.interface,
        (Method::Get, path, false, false),
        RequestBudget {
            timeout,
            connect_timeout: timeout.min(Duration::from_millis(if probe { 1000 } else { 250 })),
            body_limit,
            accept_short_body: false,
            truncate_body: probe,
            extra_headers: String::new(),
        },
        active,
    )
    .map_err(|_| {
        if !active() {
            Error::Cancelled
        } else if Instant::now() >= deadline {
            Error::Deadline
        } else {
            Error::InvalidResponse
        }
    })?;
    Ok(WorkflowResponse {
        request_wire: response.request_wire,
        response_wire: response.response_wire,
        collected_bytes: response.collected_bytes,
        status: response.status,
        headers: response.headers,
        ambiguous: response.ambiguous_headers,
        cookies: response.cookies,
        body: response.body,
    })
}
/// This fixed read-only RPC cannot be used to submit arbitrary author commands.
pub(crate) fn frontpage_open_service(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    use crate::native_wire::Error;
    if !endpoint.is_unicast() || path != "/_vti_bin/_vti_aut/author.dll" {
        return Err(Error::InvalidResponse);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    let budget = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?;
    workflow_request(endpoint, path, Method::FrontpageOpenService, budget, active)
}
fn workflow_request(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    method: Method,
    budget: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    workflow_request_capped(
        endpoint,
        path,
        method,
        budget,
        Duration::from_millis(350),
        false,
        active,
    )
}

/// A discovery GET for a page the crawler intends to analyse. Page documents are
/// generated dynamically and may be materially slower than a static asset; a
/// directory index that performs blocking file-system work can take seconds.
/// Protocol workflows keep the short 350 ms clamp, while discovery may use up to
/// [`CRAWL_TIMEOUT`] or the remaining shared deadline, whichever is smaller.
pub(crate) fn crawl_resource(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    body_limit: usize,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    use crate::native_wire::Error;
    if !endpoint.is_unicast()
        || !(1024..=CRAWL_BODY_LIMIT).contains(&body_limit)
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 1024
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || path.contains(['#', '\\'])
    {
        return Err(Error::InvalidResponse);
    }
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Deadline)?
        .min(CRAWL_TIMEOUT);
    let target = crate::targets::Target {
        host: endpoint.host.into(),
        scheme: Some(if endpoint.tls { "https" } else { "http" }.into()),
        port: Some(endpoint.address.port()),
        path: path.into(),
    };
    let response = request_with_budget(
        endpoint.address,
        &target,
        if endpoint.tls { "https" } else { "http" },
        endpoint.interface,
        (Method::Get, path, false, false),
        RequestBudget {
            timeout,
            connect_timeout: timeout.min(Duration::from_millis(250)),
            body_limit,
            accept_short_body: true,
            truncate_body: false,
            extra_headers: String::new(),
        },
        active,
    )
    .map_err(|_| Error::InvalidResponse)?;
    if !active() {
        return Err(Error::Cancelled);
    }
    Ok(WorkflowResponse {
        request_wire: response.request_wire,
        response_wire: response.response_wire,
        collected_bytes: response.collected_bytes,
        status: response.status,
        headers: response.headers,
        ambiguous: response.ambiguous_headers,
        cookies: response.cookies,
        body: response.body,
    })
}

fn workflow_request_capped(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    method: Method,
    budget: Duration,
    cap: Duration,
    accept_short_body: bool,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, crate::native_wire::Error> {
    use crate::native_wire::Error;
    let target = crate::targets::Target {
        host: endpoint.host.into(),
        scheme: Some(if endpoint.tls { "https" } else { "http" }.into()),
        port: Some(endpoint.address.port()),
        path: path.into(),
    };
    let response = request(
        endpoint.address,
        &target,
        if endpoint.tls { "https" } else { "http" },
        endpoint.interface,
        (method, path, false, false),
        budget.min(cap),
        active,
        accept_short_body,
    )
    .map_err(|_| Error::InvalidResponse)?;
    if !active() {
        return Err(Error::Cancelled);
    }
    Ok(WorkflowResponse {
        request_wire: response.request_wire,
        response_wire: response.response_wire,
        collected_bytes: response.collected_bytes,
        status: response.status,
        headers: response.headers,
        ambiguous: response.ambiguous_headers,
        cookies: response.cookies,
        body: response.body,
    })
}
fn row(id: &str, title: &str, risk: bool, evidence: &str, recommendation: &str) -> ResultRow {
    ResultRow {
        id: format!("native-{id}"),
        title: title.into(),
        status: if risk { "risk_indicator" } else { "observed" }.into(),
        severity: if risk { "low" } else { "info" }.into(),
        evidence: evidence.into(),
        recommendation: recommendation.into(),
        details: Default::default(),
    }
}
fn request_label(method: Method, path: &str) -> String {
    // URI scope is preserved on the wire; persisted diagnostic labels never need query values.
    let display_path = path.split('?').next().unwrap_or(path);
    let shown: String = display_path.chars().take(100).collect();
    let suffix = if shown.len() < display_path.len() {
        " [truncated]"
    } else {
        ""
    };
    format!(
        "{} {shown}{suffix}{}{}",
        method.wire(),
        match method {
            Method::HostlessGet => " (HTTP/1.0 without Host)",
            Method::RefererHead => " (diagnostic Referer)",
            Method::AgentHead => " (diagnostic user-agent)",
            Method::MobileHead => " (diagnostic mobile agent)",
            _ => "",
        },
        if path.contains('?') {
            " (query omitted)"
        } else {
            ""
        }
    )
}
fn unavailable(method: Method, path: &str) -> Vec<ResultRow> {
    if method == Method::Get
        && let Some(row) = crate::native_cms_users::unavailable(path)
    {
        return vec![row];
    }
    if method == Method::Get && crate::native_image_metadata::selected(path) {
        return vec![crate::native_image_metadata::assess(path, 0, None, &[])];
    }
    if method == Method::Get && crate::native_selected_media::daap_selected(path) {
        return vec![crate::native_selected_media::daap(path, 0, None, &[])];
    }
    if method == Method::Get && crate::native_selected_media::vlc_selected(path) {
        return vec![crate::native_selected_media::vlc(path, 0, None, &[])];
    }
    let single =
        match method {
            Method::BitcoinRpc => Some(crate::native_bitcoin_rpc::unavailable()),
            Method::EpoMetadata => Some(crate::native_epo::unavailable()),
            Method::MobileHead => Some(crate::native_mobile::unavailable()),
            Method::RefererHead | Method::AgentHead => Some(
                crate::native_http_context::comparison(method == Method::AgentHead, None, None),
            ),
            Method::ServiceContent => crate::native_vim::unavailable(path),
            Method::XmlMethods => Some(crate::native_xmlrpc::unavailable(path)),
            Method::IppPrinters => Some(crate::native_ipp::unavailable()),
            Method::IppJobStates => Some(crate::native_ipp_jobs::unavailable()),
            Method::UpnpDescription => Some(crate::native_upnp::unavailable()),
            Method::SvnProperties => Some(crate::native_svn::unavailable()),
            Method::SvnCollection => Some(crate::native_svn::collection(
                0,
                None,
                &[],
                crate::native_webdav::Scope {
                    host: "",
                    scheme: "http",
                    port: 0,
                    path,
                },
            )),
            Method::CitrixApps | Method::CitrixServers => Some(
                crate::native_citrix_xml::unavailable(method == Method::CitrixApps),
            ),
            Method::WebDavProperties => Some(crate::native_webdav::unavailable()),
            Method::CouchbaseMetadata => Some(crate::native_couchbase::unavailable()),
            Method::VpnInit => Some(crate::native_vpn_init::unavailable()),
            Method::McmpPing => Some(crate::native_wire::failed(
                "native-http-mcmp",
                "MCMP proxy and configuration metadata",
                crate::native_wire::Error::InvalidResponse,
            )),
            Method::Trace => Some(crate::native_wire::failed(
                "native-http-trace",
                "HTTP TRACE reflection assessment",
                crate::native_wire::Error::InvalidResponse,
            )),
            Method::HostlessGet => Some(crate::native_wire::failed(
                "native-http-internal-address",
                "Hostless HTTP redirect address metadata",
                crate::native_wire::Error::InvalidResponse,
            )),
            Method::Get => crate::native_http_api::unavailable(path)
                .or_else(|| crate::native_http_content::unavailable(path))
                .or_else(|| crate::native_http_extra::unavailable(path))
                .or_else(|| crate::native_http_devices::unavailable(path))
                .or_else(|| crate::native_http_negotiation::unavailable(path)),
            _ => None,
        };
    let mut rows: Vec<_> = single.into_iter().collect();
    if method == Method::Get {
        rows.extend(crate::native_hadoop::unavailable(path));
    }
    rows
}
fn couchbase_response(rows: &mut Vec<ResultRow>, path: &str, response: Option<&Response>) -> bool {
    let index = match rows
        .iter()
        .position(|row| row.id == "native-couchbase-http-info")
    {
        Some(index) => index,
        None => {
            rows.push(crate::native_couchbase::unavailable());
            rows.len() - 1
        }
    };
    let row = &mut rows[index];
    if let Some(response) = response {
        let mime = (!response.ambiguous_headers.contains("content-type"))
            .then(|| response.headers.get("content-type").map(String::as_str))
            .flatten();
        let server = (!response.ambiguous_headers.contains("server"))
            .then(|| response.headers.get("server").map(String::as_str))
            .flatten();
        crate::native_couchbase::update(row, path, response.status, mime, server, &response.body);
    } else {
        crate::native_couchbase::update(row, path, 0, None, None, &[]);
    }
    let request = request_label(Method::CouchbaseMetadata, path);
    row.details.insert("Request".into(), vec![request.clone()]);
    row.details
        .entry("Metadata request outcomes".into())
        .or_default()
        .push(format!(
            "{request}: {}",
            response
                .map(|response| format!("HTTP {}", response.status))
                .unwrap_or_else(|| "unavailable/incomplete".into())
        ));
    crate::native_couchbase::permits_nodes(row)
}
fn retain_api(rows: &mut Vec<ResultRow>, row: ResultRow) {
    if let Some(existing) = rows.iter_mut().find(|existing| existing.id == row.id) {
        if (existing.status == "not_assessed" && row.status != "not_assessed")
            || (row.id == "native-upnp-info"
                && existing.status == "not_assessed"
                && row.details.contains_key("Description request outcomes"))
            || (row.details.contains_key("Private address advertisement")
                && !existing
                    .details
                    .contains_key("Private address advertisement"))
        {
            *existing = row;
        }
    } else {
        rows.push(row);
    }
}
fn bound_details(rows: &mut [ResultRow]) {
    crate::protocol_checks::bound_details(rows);
}
fn headers(response: &Response, scheme: &str) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    let h = &response.headers;
    rows.extend(crate::native_http_context::headers(
        response.status,
        &response.raw_headers,
        &response.ambiguous_headers,
    ));
    rows.extend(crate::native_http_metadata::headers(
        response.status,
        &response.raw_headers,
        &response.ambiguous_headers,
        response.request_time,
        scheme,
    ));
    if let Some(row) = crate::native_http_extra::cookies(&response.cookies) {
        rows.push(row);
    }
    if !response.cookies.is_empty() {
        let mut missing_secure = 0;
        let mut missing_http_only = 0;
        let mut unrestricted_same_site = 0;
        for cookie in &response.cookies {
            let flags: Vec<_> = cookie.split(';').skip(1).map(str::trim).collect();
            missing_secure +=
                usize::from(!flags.iter().any(|flag| flag.eq_ignore_ascii_case("Secure")));
            missing_http_only += usize::from(
                !flags
                    .iter()
                    .any(|flag| flag.eq_ignore_ascii_case("HttpOnly")),
            );
            unrestricted_same_site += usize::from(flags.iter().any(|flag| {
                flag.split_once('=').is_some_and(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("SameSite")
                        && value.trim().eq_ignore_ascii_case("None")
                })
            }));
        }
        rows.push(row("http-cookie-flags","Observed cookie protection flags",missing_secure>0 || missing_http_only>0,&format!("{} Set-Cookie headers; {missing_secure} without Secure, {missing_http_only} without HttpOnly, {unrestricted_same_site} with SameSite=None. Cookie names/values were discarded. Sensitivity and required JavaScript/cross-site behavior were not assessed",response.cookies.len()),"Use Secure, HttpOnly and an appropriate SameSite policy for sensitive cookies; verify application requirements"));
    }
    let names = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ];
    let present: Vec<_> = names
        .iter()
        .filter(|name| h.contains_key(**name))
        .copied()
        .collect();
    let missing: Vec<_> = names
        .iter()
        .filter(|name| !h.contains_key(**name))
        .copied()
        .collect();
    rows.push(row("http-security-headers","Observed response security headers",false,&format!("Present: {}. Not observed: {}. Presence alone does not validate policy semantics or application coverage",present.join(", "),missing.join(", ")),"Review header values and application context; evaluate document policies separately from API responses"));
    if let Some(allow) = h.get("allow") {
        let mut methods: Vec<_> = allow
            .split(',')
            .map(str::trim)
            .filter(|method| {
                matches!(
                    *method,
                    "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE" | "PATCH" | "POST"
                )
            })
            .collect();
        methods.sort_unstable();
        methods.dedup();
        let risk = methods
            .iter()
            .any(|method| matches!(*method, "TRACE" | "PUT" | "DELETE"));
        rows.push(row("http-methods","Advertised HTTP methods",risk,&format!("Allow advertises {}; authorization and write capability were not tested",methods.join(", ")),"Restrict unnecessary methods and verify authentication/authorization for required methods"));
    }
    if h.get("access-control-allow-origin")
        .is_some_and(|v| v == "https://cumo.invalid")
        && h.get("access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        rows.push(row("http-cors-reflection","Credentialed CORS origin reflection",true,"The server reflected the diagnostic Origin and advertised credentialed cross-origin access; sensitive authenticated content was not tested","Use a strict trusted-origin allowlist and review credentialed cross-origin endpoints"));
    }
    if scheme == "https"
        && h.get("strict-transport-security").is_some_and(|v| {
            v.split(';')
                .any(|part| part.trim().eq_ignore_ascii_case("max-age=0"))
        })
    {
        rows.push(row(
            "http-hsts-disabled",
            "HSTS explicitly disabled",
            true,
            "Strict-Transport-Security contains max-age=0",
            "Enable an appropriate positive HSTS lifetime after validating HTTPS coverage",
        ));
    }
    rows
}
pub fn run(
    address: SocketAddr,
    host: &str,
    scheme: &str,
    interface: &str,
    timeout: Duration,
    printer_inventory: bool,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    let Ok(target) = crate::targets::Target::parse(host) else {
        return vec![];
    };
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut rows = Vec::new();
    let mut timings = crate::native_http_chrono::Timings::default();
    let mut ntlm_attempted = false;
    let mut ovs_introspection = false;
    let mut plan = std::collections::VecDeque::from([
        (Method::Head, target.path.as_str(), true),
        (Method::Options, target.path.as_str(), false),
    ]);
    let ipp_scope = printer_inventory && (target.scheme.is_none() || target.path == "/");
    let mut ipp_planned = ipp_scope && address.port() == 631;
    let mut ipp_jobs_planned = false;
    let mcmp_scope = target.scheme.is_none() || target.path == "/";
    let mut upnp_planned = target.scheme.is_some() && crate::native_upnp::selected(&target.path);
    let mut upnp_attempts = Vec::new();
    let mut svn_planned = false;
    let mut citrix_planned = false;
    let mut webdav_classes = Vec::new();
    let mut couchbase_planned = (target.scheme.is_some()
        && crate::native_couchbase::selected(&target.path))
        || (target.scheme.is_none() && matches!(address.port(), 8091 | 18091));
    let mut couchbase_nodes_planned = false;
    let mut vpn_init_planned = false;
    let mut vpn_asa_marker = false;
    let mut comparison_baseline = None;
    let mut mobile_baseline = None;
    let mut bitcoin_planned = false;
    let mut epo_planned = false;
    if couchbase_planned {
        plan.push_back((
            Method::CouchbaseMetadata,
            if target.scheme.is_none() {
                "/pools"
            } else {
                target.path.as_str()
            },
            false,
        ));
    }
    if upnp_planned {
        plan.push_back((Method::UpnpDescription, target.path.as_str(), false));
    }
    if ipp_planned {
        plan.push_back((Method::IppPrinters, "/", false));
    }
    if target.scheme.is_some() && crate::native_vim::selected(&target.path) {
        plan.push_back((Method::ServiceContent, target.path.as_str(), false));
    }
    if target.scheme.is_some() && crate::native_xmlrpc::selected(&target.path) {
        plan.push_back((Method::XmlMethods, target.path.as_str(), false));
    }
    if target.scheme.is_some()
        && (crate::native_http_api::selected(&target.path)
            || crate::native_http_content::selected(&target.path)
            || crate::native_http_extra::selected(&target.path)
            || crate::native_hadoop::selected(&target.path)
            || crate::native_http_devices::selected(&target.path)
            || crate::native_http_negotiation::selected(&target.path)
            || crate::native_selected_media::daap_selected(&target.path)
            || crate::native_image_metadata::selected(&target.path)
            || crate::native_selected_media::vlc_selected(&target.path)
            || crate::native_cms_users::selected(&target.path))
    {
        plan.push_back((Method::Get, target.path.as_str(), false));
    }
    if target.scheme.is_none() {
        plan.extend(
            crate::native_http_api::paths(address.port())
                .iter()
                .map(|path| (Method::Get, *path, false)),
        );
        plan.extend(
            crate::native_hadoop::paths(address.port())
                .iter()
                .map(|path| (Method::Get, *path, false)),
        );
        plan.extend([
            (Method::Get, "/.git/HEAD", false),
            (Method::Get, "/crossdomain.xml", false),
            (Method::Get, "/robots.txt", false),
            (Method::Get, "/favicon.ico", false),
            (Method::Get, "/server-status?auto", false),
            (Method::Get, "/HNAP1", false),
            (Method::Get, "/cgi-bin/authLogin.cgi", false),
            (Method::Get, "/xmldata?item=all", false),
            (Method::ServiceContent, "/sdk", false),
            (Method::Trace, target.path.as_str(), false),
            (Method::HostlessGet, target.path.as_str(), false),
            (Method::HostlessGet, "/images", false),
            (Method::XmlMethods, "/RPC2", false),
            (Method::Get, "/index", false),
        ]);
    }
    while let Some((method, path, origin)) = plan.pop_front() {
        if !active() || Instant::now() >= deadline {
            for (method, path, _) in std::iter::once((method, path, origin)).chain(plan.drain(..)) {
                for mut row in unavailable(method, path) {
                    row.details
                        .insert("Request".into(), vec![request_label(method, path)]);
                    retain_api(&mut rows, row);
                }
            }
            break;
        }
        let budget = timeout
            .min(Duration::from_millis(650))
            .min(deadline.saturating_duration_since(Instant::now()));
        let measurement_started = Instant::now();
        let response = match request(
            address,
            &target,
            scheme,
            interface,
            (method, path, origin, false),
            budget,
            &mut active,
            false,
        ) {
            Ok(value) => {
                timings.observe(
                    &request_label(method, path),
                    path,
                    value.status,
                    measurement_started.elapsed(),
                );
                value
            }
            Err(_) => {
                if method == Method::CouchbaseMetadata {
                    couchbase_response(&mut rows, path, None);
                    continue;
                }
                if method == Method::UpnpDescription {
                    let request = request_label(method, path);
                    upnp_attempts.push(format!("{request}: unavailable or incomplete response"));
                    let mut row = crate::native_upnp::unavailable();
                    row.details.insert("Request".into(), vec![request]);
                    row.details
                        .insert("Description request outcomes".into(), upnp_attempts.clone());
                    retain_api(&mut rows, row);
                    continue;
                }
                if method == Method::McmpDump {
                    if let Some(row) = rows.iter_mut().find(|row| row.id == "native-http-mcmp") {
                        crate::native_mcmp::dump_unavailable(row);
                    }
                    continue;
                }
                let unavailable = unavailable(method, path);
                if !unavailable.is_empty() {
                    for mut row in unavailable {
                        row.details
                            .insert("Request".into(), vec![request_label(method, path)]);
                        retain_api(&mut rows, row);
                    }
                    continue;
                }
                rows.push(ResultRow{details:Default::default(),id:format!("native-http-{}",if origin{"origin"}else{method.wire()}),title:"HTTP diagnostic request".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"Pinned HTTP request did not yield a complete supported response within the byte/time budget".into(),recommendation:"Review endpoint reachability and protocol compatibility".into()});
                continue;
            }
        };
        // A selected root 501 gates one legacy-agent GET and the existing
        // read-only introspection plan, without a duplicate metadata POST.
        if method == Method::Head && path == "/" && response.status == 501 {
            plan.push_front((Method::Get, "/", false));
        }
        if method == Method::Get && path == "/" {
            if let Some(row) =
                crate::native_agent_document::assess_get(path, response.status, &response.body)
            {
                retain_api(&mut rows, row);
            }
            if crate::native_agent_document::needs_introspection(path, response.status) {
                ovs_introspection = true;
                if !plan
                    .iter()
                    .any(|(queued, selected, _)| *queued == Method::XmlMethods && *selected == "/")
                {
                    plan.push_front((Method::XmlMethods, "/", false));
                }
            }
        }
        if target.scheme.is_some()
            && matches!(method, Method::Head | Method::Get)
            && path == target.path
            && let Some(row) = crate::native_redirect_query::assess(
                path,
                &target.host,
                address.port(),
                scheme,
                response.status,
                response.headers.get("location").map(String::as_str),
                response.ambiguous_headers.contains("location"),
            )
        {
            retain_api(&mut rows, row);
        }
        if method == Method::Head
            && !epo_planned
            && path == "/"
            && ((200..=299).contains(&response.status) || response.status == 405)
            && (address.port() == 8081
                || (!response.ambiguous_headers.contains("server")
                    && response
                        .headers
                        .get("server")
                        .is_some_and(|server| crate::native_epo::advertised(server))))
        {
            epo_planned = true;
            if !response.ambiguous_headers.contains("server")
                && response
                    .headers
                    .get("server")
                    .is_some_and(|server| crate::native_epo::advertised(server))
            {
                // A specifically advertised management agent is not a generic
                // root XML-RPC candidate; retain the selected metadata request.
                plan.retain(|(method, _, _)| *method != Method::XmlMethods);
            }
            plan.push_back((Method::EpoMetadata, path, false));
        }

        if method == Method::Head
            && !citrix_planned
            && target.scheme.is_some()
            && crate::native_citrix_xml::selected(&target.path)
            && ((200..=299).contains(&response.status) || response.status == 405)
        {
            citrix_planned = true;
            plan.push_back((Method::CitrixApps, target.path.as_str(), false));
            plan.push_back((Method::CitrixServers, target.path.as_str(), false));
        }
        if method == Method::Head
            && scheme == "http"
            && !response.ambiguous_headers.contains("location")
            && let Some(location) = response.headers.get("location")
            && let Some(row) = crate::native_https_redirect::assess(
                crate::native_wire::Endpoint {
                    address,
                    host: &target.host,
                    interface,
                    tls: false,
                },
                response.status,
                location,
                deadline,
                &mut active,
            )
        {
            retain_api(&mut rows, row);
        }
        if method == Method::Head
            && path == target.path
            && (200..=299).contains(&response.status)
            && !response.ambiguous_headers.contains("vary")
        {
            comparison_baseline = Some(response.status);
            if let Some(vary) = response.headers.get("vary") {
                let tokens = vary.split(',').map(str::trim).collect::<Vec<_>>();
                if tokens.len() <= 32 && !tokens.contains(&"*") {
                    if tokens
                        .iter()
                        .any(|token| token.eq_ignore_ascii_case("Referer"))
                    {
                        plan.push_back((Method::RefererHead, target.path.as_str(), true));
                    }
                    if tokens
                        .iter()
                        .any(|token| token.eq_ignore_ascii_case("User-Agent"))
                    {
                        plan.push_back((Method::AgentHead, target.path.as_str(), true));
                    }
                }
            }
        }
        if method == Method::Head
            && (200..=399).contains(&response.status)
            && !response.ambiguous_headers.contains("vary")
            && response.headers.get("vary").is_some_and(|value| {
                let tokens = value.split(',').map(str::trim).collect::<Vec<_>>();
                tokens.len() <= 32
                    && !tokens.contains(&"*")
                    && tokens
                        .iter()
                        .any(|token| token.eq_ignore_ascii_case("User-Agent"))
            })
        {
            mobile_baseline = crate::native_mobile::snapshot(
                response.status,
                &response.raw_headers,
                &response.ambiguous_headers,
                &target.host,
                address.port(),
                scheme,
            );
            if mobile_baseline.is_some() {
                plan.push_back((Method::MobileHead, target.path.as_str(), true));
            }
        }
        if method == Method::MobileHead {
            let variant = crate::native_mobile::snapshot(
                response.status,
                &response.raw_headers,
                &response.ambiguous_headers,
                &target.host,
                address.port(),
                scheme,
            );
            let mut row = crate::native_mobile::compare(mobile_baseline.as_ref(), variant);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
            continue;
        }
        if matches!(method, Method::RefererHead | Method::AgentHead) {
            let mut row = crate::native_http_context::comparison(
                method == Method::AgentHead,
                comparison_baseline,
                Some(response.status),
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
            continue;
        }
        if method == Method::Head
            && !bitcoin_planned
            && crate::native_bitcoin_rpc::candidate(
                address.port(),
                if response.ambiguous_headers.contains("server") {
                    None
                } else {
                    response.headers.get("server").map(String::as_str)
                },
            )
        {
            bitcoin_planned = true;
            if (200..=299).contains(&response.status) || response.status == 405 {
                plan.push_back((Method::BitcoinRpc, target.path.as_str(), false));
            } else {
                retain_api(&mut rows, crate::native_bitcoin_rpc::unavailable());
            }
        }
        if method == Method::BitcoinRpc {
            let mut row = crate::native_bitcoin_rpc::assess(
                response.status,
                &response.body,
                response.bitcoin_request_id.unwrap_or(0),
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
            continue;
        }
        let mut metadata = headers(&response, scheme);
        if method == Method::Head
            && path == target.path
            && let Some(row) =
                crate::native_php::assess(&response.raw_headers, &response.ambiguous_headers)
        {
            metadata.push(row);
        }
        let ntlm_advertised = response.status == 401
            && metadata.iter().any(|row| {
                row.id == "native-http-auth-schemes"
                    && row.details.get("Schemes").is_some_and(|schemes| {
                        schemes.iter().any(|scheme| {
                            scheme.eq_ignore_ascii_case("NTLM")
                                || scheme.eq_ignore_ascii_case("Negotiate")
                        })
                    })
            });
        for row in &mut metadata {
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
        }
        for row in metadata {
            retain_api(&mut rows, row);
        }
        if method == Method::Head
            && ipp_scope
            && !ipp_planned
            && response
                .headers
                .get("server")
                .is_some_and(|value| crate::native_ipp::advertised(value))
        {
            ipp_planned = true;
            plan.push_front((Method::IppPrinters, "/", false));
        }
        if method == Method::Head
            && mcmp_scope
            && response
                .headers
                .get("server")
                .is_some_and(|value| crate::native_mcmp::advertised(value))
        {
            plan.push_front((Method::McmpPing, "/", false));
        }
        if method == Method::Head
            && !upnp_planned
            && response
                .headers
                .get("server")
                .is_some_and(|value| crate::native_upnp::advertised(value))
            && (target.scheme.is_none()
                || target.path == "/"
                || target
                    .path
                    .split('?')
                    .next()
                    .is_some_and(|path| path.ends_with(".xml")))
        {
            upnp_planned = true;
            plan.push_front((
                Method::UpnpDescription,
                if target.scheme.is_none() {
                    "/rootDesc.xml"
                } else {
                    target.path.as_str()
                },
                false,
            ));
        }
        let mime = (!response.ambiguous_headers.contains("content-type"))
            .then(|| response.headers.get("content-type").map(String::as_str))
            .flatten();
        if method == Method::Get
            && let Some(mut row) =
                crate::native_cms_users::assess(path, response.status, mime, &response.body)
        {
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::EpoMetadata {
            let mut row = crate::native_epo::assess(response.status, mime, &response.body);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::Head
            && scheme == "https"
            && response.status == 200
            && !vpn_init_planned
            && crate::native_vpn_init::advertised(
                (!response.ambiguous_headers.contains("server"))
                    .then(|| response.headers.get("server").map(String::as_str))
                    .flatten(),
                &response.cookies,
            )
        {
            vpn_init_planned = true;
            vpn_asa_marker = !response.ambiguous_headers.contains("server")
                && crate::native_vpn_init::advertised(
                    response.headers.get("server").map(String::as_str),
                    &[],
                );
            plan.push_front((Method::VpnInit, target.path.as_str(), false));
        }
        if method == Method::VpnInit {
            let mut row = crate::native_vpn_init::assess(response.status, mime, &response.body);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            let advisory_rows = crate::native_asa_advisory::assess(&row, vpn_asa_marker);
            retain_api(&mut rows, row);
            for mut advisory in advisory_rows {
                advisory.details.insert("Request".into(), vec!["Offline from selected TLS HEAD marker and initial-response release; no additional request".into()]);
                retain_api(&mut rows, advisory);
            }
        }
        if method == Method::Head
            && target.scheme.is_none()
            && !couchbase_planned
            && (200..=299).contains(&response.status)
            && !response.ambiguous_headers.contains("server")
            && response
                .headers
                .get("server")
                .is_some_and(|value| crate::native_couchbase::advertised(value))
        {
            couchbase_planned = true;
            plan.push_front((Method::CouchbaseMetadata, "/pools", false));
        }
        if method == Method::CouchbaseMetadata {
            let permits_nodes = couchbase_response(&mut rows, path, Some(&response));
            if path == "/pools"
                && target.scheme.is_none()
                && permits_nodes
                && !couchbase_nodes_planned
            {
                couchbase_nodes_planned = true;
                plan.push_front((Method::CouchbaseMetadata, "/pools/default", false));
            }
        }
        if !svn_planned
            && matches!(method, Method::Head | Method::Options)
            && path == target.path
            && (200..=299).contains(&response.status)
            && response.raw_headers.iter().any(|(name, value)| {
                (name == "dav" || !response.ambiguous_headers.contains(name))
                    && crate::native_svn::advertised(name, value)
            })
        {
            svn_planned = true;
            plan.push_front((Method::SvnProperties, target.path.as_str(), false));
        }
        if matches!(method, Method::CitrixApps | Method::CitrixServers) {
            let mut row = crate::native_citrix_xml::assess(
                method == Method::CitrixApps,
                response.status,
                mime,
                &response.body,
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::Get && crate::native_image_metadata::selected(path) {
            let mut row =
                crate::native_image_metadata::assess(path, response.status, mime, &response.body);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::Get && crate::native_selected_media::daap_selected(path) {
            let mut row =
                crate::native_selected_media::daap(path, response.status, mime, &response.body);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::Get && crate::native_selected_media::vlc_selected(path) {
            let mut row =
                crate::native_selected_media::vlc(path, response.status, mime, &response.body);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::SvnCollection {
            let mut row = crate::native_svn::collection(
                response.status,
                mime,
                &response.body,
                crate::native_webdav::Scope {
                    host: &target.host,
                    scheme,
                    port: address.port(),
                    path,
                },
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::SvnProperties {
            let mut row = crate::native_svn::assess(
                response.status,
                mime,
                &response.body,
                crate::native_svn::Scope {
                    host: &target.host,
                    scheme,
                    port: address.port(),
                    path,
                    time: response.request_time,
                },
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            if row.status == "observed" {
                plan.push_front((Method::SvnCollection, target.path.as_str(), false));
            }
            retain_api(&mut rows, row);
        }
        if method == Method::Options
            && path == target.path
            && (200..=299).contains(&response.status)
            && webdav_classes.is_empty()
        {
            webdav_classes = crate::native_webdav::classes(
                response
                    .raw_headers
                    .iter()
                    .filter(|(name, _)| name == "dav")
                    .map(|(_, value)| value),
            );
            if !webdav_classes.is_empty() {
                plan.push_front((Method::WebDavProperties, target.path.as_str(), false));
            }
        }
        if method == Method::WebDavProperties {
            let mut row = crate::native_webdav::assess(
                response.status,
                mime,
                &response.body,
                crate::native_webdav::Scope {
                    host: &target.host,
                    scheme,
                    port: address.port(),
                    path,
                },
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::McmpPing {
            let mut row = crate::native_mcmp::ping(response.status, mime, &response.body);
            if crate::native_mcmp::permits_dump(&row) {
                plan.push_front((Method::McmpDump, "/", false));
            }
            row.details.insert(
                "Request".into(),
                vec!["PING /; DUMP / only after successful supported PING".into()],
            );
            retain_api(&mut rows, row);
        }
        if method == Method::McmpDump
            && let Some(row) = rows.iter_mut().find(|row| row.id == "native-http-mcmp")
        {
            crate::native_mcmp::dump(row, response.status, mime, &response.body);
        }
        if method == Method::UpnpDescription {
            let request = request_label(method, path);
            upnp_attempts.push(format!("{request}: HTTP {}", response.status));
            let mut row = crate::native_upnp::assess(response.status, mime, &response.body);
            let observed = row.status == "observed";
            row.details.insert("Request".into(), vec![request]);
            row.details
                .insert("Description request outcomes".into(), upnp_attempts.clone());
            retain_api(&mut rows, row);
            if !observed
                && target.scheme.is_none()
                && let Some(next) = crate::native_upnp::fallback(path, response.status)
            {
                plan.push_front((Method::UpnpDescription, next, false));
            }
        }
        if method == Method::ServiceContent
            && let Some(mut row) = crate::native_vim::assess(path, response.status, &response.body)
        {
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::XmlMethods {
            if ovs_introspection && path == "/" {
                if let Some(row) =
                    crate::native_agent_document::assess_rpc(path, response.status, &response.body)
                {
                    retain_api(&mut rows, row);
                }
                ovs_introspection = false;
            }
            let mut row = crate::native_xmlrpc::assess(path, response.status, &response.body);
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::IppPrinters {
            let mut row = crate::native_ipp::assess(
                response.status,
                mime,
                &response.body,
                response.ipp_request_id,
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            if row.status == "observed" && ipp_scope && !ipp_jobs_planned {
                ipp_jobs_planned = true;
                // A supported CUPS printer response already identifies this root as IPP.
                // Do not send the generic root XML-RPC body to a confirmed print service.
                plan.retain(|(queued, path, _)| !(*queued == Method::XmlMethods && *path == "/"));
                plan.push_front((Method::IppJobStates, "/", false));
            }
            retain_api(&mut rows, row);
        }
        if method == Method::IppJobStates {
            let mut row = crate::native_ipp_jobs::assess(
                response.status,
                mime,
                &response.body,
                response.ipp_request_id,
                crate::native_ipp_jobs::Scope {
                    host: &target.host,
                    port: address.port(),
                    secure: scheme == "https",
                },
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::Trace {
            let mut row = crate::native_http_extra::trace(
                response.status,
                &response.body,
                mime,
                path,
                &response.trace_marker,
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        } else if method == Method::HostlessGet {
            let mut row = crate::native_http_extra::hostless(
                response.status,
                &response.raw_headers,
                address.ip(),
            );
            row.details
                .insert("Request".into(), vec![request_label(method, path)]);
            retain_api(&mut rows, row);
        }
        if method == Method::Get {
            if let Some(mut row) = crate::native_http_negotiation::assess(
                path,
                response.status,
                &response.headers,
                &response.ambiguous_headers,
                &target.host,
                address.port(),
                scheme,
            ) {
                row.details
                    .insert("Request".into(), vec![request_label(method, path)]);
                retain_api(&mut rows, row);
            }
            if target.scheme.is_none()
                && let Some(fallback) =
                    crate::native_http_negotiation::fallback(path, response.status)
            {
                plan.push_front((Method::Get, fallback, false));
            }
            let cluster_rows =
                crate::native_hadoop::assess(path, response.status, &response.body, mime);
            if target.scheme.is_none()
                && let Some(fallback) =
                    crate::native_hadoop::fallback(path, response.status, &cluster_rows)
            {
                plan.push_front((Method::Get, fallback, false));
            }
            for mut row in cluster_rows {
                row.details
                    .insert("Request".into(), vec![request_label(method, path)]);
                retain_api(&mut rows, row);
            }
            if target.scheme.is_none()
                && let Some(fallback) = crate::native_http_api::fallback(path, response.status)
            {
                plan.push_front((Method::Get, fallback, false));
            }
            if let Some(mut observation) =
                crate::native_http_devices::assess(path, response.status, &response.body)
            {
                observation
                    .details
                    .insert("Request".into(), vec![request_label(method, path)]);
                retain_api(&mut rows, observation);
            }
            if let Some(mut observation) =
                crate::native_http_api::assess(path, response.status, &response.body)
                    .or_else(|| {
                        crate::native_http_content::assess(path, response.status, &response.body)
                    })
                    .or_else(|| {
                        crate::native_http_extra::assess(
                            path,
                            response.status,
                            &response.body,
                            mime,
                        )
                    })
            {
                observation
                    .details
                    .insert("Request".into(), vec![request_label(method, path)]);
                retain_api(&mut rows, observation);
            }
        }
        if ntlm_advertised && !ntlm_attempted && active() && Instant::now() < deadline {
            ntlm_attempted = true;
            let budget = timeout
                .min(Duration::from_millis(650))
                .min(deadline.saturating_duration_since(Instant::now()));
            let details = request(
                address,
                &target,
                scheme,
                interface,
                (Method::Get, target.path.as_str(), false, true),
                budget,
                &mut active,
                false,
            )
            .ok()
            .and_then(|response| {
                crate::native_ntlm::from_http(&response.raw_headers)
                    .ok()
                    .flatten()
            });
            let row = if let Some(details) = details {
                ResultRow { id:"native-http-ntlm-info".into(),title:"HTTP NTLM target metadata".into(),status:"observed".into(),severity:"info".into(),details,
                    evidence:"An advertised HTTP NTLM endpoint returned a validated Type-2 challenge after a credential-free Type-1 negotiation on the selected path. Challenge bytes were discarded; no Type-3 response, credentials or authenticated session was sent. Names, version and clock are advertisements, not verified OS or CVE proof".into(),
                    recommendation:"Review intentional NTLM metadata disclosure and authentication policy; verify product identity independently".into()}
            } else {
                crate::native_wire::failed(
                    "native-http-ntlm-info",
                    "HTTP NTLM target metadata",
                    crate::native_wire::Error::InvalidResponse,
                )
            };
            rows.push(row);
        }
        if response.status == 200 {
            let body = String::from_utf8_lossy(&response.body);
            if path == "/.git/HEAD" && body.starts_with("ref: refs/") {
                rows.push(row("http-git-metadata","Public repository metadata",true,"The explicit Git HEAD probe returned a symbolic repository reference; repository objects were not fetched","Deny access to version-control directories and remove them from deployed web roots"));
            }
            if path == "/crossdomain.xml"
                && body.contains("<cross-domain-policy")
                && body.contains("domain=\"*\"")
            {
                rows.push(row(
                    "http-crossdomain",
                    "Wildcard cross-domain policy",
                    true,
                    "A cross-domain policy document advertises a wildcard domain",
                    "Restrict legacy cross-domain policies to required trusted origins",
                ));
            }
        }
    }
    if let Some(row) = rows
        .iter_mut()
        .find(|row| row.id == "native-http-webdav-info")
    {
        row.details
            .insert("Compliance class advertisements".into(), webdav_classes);
    }
    if couchbase_nodes_planned
        && let Some(row) = rows
            .iter_mut()
            .find(|row| row.id == "native-couchbase-http-info")
        && !row.details.contains_key("Validated node count")
        && !row.details.contains_key("Node assessment")
    {
        row.details.insert("Node assessment".into(), vec!["Not assessed: queued node stage was not completed; earlier cluster observations retained".into()]);
        row.details
            .entry("Metadata request outcomes".into())
            .or_default()
            .push("GET /pools/default: not completed".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    rows.retain(|row| seen.insert(row.id.clone()));
    rows.truncate(32);
    if let Some(row) = timings.row() {
        rows.push(row);
    }
    bound_details(&mut rows);
    rows
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multipart_transport_accepts_only_the_canonical_bounded_boundary() {
        assert!(canonical_multipart_content_type(
            "multipart/form-data; boundary=cumo-1"
        ));
        assert!(canonical_multipart_content_type(
            "multipart/form-data; boundary='()+_,-./:=?abc"
        ));
        for value in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=abc; boundary=def",
            "multipart/form-data; charset=utf-8; boundary=abc",
            "multipart/mixed; boundary=abc",
            "multipart/form-data; boundary=abc\r\nInjected: 1",
            "multipart/form-data; boundary=abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvw",
        ] {
            assert!(!canonical_multipart_content_type(value), "{value}");
        }
    }
    #[test]
    fn all_http_diagnostic_request_labels_omit_queries_without_changing_wire_scope() {
        for method in [
            Method::Head,
            Method::Get,
            Method::Options,
            Method::Trace,
            Method::HostlessGet,
            Method::ServiceContent,
            Method::XmlMethods,
            Method::IppPrinters,
            Method::IppJobStates,
            Method::McmpPing,
            Method::McmpDump,
            Method::UpnpDescription,
            Method::SvnProperties,
            Method::WebDavProperties,
            Method::CouchbaseMetadata,
            Method::VpnInit,
        ] {
            let label = request_label(method, "/selected?token=PRIVATE_QUERY&empty=");
            assert!(label.starts_with(&format!("{} /selected", method.wire())));
            assert!(label.ends_with(" (query omitted)"));
            assert!(!label.contains("PRIVATE_QUERY"));
            if method == Method::HostlessGet {
                assert!(label.contains("HTTP/1.0 without Host"));
            }
            let long = request_label(method, &format!("/{}?token=PRIVATE_QUERY", "x".repeat(200)));
            assert!(long.contains("[truncated]"));
            assert!(long.len() < 180);
        }
        assert_eq!(request_label(Method::Head, "/selected"), "HEAD /selected");
    }
    #[test]
    fn combined_metadata_limits_are_explicit_fair_and_preserve_the_saved_schema() {
        let mut rows: Vec<_> = (0..32)
            .map(|index| ResultRow {
                id: format!("native-fixture-{index}"),
                status: "observed".into(),
                severity: "info".into(),
                details: std::collections::BTreeMap::from([(
                    "Values".into(),
                    vec!["x".repeat(512); 128],
                )]),
                ..Default::default()
            })
            .collect();
        assert!(!crate::protocol_checks::validate(&rows));
        bound_details(&mut rows);
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            rows.iter()
                .all(|row| row.details.contains_key("Display limit")
                    && !row.details["Values"].is_empty())
        );
        let before = serde_json::to_value(&rows).unwrap();
        bound_details(&mut rows);
        assert_eq!(before, serde_json::to_value(rows).unwrap());
    }
    #[test]
    fn html_metadata_requires_complete_utf8_html_framing_and_decodes_chunks() {
        let body = "<meta name=generator content=Cumo>";
        let plain = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(html_body(plain.as_bytes(), false).as_deref(), Some(body));
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        assert_eq!(html_body(chunked.as_bytes(), false).as_deref(), Some(body));
        for end in 0..chunked.len() {
            assert!(html_body(&chunked.as_bytes()[..end], true).is_none());
        }
        assert!(
            html_body(
                plain.replace("text/html", "application/json").as_bytes(),
                true
            )
            .is_none()
        );
        assert!(
            html_body(
                plain
                    .replace("text/html", "application/xhtml+xml")
                    .as_bytes(),
                true
            )
            .is_none()
        );
        assert!(html_body(plain.replace("200 OK", "302 Found").as_bytes(), true).is_none());
        let ambiguous = plain.replace(
            "Content-Type: text/html; charset=utf-8",
            "Content-Type: text/html\r\nContent-Type: application/json",
        );
        assert!(html_body(ambiguous.as_bytes(), true).is_none());
    }
    #[test]
    fn http_body_framing_requires_complete_lengths_chunks_and_connection_closure() {
        let prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
        assert!(parse_message(prefix, false, true).is_none());
        assert!(parse_message(prefix, true, false).is_some());
        assert_eq!(
            parse_message(&[prefix.as_slice(), b"test"].concat(), false, false)
                .unwrap()
                .body,
            b"test"
        );
        assert!(parse_message(&[prefix.as_slice(), b"tes"].concat(), false, true).is_none());
        assert!(parse_message(&[prefix.as_slice(), b"tests"].concat(), false, true).is_none());
        assert!(parse_message(b"HTTP/1.1 200 OK\r\n\r\nbody", false, false).is_none());
        assert_eq!(
            parse_message(b"HTTP/1.1 200 OK\r\n\r\nbody", false, true)
                .unwrap()
                .body,
            b"body"
        );
        for headers in [
            "Content-Length: 2\r\nContent-Length: 2",
            "Content-Length: +2",
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: gzip, chunked",
        ] {
            let wire = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\nhi");
            assert!(parse_message(wire.as_bytes(), false, true).is_none());
        }
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\nX-Trailer: discarded\r\n\r\n";
        assert_eq!(parse_message(chunked, false, false).unwrap().body, b"test");
        for end in 0..chunked.len() {
            assert!(parse_message(&chunked[..end], false, true).is_none());
        }
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 0\r\n\r\n").is_none());
    }
    #[test]
    fn http_incomplete_catalog_is_unassessed_and_complete_selected_robots_is_inventoried() {
        for (path, body, length, id, expected) in [
            (
                "/_all_dbs",
                "[\"PRIVATE_CATALOG\"]",
                300,
                "native-couchdb-databases",
                "not_assessed",
            ),
            (
                "/robots.txt",
                "User-agent: *\nDisallow: /unvisited\n",
                35,
                "native-http-robots",
                "observed",
            ),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                for expected_method in ["HEAD", "OPTIONS", "GET"] {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut input = Vec::new();
                    let mut block = [0; 1024];
                    while !input.windows(4).any(|w| w == b"\r\n\r\n") {
                        let size = socket.read(&mut block).unwrap();
                        assert!(size > 0 && input.len() < 8192);
                        input.extend(&block[..size]);
                    }
                    let request = String::from_utf8(input).unwrap();
                    assert!(request.starts_with(&format!("{expected_method} {path} HTTP/1.1\r\n")));
                    let (length, body) = if expected_method == "GET" {
                        (length, body)
                    } else {
                        (0, "")
                    };
                    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}").as_bytes()).unwrap();
                    if expected_method == "GET" && path == "/_all_dbs" {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                }
            });
            let rows = run(
                address,
                &format!("http://fixture.invalid:{}{path}", address.port()),
                "http",
                "",
                Duration::from_millis(50),
                true,
                || true,
            );
            server.join().unwrap();
            let row = rows.iter().find(|row| row.id == id).unwrap();
            assert_eq!(row.status, expected);
            assert!(
                !serde_json::to_string(&rows)
                    .unwrap()
                    .contains("PRIVATE_CATALOG")
            );
            if expected == "observed" {
                assert_eq!(row.details["Disallowed paths"], ["/unvisited"]);
            }
            assert!(crate::protocol_checks::validate(&rows));
        }
    }
    #[test]
    fn selected_http_api_paths_are_pinned_and_only_receive_read_only_requests() {
        for (path, body, id) in [
            (
                "/version",
                r#"{"Version":"27.3","ApiVersion":"1.47","GitCommit":"abc123"}"#,
                "native-docker-version",
            ),
            (
                "/_stats",
                r#"{"couchdb":{"database_reads":{"current":4}}}"#,
                "native-couchdb-stats",
            ),
            (
                "/_all_dbs",
                r#"["app","_users"]"#,
                "native-couchdb-databases",
            ),
            (
                "/stats",
                r#"{"nodename":"riak@node-a","riak_kv_version":"2.2"}"#,
                "native-riak-http-info",
            ),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut methods = Vec::new();
                for _ in 0..3 {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut input = Vec::new();
                    let mut block = [0; 2048];
                    while !input.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                        let size = socket.read(&mut block).unwrap();
                        assert!(size > 0);
                        input.extend(&block[..size]);
                        assert!(input.len() < 8192);
                    }
                    let request = String::from_utf8(input).unwrap();
                    let first = request.lines().next().unwrap();
                    let method = first.split_whitespace().next().unwrap();
                    assert_eq!(first, format!("{method} {path} HTTP/1.1"));
                    assert!(!request.contains("Authorization:"));
                    methods.push(method.to_owned());
                    let body = if method == "GET" { body } else { "" };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).unwrap();
                }
                methods
            });
            let rows = run(
                address,
                &format!("http://fixture.invalid:{}{path}", address.port()),
                "http",
                "",
                Duration::from_millis(500),
                true,
                || true,
            );
            assert_eq!(server.join().unwrap(), ["HEAD", "OPTIONS", "GET"]);
            let observation = rows.iter().find(|row| row.id == id).unwrap();
            assert_eq!(observation.status, "observed");
            assert!(crate::protocol_checks::validate(&rows));
        }
    }
    #[test]
    fn http_ntlm_uses_only_one_type1_on_the_selected_401_path_and_discards_the_challenge() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut count = 0;
            let mut negotiations = 0;
            while count < 3 && Instant::now() < deadline {
                let (mut socket, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut block = [0; 2048];
                while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                    let size = socket.read(&mut block).unwrap();
                    assert!(size > 0);
                    bytes.extend(&block[..size]);
                    assert!(bytes.len() < 8192);
                }
                let request = String::from_utf8(bytes).unwrap();
                assert!(
                    request
                        .lines()
                        .next()
                        .unwrap()
                        .contains(" /selected HTTP/1.1")
                );
                let authorization = request
                    .lines()
                    .find_map(|line| line.strip_prefix("Authorization: NTLM "));
                let challenge = if let Some(authorization) = authorization {
                    negotiations += 1;
                    let token = crate::digest::base64_decode(authorization).unwrap();
                    assert_eq!(&token[..12], b"NTLMSSP\0\x01\0\0\0");
                    assert_eq!(&token[16..20], &[0; 4]);
                    assert_eq!(&token[24..28], &[0; 4]);
                    assert_eq!(token.len(), 40);
                    assert!(request.starts_with("GET "));
                    crate::digest::base64_encode(&crate::native_ntlm::fixture())
                } else {
                    String::new()
                };
                let response = format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {challenge}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(response.as_bytes()).unwrap();
                count += 1;
            }
            (count, negotiations)
        });
        let rows = run(
            address,
            &format!("http://fixture.invalid:{}/selected", address.port()),
            "http",
            "",
            Duration::from_millis(500),
            true,
            || true,
        );
        assert_eq!(server.join().unwrap(), (3, 1));
        let info = rows
            .iter()
            .find(|row| row.id == "native-http-ntlm-info")
            .unwrap();
        assert_eq!(info.status, "observed");
        assert_eq!(info.details["DNS domain name"], ["lab.test"]);
        assert!(!serde_json::to_string(&rows).unwrap().contains("SECRET12"));
        assert!(crate::protocol_checks::validate(&rows));
    }
    #[test]
    fn header_claims_are_not_write_proof_and_list_headers_combine() {
        let response=parse(b"HTTP/1.1 200 OK\r\nAllow: GET, PUT\r\nAccess-Control-Allow-Origin: https://cumo.invalid\r\nAccess-Control-Allow-Credentials: true\r\n\r\n").unwrap();
        let rows = headers(&response, "https");
        assert!(
            rows.iter()
                .any(|row| row.id == "native-http-methods"
                    && row.evidence.contains("were not tested"))
        );
        assert!(
            rows.iter().any(
                |row| row.id == "native-http-cors-reflection" && row.status == "risk_indicator"
            )
        );
        assert!(
            rows.iter()
                .any(|row| row.id == "native-http-security-headers" && row.status == "observed")
        );
        let repeated = parse(b"HTTP/1.1 200 OK\r\nAllow: GET\r\nAllow: PUT\r\n\r\n").unwrap();
        assert_eq!(repeated.headers["allow"], "GET, PUT");
        let ambiguous = parse(b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://cumo.invalid\r\nAccess-Control-Allow-Origin: https://different.invalid\r\nAccess-Control-Allow-Credentials: true\r\n\r\n").unwrap();
        assert!(
            !headers(&ambiguous, "https")
                .iter()
                .any(|row| row.id == "native-http-cors-reflection")
        );
        assert!(
            headers(&ambiguous, "https").iter().any(|row| row.id
                == "native-http-ambiguous-headers"
                && row.status == "not_assessed")
        );
    }
    #[test]
    fn multiple_cookie_headers_preserve_flags_without_retaining_values() {
        let response=parse(b"HTTP/1.1 200 OK\r\nSet-Cookie: session=PRIVATE_TOKEN; Secure; HttpOnly; SameSite=Lax\r\nSet-Cookie: preference=PRIVATE_VALUE; SameSite=None\r\n\r\n").unwrap();
        let rows = headers(&response, "https");
        let cookie = rows
            .iter()
            .find(|row| row.id == "native-http-cookie-flags")
            .unwrap();
        assert_eq!(cookie.status, "risk_indicator");
        assert!(cookie.evidence.contains("2 Set-Cookie"));
        assert!(
            cookie.evidence.contains("1 without Secure")
                && cookie.evidence.contains("1 without HttpOnly")
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE_"));
        let response=parse(b"HTTP/1.1 200 OK\r\nSet-Cookie: session=PRIVATE; Secure; HttpOnly; SameSite=Lax\r\n\r\n").unwrap();
        assert_eq!(
            headers(&response, "https")
                .iter()
                .find(|row| row.id == "native-http-cookie-flags")
                .unwrap()
                .status,
            "observed"
        );
    }
    #[test]
    fn chunked_parser_is_bounded() {
        let r =
            parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n")
                .unwrap();
        assert_eq!(r.body, b"test");
        assert!(
            parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\n").is_none()
        );
    }
    #[test]
    fn probe_parser_keeps_a_bounded_prefix_of_oversized_bodies_without_relaxing_framing() {
        let probe =
            |bytes: &[u8], eof| parse_message_bounded_with(bytes, false, eof, 4, false, true);
        let sized = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabcdef";
        assert!(parse_message_bounded(sized, false, false, 4).is_none());
        let response = probe(sized, false).unwrap();
        assert_eq!(response.body, b"abcd");
        assert_eq!(response.collected_bytes, 4);
        assert!(probe(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab", true).is_none());
        assert_eq!(
            probe(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", true)
                .unwrap()
                .body,
            b"abc"
        );
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n";
        assert!(parse_message_bounded(chunked, false, false, 4).is_none());
        assert_eq!(probe(chunked, false).unwrap().body, b"abcd");
        assert!(
            probe(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nab",
                false
            )
            .is_none()
        );
        let unframed = b"HTTP/1.1 200 OK\r\n\r\nabcdef";
        assert!(parse_message_bounded(unframed, false, true, 4).is_none());
        assert_eq!(probe(unframed, false).unwrap().body, b"abcd");
        assert!(
            probe(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 11\r\n\r\nabcdef",
                false
            )
            .is_none()
        );
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;
    #[test]
    fn diagnostic_timings_observe_existing_pinned_requests_without_repeat_or_query_disclosure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut methods = Vec::new();
            for expected in ["HEAD", "OPTIONS"] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                    assert!(head.len() < 8192);
                }
                let text = String::from_utf8(head).unwrap();
                assert!(text.starts_with(&format!(
                    "{expected} /selected?token=PRIVATE_TIMING HTTP/1.1\r\n"
                )));
                methods.push(expected);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
            methods
        });
        let host = format!(
            "http://127.0.0.1:{}/selected?token=PRIVATE_TIMING",
            address.port()
        );
        let rows = run(
            address,
            &host,
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        assert_eq!(server.join().unwrap(), ["HEAD", "OPTIONS"]);
        let timing = rows
            .iter()
            .find(|r| r.id == "native-http-request-timing")
            .unwrap();
        assert_eq!(
            timing.details["Complete request timing groups (microseconds; JSON)"].len(),
            2
        );
        assert!(
            !serde_json::to_string(timing)
                .unwrap()
                .contains("PRIVATE_TIMING")
        );
        assert!(crate::protocol_checks::validate(&rows));
    }
}
