// SPDX-License-Identifier: AGPL-3.0-only
//! A bounded exact-origin jar; Domain never widens the operator's origin binding.
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
struct Cookie {
    name: String,
    value: String,
    path: String,
    secure: bool,
    expires: Instant,
    imported: bool,
    http_only: bool,
    same_site: Option<String>,
}
#[derive(Default)]
pub(super) struct Jar {
    cookies: Vec<Cookie>,
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn cookie_value(s: &str) -> bool {
    s.len() <= 4096
        && s.bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
}
pub(super) fn matches(path: &str, request: &str) -> bool {
    request == path
        || request.starts_with(path)
            && (path.ends_with('/') || request.as_bytes().get(path.len()) == Some(&b'/'))
}
impl Jar {
    pub fn import(
        &mut self,
        raw: &str,
        root: &str,
        secure: bool,
        expires: Instant,
    ) -> Result<(), String> {
        if raw.is_empty() {
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        for item in raw.split(';') {
            let (name, value) = item
                .trim()
                .split_once('=')
                .ok_or("Invalid imported cookie pairs")?;
            if !token(name) || !cookie_value(value) || !seen.insert(name) {
                return Err("Invalid or duplicate imported cookie pair".into());
            }
            self.replace(Cookie {
                name: name.into(),
                value: value.into(),
                path: root.into(),
                secure,
                expires,
                imported: true,
                // Raw Cookie headers do not prove that JavaScript may read a value.
                http_only: true,
                same_site: None,
            })?;
        }
        Ok(())
    }
    pub fn update(
        &mut self,
        headers: &[String],
        host: &str,
        path: &str,
        tls: bool,
        lifetime: Instant,
    ) -> Result<(), String> {
        self.cookies.retain(|c| c.expires > Instant::now());
        for raw in headers {
            let mut pieces = raw.split(';');
            let (name, value) = pieces
                .next()
                .and_then(|s| s.trim().split_once('='))
                .ok_or("Invalid session Set-Cookie")?;
            if !token(name) || !cookie_value(value) {
                return Err("Unsupported session cookie syntax".into());
            }
            let default_path = path
                .rsplit_once('/')
                .map(|p| p.0)
                .filter(|p| !p.is_empty())
                .unwrap_or("/");
            let mut cookie = Cookie {
                name: name.into(),
                value: value.into(),
                path: default_path.into(),
                secure: false,
                expires: lifetime,
                imported: false,
                http_only: false,
                same_site: None,
            };
            let mut seen = BTreeSet::new();
            let mut max_age = None;
            let mut expires = None;
            for attribute in pieces {
                let (key, value) = attribute
                    .trim()
                    .split_once('=')
                    .map_or((attribute.trim(), ""), |p| (p.0.trim(), p.1.trim()));
                let key = key.to_ascii_lowercase();
                if !seen.insert(key.clone()) {
                    return Err("Ambiguous session cookie attributes".into());
                }
                match key.as_str() {
                    "domain" if value.trim_start_matches('.').eq_ignore_ascii_case(host) => {}
                    "domain" => {
                        return Err("Session cookie Domain exceeds the exact selected host".into());
                    }
                    "path" if super::valid_path(value) => cookie.path = value.into(),
                    "path" => return Err("Unsupported session cookie Path".into()),
                    "secure" if value.is_empty() => cookie.secure = true,
                    "secure" => return Err("Invalid Secure cookie attribute".into()),
                    "httponly" if value.is_empty() => cookie.http_only = true,
                    "httponly" => return Err("Invalid HttpOnly cookie attribute".into()),
                    "samesite" => {
                        cookie.same_site = match value.to_ascii_lowercase().as_str() {
                            "none" => Some("None".into()),
                            "lax" => Some("Lax".into()),
                            "strict" => Some("Strict".into()),
                            _ => None,
                        }
                    }
                    "max-age" => {
                        max_age = Some(value.parse::<i64>().map_err(|_| "Invalid cookie Max-Age")?)
                    }
                    "expires" => {
                        expires = Some(
                            crate::time_format::http_date(value, crate::store::now())
                                .ok_or("Unsupported cookie expiry")?,
                        )
                    }
                    _ => {}
                }
            }
            if cookie.name.starts_with("__Secure-") && (!cookie.secure || !tls)
                || cookie.name.starts_with("__Host-")
                    && (!cookie.secure || !tls || cookie.path != "/" || seen.contains("domain"))
            {
                return Err("Cookie prefix requirements were not met".into());
            }
            let seconds = max_age
                .or_else(|| expires.map(|stamp| stamp.saturating_sub(crate::store::now() as i64)));
            if let Some(seconds) = seconds {
                cookie.expires =
                    Instant::now() + Duration::from_secs(seconds.clamp(0, 1800) as u64);
                cookie.expires = cookie.expires.min(lifetime);
            }
            self.replace(cookie)?;
        }
        Ok(())
    }
    fn replace(&mut self, cookie: Cookie) -> Result<(), String> {
        self.cookies
            .retain(|old| old.name != cookie.name || (!old.imported && old.path != cookie.path));
        if cookie.expires > Instant::now() {
            self.cookies.push(cookie);
        }
        if self.cookies.len() > 16
            || self
                .cookies
                .iter()
                .map(|c| c.name.len() + c.value.len())
                .sum::<usize>()
                > 8192
        {
            return Err("Session cookie jar budget exceeded".into());
        }
        Ok(())
    }
    pub fn header(&mut self, path: &str, tls: bool) -> String {
        self.cookies.retain(|c| c.expires > Instant::now());
        let mut selected = self
            .cookies
            .iter()
            .filter(|c| (!c.secure || tls) && matches(&c.path, path))
            .collect::<Vec<_>>();
        selected.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        selected
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }
    pub fn browser_cookies(&mut self, origin: &str, tls: bool) -> Vec<serde_json::Value> {
        self.cookies
            .retain(|cookie| cookie.expires > Instant::now());
        self.cookies.iter().filter(|cookie|!cookie.secure||tls).map(|cookie| {
            let mut value=serde_json::json!({"name":cookie.name,"value":cookie.value,"path":cookie.path,"url":format!("{origin}{}",cookie.path),"secure":cookie.secure,"httpOnly":cookie.http_only,"expires":crate::store::now() as f64+cookie.expires.saturating_duration_since(Instant::now()).as_secs_f64()});
            if let Some(same_site)=&cookie.same_site {value["sameSite"]=serde_json::json!(same_site);}
            value
        }).collect()
    }
}
