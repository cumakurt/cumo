// SPDX-License-Identifier: AGPL-3.0-only
//! Built-in bounded directory/path discovery corpus for the web crawler.
//!
//! The list is deliberately small, ASCII-only, query-free and free of traversal or
//! protocol tricks. Probes are ordinary scoped GET requests routed through the same
//! policy/robots/budget gates as link discovery; a listed path is never a vulnerability
//! claim and a miss is not evidence of absence.

/// Maximum candidates considered from the built-in corpus.
pub const MAX_DISCOVERY_PATHS: usize = 512;
/// Maximum length of one candidate path.
pub const MAX_PATH_LEN: usize = 128;

/// Common application, admin, API, backup and diagnostic paths.
///
/// The list avoids vendor-specific exploit names and anything that mutates state.
pub const BUILTIN_PATHS: &[&str] = &[
    "/admin",
    "/admin/",
    "/admin/login",
    "/administrator",
    "/api",
    "/api/",
    "/api/v1",
    "/api/v2",
    "/api/health",
    "/api/status",
    "/api/users",
    "/api/config",
    "/login",
    "/logout",
    "/signin",
    "/signup",
    "/register",
    "/account",
    "/profile",
    "/dashboard",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/info",
    "/swagger",
    "/swagger-ui",
    "/swagger-ui/",
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/graphql",
    "/graphiql",
    "/health",
    "/healthz",
    "/readyz",
    "/livez",
    "/status",
    "/metrics",
    "/debug",
    "/info",
    "/version",
    "/config",
    "/config.json",
    "/settings",
    "/server-status",
    "/server-info",
    "/phpinfo.php",
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.hg/requires",
    "/.env",
    "/.env.local",
    "/.env.example",
    "/.env.production",
    "/.htpasswd",
    "/.aws/credentials",
    "/id_rsa",
    "/wp-config.php.bak",
    "/docker-compose.yml",
    "/.DS_Store",
    "/backup",
    "/backup.zip",
    "/backup.tar.gz",
    "/www.zip",
    "/site.zip",
    "/database.sql",
    "/db.sql",
    "/dump.sql",
    "/robots.txt",
    "/sitemap.xml",
    "/security.txt",
    "/.well-known/security.txt",
    "/.well-known/csaf/provider-metadata.json",
    "/manifest.json",
    "/service-worker.js",
    "/web.config",
    "/app.config",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/upload",
    "/uploads",
    "/files",
    "/ftp",
    "/ftp/",
    "/keys",
    "/keys/",
    "/encryptionkeys",
    "/encryptionkeys/",
    "/support",
    "/support/",
    "/support/logs",
    "/static",
    "/assets",
    "/public",
    "/private",
    "/tmp",
    "/test",
    "/dev",
    "/staging",
    "/old",
    "/bak",
    "/console",
    "/manager",
    "/manager/html",
    "/host-manager",
    "/jmx-console",
    "/web-console",
    "/cpanel",
    "/webmail",
    "/wp-admin",
    "/wp-login.php",
    "/wp-json",
    "/wp-config.php",
    "/xmlrpc.php",
    "/user/login",
    "/user/register",
    "/adminer.php",
    "/phpmyadmin",
    "/pma",
    "/admin/config",
    "/admin/users",
    "/admin/settings",
    "/login.php",
    "/index.php",
    "/index.html",
    "/default.aspx",
    "/Home/Index",
    "/api/login",
    "/api/auth",
    "/api/token",
    "/api/keys",
    "/api/admin",
    "/api/internal",
    "/internal",
    "/internal/health",
    "/docs",
    "/docs/",
    "/redoc",
    "/error",
    "/errors",
    "/trace",
    "/logs",
    "/log",
    "/audit",
    "/report",
    "/reports",
    "/export",
    "/download",
    "/downloads",
];

/// Return the bounded, deduplicated candidate list in declaration order.
pub fn candidates() -> Vec<&'static str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut rows = Vec::new();
    for path in BUILTIN_PATHS {
        if rows.len() >= MAX_DISCOVERY_PATHS || !valid(path) {
            continue;
        }
        if seen.insert(*path) {
            rows.push(*path);
        }
    }
    rows
}

/// A discovery candidate must stay a plain, absolute, query-free ASCII path.
fn valid(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_PATH_LEN
        && path.is_ascii()
        && !path.contains(['?', '#', '\\', '%'])
        && !path
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
        && !path.chars().any(char::is_control)
}

/// Join one candidate to an observed directory prefix. The prefix must already be a
/// canonical scoped path ending with `/`.
pub fn under(prefix: &str, candidate: &str) -> Option<String> {
    if !prefix.starts_with('/')
        || prefix.contains("//")
        || !prefix.ends_with('/')
        || prefix.len() > 700
        || prefix
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        || !valid(candidate)
    {
        return None;
    }
    let path = format!("{}{}", prefix, candidate.trim_start_matches('/'));
    (path.len() <= 1024).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_paths_are_bounded_unique_and_plain() {
        let rows = candidates();
        assert!(rows.len() >= 100);
        assert!(rows.len() <= MAX_DISCOVERY_PATHS);
        for expected in [
            "/ftp",
            "/ftp/",
            "/keys",
            "/keys/",
            "/encryptionkeys/",
            "/support/logs",
            "/metrics",
            "/.well-known/csaf/provider-metadata.json",
        ] {
            assert!(
                rows.contains(&expected),
                "missing built-in path: {expected}"
            );
        }
        let unique = rows.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), rows.len());
        for path in rows {
            assert!(valid(path), "invalid built-in path: {path}");
            assert!(!path.contains(".."));
            assert!(!path.contains('%'));
        }
    }

    #[test]
    fn joining_respects_canonical_scoped_prefixes() {
        assert_eq!(under("/app/", "/admin").as_deref(), Some("/app/admin"));
        assert_eq!(under("/", "/admin").as_deref(), Some("/admin"));
        assert!(under("/app", "/admin").is_none());
        assert!(under("//evil/", "/admin").is_none());
        assert!(under("/app/", "admin").is_none());
        assert!(under("/app/", "/../etc/passwd").is_none());
        assert!(under("/app/", "/a%2e%2e/b").is_none());
    }
}
