// SPDX-License-Identifier: AGPL-3.0-only
//! Built-in bounded directory/path discovery corpus for the web crawler.
//!
//! The list is deliberately small, ASCII-only, query-free and free of traversal or
//! protocol tricks. Probes are ordinary scoped GET requests routed through the same
//! policy/robots/budget gates as link discovery; a listed path is never a vulnerability
//! claim and a miss is not evidence of absence.

// The suffix/config/test corpus is consumed by `sensitive::generate`, which plan5
// phase 2 wires into scheduling; keep the tables live ahead of that integration.
#![allow(dead_code)]

/// Maximum candidates considered from the built-in corpus.
pub const MAX_DISCOVERY_PATHS: usize = 512;
/// Maximum length of one candidate path.
pub const MAX_PATH_LEN: usize = 128;

/// Hard ceiling for dynamically generated sensitive-file candidates.
pub const MAX_SENSITIVE_PATHS: usize = 2048;
/// Hard ceiling for suffix-matrix entries applied to one observed stem.
pub const MAX_SENSITIVE_SUFFIXES: usize = 32;
/// Hard ceiling for one generated sensitive candidate path.
pub const MAX_SENSITIVE_PATH_LEN: usize = 512;

/// Backup suffixes applied to observed file stems.
pub const BACKUP_SUFFIXES: &[&str] = &[
    ".bak", ".backup", ".old", ".orig", ".copy", ".tmp", ".swp", "~",
];

/// Archive extensions applied to observed file stems.
pub const ARCHIVE_SUFFIXES: &[&str] = &[".zip", ".tar.gz", ".tgz", ".rar", ".7z", ".bz2"];

/// Fixed configuration and environment file names.
pub const CONFIG_NAMES: &[&str] = &[
    "/.env",
    "/.env.local",
    "/.env.development",
    "/.env.staging",
    "/.env.production",
    "/config.json",
    "/config.yml",
    "/config.yaml",
    "/settings.py",
    "/settings.json",
    "/web.config",
    "/appsettings.json",
    "/application.properties",
    "/application.yml",
    "/.htaccess",
    "/.htpasswd",
];

/// Fixed database dump and database file names.
pub const DATABASE_NAMES: &[&str] = &[
    "/dump.sql",
    "/backup.sql",
    "/database.sql",
    "/db.sql",
    "/data.sql",
    "/dump.sql.gz",
    "/backup.sql.gz",
    "/db.sqlite",
    "/db.sqlite3",
    "/database.sqlite",
    "/users.db",
    "/db.db",
];

/// Fixed log file names.
pub const LOG_NAMES: &[&str] = &[
    "/error.log",
    "/access.log",
    "/debug.log",
    "/app.log",
    "/application.log",
    "/server.log",
    "/laravel.log",
    "/php_errors.log",
    "/auth.log",
];

/// Version-control metadata and residue left in web roots.
pub const VCS_NAMES: &[&str] = &[
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.hg/requires",
    "/.DS_Store",
    "/Thumbs.db",
    "/.bash_history",
];

/// Server, build and diagnostic residue names.
pub const SERVER_NAMES: &[&str] = &[
    "/Dockerfile",
    "/docker-compose.yml",
    "/.dockerignore",
    "/server-status",
    "/server-info",
    "/phpinfo.php",
    "/.aws/credentials",
    "/id_rsa",
];

/// Short directory variants probed under each observed directory.
pub const DIRECTORY_VARIANTS: &[&str] = &["/backup/", "/old/", "/bak/", "/admin/"];

/// Stems allowed to receive the dynamic suffix matrix.
pub const DYNAMIC_STEMS: &[&str] = &[
    "index", "config", "settings", "admin", "api", "backup", "db", "users", "app",
];

/// Small suffix subset used for host-token-derived names.
pub const HOST_TOKEN_SUFFIXES: &[&str] = &[".zip", ".tar.gz", ".bak", ".old"];

/// Enumerate the static sensitive-file corpus in declaration order.
///
/// Every row is a bounded, query-free absolute path. Rows that fail [`valid`] are
/// skipped rather than repaired, so a malformed table entry can never leak into a
/// request. The result is deduplicated and capped at [`MAX_SENSITIVE_PATHS`].
pub fn sensitive_corpus() -> Vec<&'static str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut rows = Vec::new();
    for group in [
        CONFIG_NAMES,
        DATABASE_NAMES,
        LOG_NAMES,
        VCS_NAMES,
        SERVER_NAMES,
        DIRECTORY_VARIANTS,
    ] {
        for path in group {
            if rows.len() >= MAX_SENSITIVE_PATHS || !valid(path) {
                continue;
            }
            if seen.insert(*path) {
                rows.push(*path);
            }
        }
    }
    rows
}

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
pub(crate) fn valid(path: &str) -> bool {
    valid_len(path, MAX_PATH_LEN)
}

/// The same structural rules as [`valid`] with a caller-supplied length bound.
pub(crate) fn valid_len(path: &str, max_len: usize) -> bool {
    path.starts_with('/')
        && path.len() <= max_len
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
    fn sensitive_corpus_is_bounded_unique_and_plain() {
        let rows = sensitive_corpus();
        assert!(rows.len() >= 40);
        assert!(rows.len() <= MAX_SENSITIVE_PATHS);
        for expected in [
            "/.env",
            "/config.json",
            "/dump.sql",
            "/db.sqlite",
            "/error.log",
            "/.git/HEAD",
            "/server-status",
            "/id_rsa",
            "/backup/",
        ] {
            assert!(
                rows.contains(&expected),
                "missing sensitive corpus path: {expected}"
            );
        }
        let unique = rows.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), rows.len());
        for path in rows {
            assert!(valid(path), "invalid sensitive corpus path: {path}");
            assert!(!path.contains(['?', '#', '%']));
            assert!(!path.contains(".."));
        }
    }

    #[test]
    fn sensitive_tables_are_ascii_query_free_and_traversal_free() {
        fn check(table: &[&str]) {
            for entry in table {
                assert!(entry.is_ascii(), "non-ascii table entry: {entry}");
                assert!(!entry.contains(['?', '#', '%', '\\']));
                assert!(!entry.split('/').any(|part| part == ".." || part == "."));
                assert!(!entry.chars().any(char::is_control));
            }
        }
        for table in [
            BACKUP_SUFFIXES,
            ARCHIVE_SUFFIXES,
            CONFIG_NAMES,
            DATABASE_NAMES,
            LOG_NAMES,
            VCS_NAMES,
            SERVER_NAMES,
            DIRECTORY_VARIANTS,
            DYNAMIC_STEMS,
            HOST_TOKEN_SUFFIXES,
        ] {
            check(table);
        }
        assert!(BACKUP_SUFFIXES.len() + ARCHIVE_SUFFIXES.len() <= MAX_SENSITIVE_SUFFIXES);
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
