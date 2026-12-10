//! What rever's path sweep (`path_probe`) sends to a site. The sweep fetches inside
//! the page, so the capture records its requests as the page's own calls. Readers of
//! the capture that want the site's real API tell the two apart with this.

/// The first segment of the "absent" baseline the sweep fetches first, followed by a
/// random nonce. No site has a path like it.
pub const ABSENT_MARKER: &str = "__rever_absent_";

/// The paths the sweep tries under the origin when no list is given.
pub const WORDLIST: &[&str] = &[
    // VCS / backups
    ".git/HEAD",
    ".git/config",
    ".svn/entries",
    ".hg/store",
    ".bzr/branch/last-revision",
    // Editor swap files
    ".index.php.swp",
    ".index.html.swp",
    ".bak",
    ".old",
    "~",
    // Environment / config
    ".env",
    ".env.local",
    ".env.production",
    "config.php",
    "config.json",
    "composer.json",
    "composer.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "docker-compose.yml",
    "Dockerfile",
    "wp-config.php",
    // Server status / debug
    "server-status",
    "server-info",
    "phpinfo.php",
    "info.php",
    "test.php",
    "debug.php",
    // Ops / dev / health
    "healthcheck",
    "healthcheck-dev",
    "health",
    "healthz",
    "livez",
    "readyz",
    "status",
    "metrics",
    "actuator",
    "actuator/health",
    "debug",
    "api",
    "api/health",
    "internal",
    "dev",
    // Common admin paths
    "admin/",
    "administrator/",
    "wp-admin/",
    "phpmyadmin/",
    // Admin and internal API routes: no page links to them
    "api/admin",
    "api/admin/report",
    "api/admin/users",
    "api/admin/stats",
    "api/v1/admin",
    "admin/report",
    "admin/stats",
    "api/internal",
    // Sourcemap leaks
    "main.js.map",
    "app.js.map",
    "bundle.js.map",
    // Robots / sitemap
    "robots.txt",
    "sitemap.xml",
    "security.txt",
    ".well-known/security.txt",
];

/// Whether `path` (`/a/b`, as a capture or a shelf writes it) is a path the sweep
/// sends: its absent baseline, or a word of [`WORDLIST`] right under the origin.
pub fn is_sweep_path(path: &str) -> bool {
    let path = path.trim_matches('/');
    path.starts_with(ABSENT_MARKER) || WORDLIST.iter().any(|word| word.trim_matches('/') == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_absent_baseline_is_a_sweep_path() {
        assert!(is_sweep_path("/__rever_absent_z1a2b3z"));
    }

    #[test]
    fn a_word_of_the_list_is_a_sweep_path_with_or_without_its_slash() {
        assert_eq!(
            [
                is_sweep_path("/.env"),
                is_sweep_path("/phpinfo.php"),
                is_sweep_path("/admin")
            ],
            [true, true, true]
        );
    }

    #[test]
    fn a_word_under_another_folder_is_not_a_sweep_path() {
        assert!(!is_sweep_path("/v2/.env"));
    }

    #[test]
    fn an_ordinary_api_path_is_not_a_sweep_path() {
        assert!(!is_sweep_path("/api/me"));
    }
}
