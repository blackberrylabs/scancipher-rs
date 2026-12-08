//! Target resolution and path policy of the MCP server
//! (specification 9).
//!
//! Every received path is canonicalized - symlink resolution
//! included - before the check, and anything that resolves outside
//! the allowed roots is refused, with one message whether the target
//! exists or not: a refusal says nothing about the disk outside the
//! roots. The allowed roots are the working
//! directory at server startup (the project the assistant opened)
//! plus any root listed in `SCANCIPHER_MCP_ALLOW`, the explicit
//! opt-in for targets outside the project.
//!
//! A target that does not exist on disk is a host only in an
//! explicit form - `host:port`, a bracketed IPv6, an IP address,
//! or a dotted name whose last label is not a source or config
//! extension; anything else is refused naming both readings, so a
//! typo like `config.py` never triggers a DNS lookup. A broken
//! symlink is refused as a path.

use std::path::{Component, Path, PathBuf};

/// Environment variable extending the allowed roots: a path list
/// (platform separator), each entry an additional scan root.
pub const ALLOW_ROOTS_ENV: &str = "SCANCIPHER_MCP_ALLOW";

/// Port of the TLS audit when the target carries none.
pub const DEFAULT_TLS_PORT: u16 = 443;

/// What a received target resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTarget {
    /// A canonical path under an allowed root. `root` is the
    /// allowed root the path matched: the root whose
    /// `.scancipher.toml` governs the scan.
    Path {
        canonical: PathBuf,
        is_file: bool,
        root: PathBuf,
    },
    /// A host and port for the TLS audit.
    Host { host: String, port: u16 },
}

/// Why a target was refused, or could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error(
        "target is outside the allowed roots and was refused: {0} (start the server in the project, or extend SCANCIPHER_MCP_ALLOW)"
    )]
    OutsideProject(String),
    #[error("path does not exist: {0}")]
    PathNotFound(String),
    #[error("the path exists but could not be canonicalized: {0}")]
    NotCanonicalizable(String),
    #[error("invalid host: {0}")]
    InvalidHost(String),
    #[error(
        "no such file, and not an explicit host: {0} (a host target must be explicit: host:port, \
         [v6]:port, an IP address, or a dotted name whose last label is not a source or config \
         extension)"
    )]
    NotExplicitHost(String),
}

/// The paths this server accepts to scan.
#[derive(Debug, Clone)]
pub struct PathPolicy {
    allowed_roots: Vec<PathBuf>,
}

/// An entry that names no root: empty or whitespace only. Each of
/// them would be silently inoperative (an empty one would even
/// match every path), so they are all dropped.
fn is_no_root(root: &Path) -> bool {
    let raw = root.as_os_str();
    raw.is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty())
}

impl PathPolicy {
    /// Build the policy from the project directory and explicit
    /// extra roots. Empty and whitespace-only entries are dropped
    /// before anything else: `starts_with("")` is true for every
    /// path, so a single empty root would silently disable all
    /// confinement. Roots that cannot be canonicalized are kept as
    /// given: an absolute root that does not exist yet starts
    /// matching once it appears on disk, a relative one never
    /// matches the canonical absolute targets it receives.
    pub fn new(project_dir: &Path, extra_roots: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut allowed_roots = vec![canonicalize_root(project_dir)];
        for root in extra_roots {
            if is_no_root(&root) {
                continue;
            }
            allowed_roots.push(canonicalize_root(&root));
        }
        PathPolicy { allowed_roots }
    }

    /// Build the policy from the project directory and the
    /// `SCANCIPHER_MCP_ALLOW` environment variable, the documented
    /// explicit configuration (specification 9). A variable that
    /// is set but contains no real root - an unresolved editor
    /// variable, a lone or stray separator, whitespace - is refused
    /// at startup: it must not read as "allow everything".
    pub fn from_env(project_dir: &Path) -> Result<Self, String> {
        let Some(list) = std::env::var_os(ALLOW_ROOTS_ENV) else {
            return Ok(Self::new(project_dir, []));
        };
        let (roots, no_roots) = split_allow_list(&list);
        if roots.is_empty() {
            return Err(format!(
                "{ALLOW_ROOTS_ENV} is set but contains no root: empty or whitespace-only \
                 entries are ignored, and refusing to start is the only honest reading of \
                 a value that would otherwise silently disable all confinement; unset the \
                 variable or list real roots"
            ));
        }
        if no_roots > 0 {
            let word = if no_roots == 1 { "entry" } else { "entries" };
            eprintln!(
                "scancipher-rs mcp: ignoring {no_roots} empty or whitespace-only {word} in {ALLOW_ROOTS_ENV}"
            );
        }
        Ok(Self::new(project_dir, roots))
    }

    /// The allowed root holding a resolved path.
    fn root_of(&self, path: &Path) -> Option<&PathBuf> {
        self.allowed_roots
            .iter()
            .find(|root| path.starts_with(root))
    }

    /// The refusal of a path that does not exist: the policy first,
    /// judged on where the path would lead.
    fn missing(&self, path: &Path, given: &str) -> PolicyError {
        if self.root_of(&leads_to(path, 0)).is_some() {
            PolicyError::PathNotFound(given.to_string())
        } else {
            PolicyError::OutsideProject(given.to_string())
        }
    }

    /// Resolve a received target. Path checks come first: a target
    /// that exists on disk is a path, whatever it looks like; a
    /// target that does not exist and carries a path separator is a
    /// refused path, not a host name, and so is a broken symlink,
    /// which exists as a directory entry but not on disk. A
    /// target that does not exist without a separator is a host
    /// only in an explicit form; anything else is refused naming
    /// both readings. The `root` of a resolved path is the allowed
    /// root it matched: the root whose `.scancipher.toml` governs
    /// the scan.
    pub fn resolve(&self, target: &str) -> Result<ScanTarget, PolicyError> {
        let trimmed = target.trim();
        let path = Path::new(trimmed);
        if path.exists() {
            let canonical = std::fs::canonicalize(path)
                .map_err(|_| PolicyError::NotCanonicalizable(path.display().to_string()))?;
            // The received text, not the canonical path: a symlink's
            // destination stays unsaid.
            let Some(root) = self.root_of(&canonical).cloned() else {
                return Err(PolicyError::OutsideProject(trimmed.to_string()));
            };
            return Ok(ScanTarget::Path {
                is_file: canonical.is_file(),
                canonical,
                root,
            });
        }
        if trimmed.contains('/')
            || trimmed.contains('\\')
            || std::fs::symlink_metadata(path).is_ok()
        {
            return Err(self.missing(path, trimmed));
        }
        // An empty or whitespace-carrying target is malformed, not
        // an ambiguous file-or-host: the host parser refuses it as
        // an invalid host, without touching the network.
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return parse_host(trimmed);
        }
        if is_explicit_host(trimmed) {
            return parse_host(trimmed);
        }
        Err(PolicyError::NotExplicitHost(trimmed.to_string()))
    }
}

/// Where a path leads, component by component: symlinks followed,
/// broken ones included, and the parts that do not exist taken as
/// written.
fn leads_to(path: &Path, depth: usize) -> PathBuf {
    let mut out = if path.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir().unwrap_or_default()
    };
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            part => {
                out.push(part);
                if let Ok(real) = std::fs::canonicalize(&out) {
                    out = real;
                } else if depth < 8
                    && let Ok(target) = std::fs::read_link(&out)
                {
                    out.pop();
                    out = leads_to(&out.join(target), depth + 1);
                }
            }
        }
    }
    out
}

/// Last labels that make a dotted target a file name, not a host
/// name: a typo like `config.py` must not trigger a DNS lookup
/// and a TLS audit of a real `.py` domain, network egress the
/// user never asked for.
const FILENAME_EXTENSIONS: [&str; 28] = [
    "py", "js", "ts", "rs", "go", "java", "kt", "cs", "c", "h", "cpp", "php", "rb", "toml", "yaml",
    "yml", "json", "lock", "txt", "md", "xml", "pem", "key", "crt", "env", "sh", "ini", "conf",
];

/// Decide whether a target that does not exist on disk is an
/// explicit host form: a colon (the `host:port` and IPv6 forms -
/// the port is validated by the parser that runs next), an IP
/// address, or a dotted name whose last label is not a source or
/// config extension. Everything else is refused: reading a bare
/// word as a host name would be a DNS lookup nobody asked for.
fn is_explicit_host(target: &str) -> bool {
    if target.contains(':') || target.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    // A dotted name: the last label decides. A bare word with no
    // dot is not a host form, and neither is an empty label.
    if !target.contains('.') {
        return false;
    }
    let last = target
        .trim_end_matches('.')
        .rsplit('.')
        .next()
        .unwrap_or_default();
    !last.is_empty() && !FILENAME_EXTENSIONS.contains(&last.to_ascii_lowercase().as_str())
}

/// Split an allow-list value into (real roots, no-root-entry count).
/// Empty and whitespace-only entries are what `split_paths`
/// produces for ``, `:`, a trailing separator or stray spaces: an
/// empty one would match every path, a whitespace one matches
/// nothing and hides a typo. All are dropped.
fn split_allow_list(list: &std::ffi::OsStr) -> (Vec<PathBuf>, usize) {
    let entries: Vec<PathBuf> = std::env::split_paths(list).collect();
    let no_roots = entries.iter().filter(|entry| is_no_root(entry)).count();
    let roots = entries
        .into_iter()
        .filter(|entry| !is_no_root(entry))
        .collect();
    (roots, no_roots)
}

/// Canonicalize an allowed root, keeping the raw path when the
/// filesystem refuses: an absolute root that does not exist yet
/// starts matching once it appears on disk; a relative one never
/// does, because the targets it would face are canonical and
/// absolute.
fn canonicalize_root(root: &Path) -> PathBuf {
    std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

/// Parse a host target: `host`, `host:port` or `[v6]:port`. A bare
/// IPv6 literal (several colons, no brackets) is a host with the
/// default port; anything else with a colon that does not parse as
/// a port is refused.
fn parse_host(target: &str) -> Result<ScanTarget, PolicyError> {
    if let Some(rest) = target.strip_prefix('[')
        && let Some((inner, after)) = rest.split_once(']')
    {
        let port = match after.strip_prefix(':') {
            Some(digits) => digits
                .parse::<u16>()
                .map_err(|_| PolicyError::InvalidHost(format!("invalid port in {target}")))?,
            None if after.is_empty() => DEFAULT_TLS_PORT,
            None => return Err(PolicyError::InvalidHost(target.to_string())),
        };
        return host_target(inner, port, target);
    }
    if let Some((head, tail)) = target.rsplit_once(':') {
        if head.is_empty() || head.contains(':') {
            // Several colons without brackets: only a bare IPv6
            // literal is a host name, anything else is refused.
            if target.parse::<std::net::Ipv6Addr>().is_ok() {
                return host_target(target, DEFAULT_TLS_PORT, target);
            }
            return Err(PolicyError::InvalidHost(target.to_string()));
        }
        let port = tail
            .parse::<u16>()
            .map_err(|_| PolicyError::InvalidHost(format!("invalid port in {target}")))?;
        return host_target(head, port, target);
    }
    host_target(target, DEFAULT_TLS_PORT, target)
}

/// Validate the host name and build the target. The name must be
/// non-empty and free of whitespace: anything else is refused
/// before the network audit is attempted.
fn host_target(host: &str, port: u16, raw: &str) -> Result<ScanTarget, PolicyError> {
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(PolicyError::InvalidHost(raw.to_string()));
    }
    Ok(ScanTarget::Host {
        host: host.to_string(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_TLS_PORT, PathPolicy, PolicyError, ScanTarget};
    use std::path::{Path, PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "scancipher-policy-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str) -> PathBuf {
        let file = dir.join(name);
        std::fs::write(&file, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
        file
    }

    #[test]
    fn paths_inside_the_project_resolve() {
        let project = scratch("inside");
        let file = write(&project, "weak.py");
        let policy = PathPolicy::new(&project, []);
        assert_eq!(
            policy.resolve(file.to_str().unwrap()).unwrap(),
            ScanTarget::Path {
                canonical: std::fs::canonicalize(&file).unwrap(),
                is_file: true,
                root: std::fs::canonicalize(&project).unwrap()
            }
        );
        let sub = project.join("pkg");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(matches!(
            policy.resolve(sub.to_str().unwrap()).unwrap(),
            ScanTarget::Path { is_file: false, .. }
        ));
    }

    #[test]
    fn paths_outside_the_project_are_refused() {
        let project = scratch("project");
        let outside = scratch("outside");
        let file = write(&outside, "weak.py");
        let policy = PathPolicy::new(&project, []);
        assert_eq!(
            policy.resolve(file.to_str().unwrap()).unwrap_err(),
            PolicyError::OutsideProject(file.display().to_string())
        );
    }

    /// A symlink inside the project pointing outside is refused:
    /// canonicalization happens before the check (specification 9).
    #[test]
    fn symlinks_escaping_the_project_are_refused() {
        let project = scratch("symlink-project");
        let outside = scratch("symlink-outside");
        let file = write(&outside, "weak.py");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&file, project.join("innocent.py")).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&file, project.join("innocent.py")).unwrap();
        let policy = PathPolicy::new(&project, []);
        let through_link = project.join("innocent.py");
        assert_eq!(
            policy.resolve(through_link.to_str().unwrap()).unwrap_err(),
            PolicyError::OutsideProject(through_link.display().to_string())
        );
    }

    /// Parent-directory traversal out of the project is refused the
    /// same way: the canonical path is what gets checked.
    #[test]
    fn traversal_out_of_the_project_is_refused() {
        let project = scratch("traversal");
        let outside = scratch("traversal-outside");
        write(&outside, "weak.py");
        let name = outside.file_name().unwrap().to_str().unwrap().to_string();
        let escaped = format!("{}/../{name}/weak.py", outside.display());
        let policy = PathPolicy::new(&project, []);
        assert_eq!(
            policy.resolve(&escaped).unwrap_err(),
            PolicyError::OutsideProject(escaped.clone())
        );
    }

    #[test]
    fn extra_roots_extend_the_policy() {
        let project = scratch("main-root");
        let extra = scratch("extra-root");
        let file = write(&extra, "weak.py");
        let policy = PathPolicy::new(&project, [extra.clone()]);
        assert!(matches!(
            policy.resolve(file.to_str().unwrap()).unwrap(),
            ScanTarget::Path { is_file: true, .. }
        ));
        // A path-shaped but missing target stays a path error, even
        // under an allowed root.
        let missing = extra.join("nope.py");
        assert!(matches!(
            policy.resolve(missing.to_str().unwrap()).unwrap_err(),
            PolicyError::PathNotFound(_)
        ));
    }

    #[test]
    fn host_targets_parse_with_optional_port() {
        let project = scratch("hosts");
        let policy = PathPolicy::new(&project, []);
        assert_eq!(
            policy.resolve("example.com").unwrap(),
            ScanTarget::Host {
                host: "example.com".into(),
                port: DEFAULT_TLS_PORT
            }
        );
        assert_eq!(
            policy.resolve("example.com:8443").unwrap(),
            ScanTarget::Host {
                host: "example.com".into(),
                port: 8443
            }
        );
        assert_eq!(
            policy.resolve("[2001:db8::1]:8443").unwrap(),
            ScanTarget::Host {
                host: "2001:db8::1".into(),
                port: 8443
            }
        );
        // A bare IPv6 literal: colons are the name, default port.
        assert_eq!(
            policy.resolve("2001:db8::1").unwrap(),
            ScanTarget::Host {
                host: "2001:db8::1".into(),
                port: DEFAULT_TLS_PORT
            }
        );
        // Whitespace is refused, empty is refused, and a colon that
        // is not a port is refused too.
        assert!(matches!(
            policy.resolve("not a host").unwrap_err(),
            PolicyError::InvalidHost(_)
        ));
        assert!(matches!(
            policy.resolve("").unwrap_err(),
            PolicyError::InvalidHost(_)
        ));
        assert!(matches!(
            policy.resolve("host:notaport").unwrap_err(),
            PolicyError::InvalidHost(_)
        ));
    }

    /// A missing target with a path separator is a refused path,
    /// never a host name.
    #[test]
    fn missing_paths_with_separators_are_paths_not_hosts() {
        let project = scratch("missing");
        let policy = PathPolicy::new(&project, []);
        let inside = project.join("not/here.py");
        assert!(matches!(
            policy.resolve(inside.to_str().unwrap()).unwrap_err(),
            PolicyError::PathNotFound(_)
        ));
    }

    /// Outside the roots, a missing path and an existing one get the
    /// same refusal: nothing is said about what is on the disk.
    #[test]
    fn missing_paths_outside_the_roots_are_refused_by_policy() {
        let project = scratch("oracle");
        let outside = scratch("oracle-outside");
        write(&outside, "here.py");
        let policy = PathPolicy::new(&project, []);
        let mut targets = vec![
            outside.join("here.py").display().to_string(),
            outside.join("absent.py").display().to_string(),
            "../../../etc/passwd".to_string(),
            "../../../etc/no-such-file".to_string(),
            format!("{}/sub/../../absent", project.display()),
        ];
        #[cfg(unix)]
        {
            let link = project.join("dangling.py");
            std::os::unix::fs::symlink(outside.join("absent.py"), &link).unwrap();
            targets.push(link.display().to_string());
        }
        for target in targets {
            assert_eq!(
                policy.resolve(&target).unwrap_err(),
                PolicyError::OutsideProject(target.clone())
            );
        }
    }

    /// A bare target that is not on disk is a host only in an
    /// explicit form: a dotted name whose last label is a source
    /// or config extension is a file name, and so is a bare word
    /// with no dot - a typo like `config.py` is refused without a
    /// DNS lookup, network egress the user never asked for.
    /// `resolve` only parses a host; the TLS audit is what touches
    /// the network, so these assertions stay offline.
    #[test]
    fn bare_targets_are_hosts_only_in_explicit_forms() {
        let project = scratch("explicit-hosts");
        let policy = PathPolicy::new(&project, []);
        for name in [
            "config.py",
            "config.py.",
            "main.rs",
            "data.json",
            "secrets.env",
            "server.pem",
            "localhost",
        ] {
            assert!(
                matches!(
                    policy.resolve(name).unwrap_err(),
                    PolicyError::NotExplicitHost(_)
                ),
                "{name} is refused as a file name, not resolved as a host"
            );
        }
        // The explicit forms still parse as hosts, port or not.
        assert_eq!(
            policy.resolve("example.com").unwrap(),
            ScanTarget::Host {
                host: "example.com".into(),
                port: DEFAULT_TLS_PORT
            }
        );
        assert_eq!(
            policy.resolve("example.com:8443").unwrap(),
            ScanTarget::Host {
                host: "example.com".into(),
                port: 8443
            }
        );
    }

    /// Regression of the phase 5 review blocker: an empty entry in
    /// an allow list (``, `:`, trailing separator, stray whitespace)
    /// must never become an allowed root, because `starts_with("")`
    /// is true for every path.
    #[test]
    fn empty_allow_entries_never_match_anything() {
        let project = scratch("empty-entries");
        let outside = scratch("empty-entries-outside");
        let file = write(&outside, "weak.py");
        for no_root in [PathBuf::new(), PathBuf::from("   ")] {
            let policy = PathPolicy::new(&project, [no_root]);
            assert_eq!(
                policy.resolve(file.to_str().unwrap()).unwrap_err(),
                PolicyError::OutsideProject(file.display().to_string()),
                "a no-root entry must not widen the policy"
            );
        }
    }

    /// The allow-list splitter drops empty entries and reports
    /// them, whatever their position in the value.
    #[test]
    fn split_allow_list_drops_empty_entries() {
        let (roots, empties) = super::split_allow_list(std::ffi::OsStr::new(""));
        assert!(roots.is_empty());
        assert_eq!(empties, 1);
        let (roots, empties) = super::split_allow_list(std::ffi::OsStr::new(":"));
        assert!(roots.is_empty());
        assert_eq!(empties, 2);
        let (roots, empties) =
            super::split_allow_list(std::ffi::OsStr::new("/tmp/a:/data/corpus:"));
        assert_eq!(
            roots,
            [PathBuf::from("/tmp/a"), PathBuf::from("/data/corpus")]
        );
        assert_eq!(empties, 1);
    }

    /// The policy carries the matched root, so the scan can load
    /// the governing `.scancipher.toml` even for a target in a
    /// subdirectory.
    #[test]
    fn resolved_paths_carry_the_matched_root() {
        let project = scratch("matched-root");
        let extra = scratch("matched-root-extra");
        let file = write(&extra, "weak.py");
        let policy = PathPolicy::new(&project, [extra.clone()]);
        assert_eq!(
            policy.resolve(file.to_str().unwrap()).unwrap(),
            ScanTarget::Path {
                canonical: std::fs::canonicalize(&file).unwrap(),
                is_file: true,
                root: std::fs::canonicalize(&extra).unwrap()
            }
        );
    }
}
