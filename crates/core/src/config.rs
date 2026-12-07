//! Project configuration: `.scancipher.toml` at the scan root.
//!
//! One file, four knobs (specification 6.7): the compliance profile,
//! path exclusions, dated suppressions and data lifetime annotations.
//! A dated suppression makes the report depend on the current date:
//! this is the one assumed exception to determinism, documented in
//! the specification.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use time::{Date, OffsetDateTime};

use crate::models::DataLifetime;
use crate::rules::Profile;

/// The parsed project configuration, or the default when the file is
/// absent.
#[derive(Debug, Clone, Default)]
pub struct ScanConfig {
    pub profile: Profile,
    /// Path prefixes excluded from the walk, relative to the root.
    pub exclude: Vec<String>,
    /// Dated suppressions: rule ids silenced until their date.
    pub suppressions: Vec<Suppression>,
    /// Data lifetime annotations: path prefix to lifetime.
    pub lifetimes: Vec<(String, DataLifetime)>,
    /// Optional project salt: when present, secret item ids embed a
    /// truncated HMAC of the secret bytes, so a rotated secret gets a
    /// new id and --baseline flags the rotation. Without a salt, ids
    /// hash only (kind, length): two different secrets at the same
    /// place share an id, a documented limit (specification 8.1).
    pub secret_salt: Option<String>,
}

/// One dated suppression.
#[derive(Debug, Clone)]
pub struct Suppression {
    pub rule: String,
    pub until: Date,
    pub reason: Option<String>,
    /// Optional path scope: when set, the suppression only applies to
    /// findings whose file is under this path (component-prefix match,
    /// same semantics as `[exclude] paths). When absent, the
    /// suppression is project-wide and also covers network findings,
    /// which carry no file.
    pub path: Option<String>,
}

impl ScanConfig {
    /// Load the configuration of a scan root; a missing file is the
    /// default configuration, not an error.
    pub fn load(root: &Path) -> Result<Self, ConfigError> {
        let path = root.join(".scancipher.toml");
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| ConfigError::Io {
            path: path.clone(),
            source: e,
        })?;
        let parsed: RawConfig = toml::from_str(&raw).map_err(|e| ConfigError::Parse {
            path: path.clone(),
            source: e,
        })?;
        let profile = match parsed.profile {
            None => Profile::Default,
            Some(name) => Profile::parse(&name).map_err(|message| ConfigError::Invalid {
                path: path.clone(),
                message,
            })?,
        };
        let mut suppressions = Vec::new();
        for raw in parsed.suppress.unwrap_or_default() {
            let until = parse_date(&raw.until).map_err(|message| ConfigError::Invalid {
                path: path.clone(),
                message,
            })?;
            suppressions.push(Suppression {
                rule: raw.rule,
                until,
                reason: raw.reason,
                path: raw.path,
            });
        }
        let mut lifetimes = parsed
            .lifetime
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>();
        // Longest prefix first: the nearest annotation wins.
        lifetimes.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(Self {
            profile,
            exclude: parsed.exclude.map(|e| e.paths).unwrap_or_default(),
            suppressions,
            lifetimes,
            secret_salt: parsed.secrets.and_then(|s| s.salt),
        })
    }

    /// True when a relative path is excluded from the walk. Prefixes
    /// match whole path components: "src/a" excludes src/a and its
    /// contents, not src/abc.py.
    pub fn is_excluded(&self, relative: &str) -> bool {
        self.exclude
            .iter()
            .any(|prefix| path_starts_with(relative, prefix))
    }

    /// The lifetime annotated for a relative path: the longest matching
    /// prefix wins, `unknown` by default (specification 6.4). Prefixes
    /// match whole path components: "src/keys" annotates src/keys and
    /// its contents, not src/keysess/.
    pub fn lifetime_of(&self, relative: &str) -> DataLifetime {
        for (prefix, lifetime) in &self.lifetimes {
            if path_starts_with(relative, prefix) {
                return *lifetime;
            }
        }
        DataLifetime::Unknown
    }

    /// True when a rule id is currently suppressed for a finding's
    /// file: the suppression is active today or later, and its path
    /// scope - when it has one - covers the file (component-prefix
    /// match, same semantics as `[exclude] paths). A suppression
    /// without a `path` is project-wide and covers network findings
    /// too (`file` is then `None`); a scoped suppression never does.
    /// An expired suppression lets the finding reappear.
    pub fn suppresses(&self, rule: &str, file: Option<&str>, today: Date) -> bool {
        self.suppressions.iter().any(|s| {
            s.rule == rule
                && today <= s.until
                && match (&s.path, file) {
                    (Some(prefix), Some(file)) => path_starts_with(file, prefix),
                    (Some(_), None) => false,
                    (None, _) => true,
                }
        })
    }
}

/// Error while loading the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse {path}: {source}")]
    Parse {
        path: std::path::PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid {path}: {message}")]
    Invalid {
        path: std::path::PathBuf,
        message: String,
    },
}

/// On-the-wire shape of `.scancipher.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    profile: Option<String>,
    exclude: Option<RawExclude>,
    suppress: Option<Vec<RawSuppress>>,
    lifetime: Option<HashMap<String, DataLifetime>>,
    secrets: Option<RawSecrets>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecrets {
    salt: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExclude {
    paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSuppress {
    rule: String,
    until: String,
    reason: Option<String>,
    path: Option<String>,
}

/// Today's date in UTC, the only date the engine looks at.
pub fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

/// Parse a `YYYY-MM-DD` date, the one shape `until` accepts.
fn parse_date(raw: &str) -> Result<Date, String> {
    let mut parts = raw.splitn(3, '-');
    let (year, month, day) = (
        parts.next().and_then(|p| p.parse::<i32>().ok()),
        parts.next().and_then(|p| p.parse::<u8>().ok()),
        parts.next().and_then(|p| p.parse::<u8>().ok()),
    );
    match (year, month, day) {
        (Some(year), Some(month), Some(day)) => {
            let month = time::Month::try_from(month)
                .map_err(|e| format!("month {month} of {raw} is out of range: {e}"))?;
            Date::from_calendar_date(year, month, day)
                .map_err(|e| format!("{raw} is not a valid date: {e}"))
        }
        _ => Err(format!("{raw} is not a YYYY-MM-DD date")),
    }
}

/// Component-wise prefix match: "src/a" matches "src/a" and
/// "src/a/b.py" but not "src/abc.py". A trailing separator in the
/// configured prefix is tolerated.
fn path_starts_with(relative: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches(['/', '\\']);
    Path::new(relative).starts_with(prefix)
}
