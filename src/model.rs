//! The threat model file (`threats/model.toml`) and its types.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

/// Where Ammit looks for the model unless told otherwise.
pub const DEFAULT_MODEL_PATH: &str = "threats/model.toml";

/// Model files larger than this are refused, so a hostile file cannot exhaust memory.
// ammit: mitigates T-006 (size limit; unknown fields are refused, not ignored)
pub const MAX_MODEL_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub version: u32,
    pub system: System,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub scan: Scan,
    #[serde(default, rename = "component")]
    pub components: Vec<Component>,
    #[serde(default, rename = "asset")]
    pub assets: Vec<Asset>,
    #[serde(default, rename = "boundary")]
    pub boundaries: Vec<Boundary>,
    /// People, programs and data outside the system, and how far they are trusted.
    #[serde(default, rename = "actor")]
    pub actors: Vec<Actor>,
    /// What travels between components and actors.
    #[serde(default, rename = "flow")]
    pub flows: Vec<Flow>,
    /// What has to be true for the protections to hold, but is not checked here.
    #[serde(default, rename = "assumption")]
    pub assumptions: Vec<Assumption>,
    #[serde(default, rename = "threat")]
    pub threats: Vec<Threat>,
    /// Threats that were taken out of the model on purpose, with the reason.
    #[serde(default, rename = "removed")]
    pub removed: Vec<Removed>,
    /// Notes that new files were looked at and add no new threat.
    #[serde(default, rename = "reviewed")]
    pub reviewed: Vec<Reviewed>,
}

/// A tombstone for a threat that no longer applies. `ammit diff` fails when a
/// threat disappears without one, and the ID cannot be used again.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Removed {
    pub id: String,
    pub reason: String,
    pub owner: String,
}

/// A reviewed note: these paths were added and someone decided they need no new threat.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reviewed {
    /// Path prefixes, relative to the repository root.
    pub paths: Vec<String>,
    pub reason: String,
    pub owner: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Open threats at or above this severity fail the check.
    #[serde(default = "Policy::default_fail_on_open")]
    pub fail_on_open: Severity,
    /// A mitigated threat needs a `verifies` marker (a test or CI check), not only code.
    #[serde(default = "Policy::default_true")]
    pub require_test_evidence: bool,
    /// Longest allowed time for an acceptance, in days from today.
    #[serde(default = "Policy::default_max_accept_days")]
    pub max_accept_days: u32,
    /// `ammit diff` fails when a change weakens the model or its evidence. It applies
    /// when it is on before or after the change, so no change can switch it off for itself.
    #[serde(default = "Policy::default_true")]
    pub strict_diff: bool,
}

impl Policy {
    fn default_fail_on_open() -> Severity {
        Severity::Low
    }
    fn default_true() -> bool {
        true
    }
    fn default_max_accept_days() -> u32 {
        365
    }
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            fail_on_open: Self::default_fail_on_open(),
            require_test_evidence: true,
            max_accept_days: Self::default_max_accept_days(),
            strict_diff: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    /// Path prefixes (relative to the repository root) that are not scanned for markers.
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub id: String,
    pub name: String,
    /// Path prefixes that belong to this component, relative to the repository root.
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Boundary {
    pub id: String,
    pub name: String,
    /// The components on either side of the boundary.
    #[serde(default)]
    pub between: Vec<String>,
}

/// Someone or something outside the system that sends to it or gets something from it.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub id: String,
    pub name: String,
    pub trust: Trust,
    #[serde(default)]
    pub description: String,
}

/// How far an actor is trusted. The order matters: `ammit diff` reports when it rises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// May be hostile. Everything it sends is checked.
    None,
    /// Trusted for some things; the description says which.
    Partial,
    /// Can do harm if it wants to, and nothing here stops it.
    Full,
}

impl fmt::Display for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Trust::None => "none",
            Trust::Partial => "partial",
            Trust::Full => "full",
        })
    }
}

/// Data that travels from one component or actor to another.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub from: String,
    pub to: String,
    pub data: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assumption {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Threat {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub stride: Vec<Stride>,
    pub severity: Severity,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub assets: Vec<String>,
    pub status: Status,
    /// How the threat is mitigated (for `mitigated`).
    #[serde(default)]
    pub mitigation: String,
    /// What the mitigation does not cover. Empty means: nothing is known to be left.
    #[serde(default)]
    pub remaining: String,
    /// Why the risk is accepted or transferred.
    #[serde(default)]
    pub reason: String,
    /// Who accepted the risk.
    #[serde(default)]
    pub owner: String,
    /// Last day the acceptance is valid, as `YYYY-MM-DD`.
    #[serde(default)]
    pub expires: String,
    /// Who carries a transferred risk.
    #[serde(default)]
    pub to: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stride {
    Spoofing,
    Tampering,
    Repudiation,
    InformationDisclosure,
    DenialOfService,
    ElevationOfPrivilege,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Mitigated,
    Accepted,
    Transferred,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Open => "open",
            Status::Mitigated => "mitigated",
            Status::Accepted => "accepted",
            Status::Transferred => "transferred",
        })
    }
}

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    TooLarge(u64),
    Parse(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "cannot read the threat model: {e}"),
            LoadError::TooLarge(n) => write!(
                f,
                "the threat model is {n} bytes; the limit is {MAX_MODEL_BYTES} bytes"
            ),
            LoadError::Parse(e) => write!(f, "the threat model is not valid: {e}"),
        }
    }
}

impl std::error::Error for LoadError {}

impl Model {
    pub fn parse(text: &str) -> Result<Model, LoadError> {
        toml::from_str(text).map_err(|e| LoadError::Parse(e.to_string()))
    }

    pub fn load(path: &Path) -> Result<Model, LoadError> {
        let meta = std::fs::metadata(path).map_err(LoadError::Io)?;
        if meta.len() > MAX_MODEL_BYTES {
            return Err(LoadError::TooLarge(meta.len()));
        }
        let text = std::fs::read_to_string(path).map_err(LoadError::Io)?;
        Model::parse(&text)
    }

    /// Parses a model that did not come from a file (for example from `git`).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Model, LoadError> {
        if bytes.len() as u64 > MAX_MODEL_BYTES {
            return Err(LoadError::TooLarge(bytes.len() as u64));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| LoadError::Parse("the file is not UTF-8 text".into()))?;
        Model::parse(text)
    }

    pub fn threat(&self, id: &str) -> Option<&Threat> {
        self.threats.iter().find(|t| t.id == id)
    }

    /// Components whose paths contain the given repository-relative path.
    pub fn components_for(&self, rel_path: &str) -> Vec<&Component> {
        self.components
            .iter()
            .filter(|c| c.paths.iter().any(|p| path_matches(p, rel_path)))
            .collect()
    }
}

/// A component path is a prefix: `src/` matches `src/main.rs`, `Cargo.toml` matches itself.
pub fn path_matches(prefix: &str, rel_path: &str) -> bool {
    let prefix = prefix.trim_start_matches("./");
    if prefix.is_empty() {
        return false;
    }
    if prefix.ends_with('/') {
        rel_path.starts_with(prefix)
    } else {
        rel_path == prefix || rel_path.starts_with(&format!("{prefix}/"))
    }
}

/// Threat IDs look like `T-001`: capital letters, a dash, digits.
pub fn is_valid_id(id: &str) -> bool {
    let Some((head, tail)) = id.split_once('-') else {
        return false;
    };
    !head.is_empty()
        && head.chars().all(|c| c.is_ascii_uppercase())
        && !tail.is_empty()
        && tail.chars().all(|c| c.is_ascii_digit())
}
