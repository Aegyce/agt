//! TOML descriptor schemas, strict two-part version parsing, and manifest rules.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{PackageError, digest, invalid};
pub use crate::zip::{DESCRIPTOR_PB, Mode};

/// Package architecture tag for `agt/1` bundles.
pub const ARCHITECTURE: &str = "aegyce-agent-v1";
/// Primary TOML descriptor path inside an `.agt` package.
pub const DESCRIPTOR: &str = "agent.toml";
/// Knowledge index path inside an `.agt` package.
pub const KNOWLEDGE_INDEX: &str = "knowledge/index.toml";
/// Memory schema path inside an `.agt` package.
pub const MEMORY_SCHEMA: &str = "memory/schema.toml";
/// MCP configuration path inside an `.agt` package.
pub const MCP_CONFIG: &str = "mcp/mcp.toml";
/// Canonical manifest path inside an `.agt` archive.
pub const MANIFEST: &str = "META-INF/manifest.json";
/// Detached RFC 5652 CMS signature path inside an `.agt` archive.
pub const SIGNATURE: &str = "META-INF/signature.cms";
/// Signer leaf X.509 DER certificate path inside an `.agt` archive.
pub const SIGNER: &str = "META-INF/signer.der";
/// Default managed Python minor version for Aegyce `1.0` agents.
pub const DEFAULT_PYTHON_MINOR: &str = "3.12";

/// Validates a lowercase kebab-case identifier (`[a-z0-9-]`, length 1..=96).
pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates an `agent_id` (`[a-z0-9._-]`, no leading/trailing `.` or `..`, length 1..=96).
pub fn agent_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        })
}

/// Validates a lowercase 64-character hexadecimal SHA-256 digest.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict two-part Agent version `<major>.<minor>` with optional SemVer-style
/// `-<prerelease>` and `+<build>` suffixes.
///
/// Three-part versions (such as `1.0.0`) are rejected outright with no fallback.
#[derive(Clone, Debug)]
pub struct AgentVersion {
    pub major: u64,
    pub minor: u64,
    pub pre: Option<String>,
    pub build: Option<String>,
}

const VERSION_MESSAGE: &str = "invalid agent version (expected X.Y)";

fn numeric_component(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn valid_identifiers(s: &str, strict_numeric: bool) -> bool {
    !s.is_empty()
        && s.split('.').all(|ident| {
            !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (!strict_numeric
                    || !ident.bytes().all(|b| b.is_ascii_digit())
                    || ident == "0"
                    || !ident.starts_with('0'))
        })
}

impl std::str::FromStr for AgentVersion {
    type Err = PackageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || invalid(VERSION_MESSAGE);
        if s.is_empty() || s.len() > 128 || s.contains('\0') {
            return Err(bad());
        }
        let (rest, build) = match s.split_once('+') {
            Some((rest, build)) => (rest, Some(build)),
            None => (s, None),
        };
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (rest, None),
        };
        let (major, minor) = core.split_once('.').ok_or_else(bad)?;
        if minor.contains('.') {
            return Err(bad());
        }
        let major = numeric_component(major).ok_or_else(bad)?;
        let minor = numeric_component(minor).ok_or_else(bad)?;
        if let Some(pre) = pre
            && !valid_identifiers(pre, true)
        {
            return Err(bad());
        }
        if let Some(build) = build
            && !valid_identifiers(build, false)
        {
            return Err(bad());
        }
        Ok(Self {
            major,
            minor,
            pre: pre.map(str::to_owned),
            build: build.map(str::to_owned),
        })
    }
}

impl std::fmt::Display for AgentVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        if let Some(build) = &self.build {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

fn cmp_identifier(x: &str, y: &str) -> std::cmp::Ordering {
    let numeric = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    match (numeric(x), numeric(y)) {
        (true, true) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => x.cmp(y),
    }
}

fn cmp_pre(a: &str, b: &str) -> std::cmp::Ordering {
    let mut left = a.split('.');
    let mut right = b.split('.');
    loop {
        match (left.next(), right.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => {
                let order = cmp_identifier(x, y);
                if order != std::cmp::Ordering::Equal {
                    return order;
                }
            }
        }
    }
}

impl Ord for AgentVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor)
            .cmp(&(other.major, other.minor))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => cmp_pre(a, b),
            })
    }
}

impl PartialOrd for AgentVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for AgentVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for AgentVersion {}

/// Parses and validates a strict two-part [`AgentVersion`].
pub fn parse_version(s: &str) -> Result<AgentVersion, PackageError> {
    s.parse()
}

fn default_architecture() -> String {
    ARCHITECTURE.into()
}

fn default_python_minor() -> String {
    DEFAULT_PYTHON_MINOR.into()
}

fn default_mcp_transport() -> String {
    "stdio".into()
}

fn default_memory_category() -> String {
    "general".into()
}

fn default_tool_builder() -> ToolBuilder {
    ToolBuilder::Cc
}

/// Package publisher source coordinate declared in `[source]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub namespace: String,
    pub name: String,
    #[serde(default = "default_architecture")]
    pub architecture: String,
}

impl Source {
    /// Computes the canonical `agent_source_id` SHA-256 digest of this source coordinate.
    pub fn id(&self) -> Result<String, PackageError> {
        if self.namespace == "system"
            || !identifier(&self.namespace)
            || !identifier(&self.name)
            || self.architecture != ARCHITECTURE
        {
            return Err(invalid("invalid Agent source"));
        }
        Ok(digest(
            &serde_json::to_vec(self).map_err(|_| PackageError::Invalid)?,
        ))
    }
}

/// Single payload file record inside `META-INF/manifest.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    pub path: String,
    pub section: String,
    pub sha256: String,
    pub size: u64,
    pub mode: Mode,
}

/// Canonical manifest stored at `META-INF/manifest.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentManifest {
    pub format_version: String,
    pub source: Source,
    pub agent_source_id: String,
    pub version: String,
    pub tree_sha256: String,
    pub entries: Vec<ManifestEntry>,
    pub descriptor_sha256: String,
}

impl AgentManifest {
    /// Serializes the manifest into canonical compact JSON bytes.
    pub fn canonical(&self) -> Result<Vec<u8>, PackageError> {
        serde_json::to_vec(self).map_err(|_| PackageError::Invalid)
    }

    /// Validates manifest structural invariants and tree digest.
    pub fn validate(&self) -> Result<(), PackageError> {
        parse_version(&self.version)?;
        if self.format_version != "agt/1"
            || self.source.id()? != self.agent_source_id
            || self.entries.is_empty()
            || !self.entries.windows(2).all(|e| e[0].path < e[1].path)
            || !self.entries.iter().any(|e| e.path == DESCRIPTOR)
            || self
                .entries
                .iter()
                .any(|e| !is_sha256_hex(&e.sha256) || e.section != section(&e.path))
            || compute_tree_sha256(&self.entries) != self.tree_sha256
            || !is_sha256_hex(&self.descriptor_sha256)
        {
            return Err(invalid("invalid Agent manifest"));
        }
        Ok(())
    }
}

/// Returns the top-level section name for a package path (`"root"` for root files).
pub fn section(path: &str) -> &str {
    path.split_once('/').map_or("root", |(section, _)| section)
}

/// Hashes path, mode, decimal size, and hexadecimal digest, separated by NUL bytes.
pub fn compute_tree_sha256(entries: &[ManifestEntry]) -> String {
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut hasher = Sha256::new();
    for entry in sorted {
        hasher.update(format!(
            "{}\0{:04o}\0{}\0{}\0",
            entry.path,
            entry.mode.bits(),
            entry.size,
            entry.sha256
        ));
    }
    format!("{:x}", hasher.finalize())
}

/// High-level agent classification declared in `agent.toml`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    General,
    Domain,
    Collaboration,
}

impl AgentKind {
    /// Returns the canonical lowercase string form of this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Domain => "domain",
            Self::Collaboration => "collaboration",
        }
    }
}

/// Primary `agent.toml` package descriptor.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentDescriptor {
    pub schema_version: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub source: Option<Source>,
    pub display_name: String,
    pub summary: String,
    #[serde(default)]
    pub large_package_reason: Option<String>,
    pub icon: String,
    pub kind: AgentKind,
    #[serde(default)]
    pub routing: Routing,
    pub rules: RulePolicy,
    #[serde(default)]
    pub hooks: Vec<HookSpec>,
    #[serde(default)]
    pub knowledge: Option<String>,
    #[serde(default)]
    pub memory: Option<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub mcp: Option<String>,
    #[serde(default)]
    pub runtime: RuntimeSpec,
    #[serde(default)]
    pub permissions: Permissions,
    #[serde(default)]
    pub session_preferences: Option<SessionPreferences>,
}

/// Optional routing metadata for task dispatch.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub intents: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
}

/// Base and conditional instruction rule declarations.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RulePolicy {
    pub entry: String,
    #[serde(default)]
    pub conditional: Vec<ConditionalRule>,
}

/// Conditional rule entry bound to a stage, intent, skill, or path glob.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConditionalRule {
    pub path: String,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub intent: Option<String>,
    #[serde(default)]
    pub skill: Option<String>,
    #[serde(default)]
    pub path_glob: Option<String>,
}

/// Lifecycle hook phase.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookPhase {
    PreTask,
    PostTool,
    PreFinish,
}

impl HookPhase {
    /// Returns the canonical lowercase string form of this hook phase.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreTask => "pre_task",
            Self::PostTool => "post_tool",
            Self::PreFinish => "pre_finish",
        }
    }
}

/// Failure policy for a lifecycle hook.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    Block,
    Warn,
}

/// Lifecycle hook declaration in `agent.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HookSpec {
    #[serde(default)]
    pub id: Option<String>,
    pub phase: HookPhase,
    pub script: String,
    #[serde(default)]
    pub interpreter: Option<String>,
    pub on_failure: OnFailure,
}

/// Knowledge index declared at `knowledge/index.toml`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeIndex {
    #[serde(default)]
    pub entries: Vec<KnowledgeEntry>,
}

/// Individual knowledge entry in `knowledge/index.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeEntry {
    pub id: String,
    pub path: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Structured memory schema declared at `memory/schema.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemorySchema {
    pub schema_version: String,
    pub shared: bool,
    #[serde(default)]
    pub fields: Vec<MemoryFieldSpec>,
}

/// Field specification within `memory/schema.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemoryFieldSpec {
    pub name: String,
    pub field_type: String,
    #[serde(default)]
    pub is_required: bool,
    #[serde(default)]
    pub description: Option<String>,
}

/// Sanitized shared memory record stored at `memory/shared/<id>.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedMemoryEntry {
    pub id: String,
    #[serde(default = "default_memory_category")]
    pub category: String,
    pub content: String,
    pub sanitized: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// MCP server table declared at `mcp/mcp.toml`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub servers: BTreeMap<String, McpServer>,
}

/// Individual MCP server declaration in `mcp/mcp.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    #[serde(default = "default_mcp_transport")]
    pub transport: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub env_refs: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Tool source recipe declared at `tools/<id>/tool.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolSourceSpec {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub input_schema: Option<toml::Value>,
    #[serde(default = "default_tool_builder")]
    pub builder: ToolBuilder,
    #[serde(default)]
    pub sources: Vec<String>,
}

/// Supported source builders for bundled tools.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolBuilder {
    Cc,
    Cargo,
    Python,
}

/// Runtime declarations in `[runtime]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSpec {
    #[serde(default)]
    pub python: Option<PythonRuntimeSpec>,
    #[serde(default)]
    pub required_binaries: Vec<String>,
}

/// Managed Python runtime declaration in `[runtime.python]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PythonRuntimeSpec {
    #[serde(default = "default_python_minor")]
    pub version: String,
    #[serde(default)]
    pub requirements: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub index_url: Option<String>,
    #[serde(default)]
    pub extra_index_urls: Vec<String>,
}

/// Requested capability permissions in `[permissions]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Optional session resume preference in `[session_preferences]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionPreferences {
    pub resume: Option<bool>,
}
