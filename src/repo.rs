//! DNF-style repository and global configuration layer for `agt`.
//!
//! Configuration precedence (lowest to highest):
//! 1. Built-in default (`official` marketplace repository, used when no repo
//!    file defines `id = "official"`).
//! 2. System config: `/etc/agt/agt.toml` + `/etc/agt/repos.d/*.toml`
//!    (lexicographic order; overridable via `AGT_SYSTEM_CONFIG_DIR` for tests).
//! 3. User config: `${XDG_CONFIG_HOME:-~/.config}/agt/config.toml` +
//!    `${XDG_CONFIG_HOME:-~/.config}/agt/repos.d/*.toml` (same `id` cleanly
//!    overrides system repo; `enabled = false` disables a system repo).
//! 4. Explicit CLI overrides (`--catalog`, `--repo`, `--trust-dir`, `--target`).

use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{PackageError, guard::bounded_read, invalid};

/// Primary official marketplace catalog URL.
pub const DEFAULT_CATALOG_URL: &str = "https://marketplace.aegyce.com/catalog.json";
/// Fallback official marketplace catalog URL.
pub const FALLBACK_CATALOG_URL: &str =
    "https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/catalog.json";

/// Target installation and listing mode configured via `default_target` or `--target`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InstallTarget {
    /// Detect Aegyce runtime automatically; fall back to local managed directory.
    #[default]
    Auto,
    /// Delegate to Aegyce OS runtime (`aegyce agent ...`).
    Aegyce,
    /// Manage packages in a local standalone directory (`--dir` or `~/.local/share/agt`).
    Local,
}

/// Validates that `raw` is a credential-free HTTPS URL without whitespace or control characters.
pub fn validate_remote_https_url(raw: &str) -> Result<Url, PackageError> {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid(format!("invalid remote HTTPS URL: {raw}")));
    }
    let url = Url::parse(raw).map_err(|_| invalid(format!("invalid remote HTTPS URL: {raw}")))?;
    let authority = raw
        .strip_prefix("https://")
        .and_then(|tail| tail.split(['/', '?', '#']).next())
        .unwrap_or_default();
    if url.scheme() != "https"
        || url.host_str().is_none_or(str::is_empty)
        || authority.is_empty()
        || authority.contains('@')
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(format!(
            "remote URL must be credential-free HTTPS: {raw}"
        )));
    }
    Ok(url)
}

/// Atomically writes `bytes` to `path` via a sibling temp file, refusing symlinks.
pub fn write_atomic_checked(path: &Path, bytes: &[u8]) -> Result<(), PackageError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(invalid(format!(
            "refusing to overwrite symlink: {}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|err| err.error)?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// System-wide configuration directory on Linux/Aegyce OS.
pub const SYSTEM_CONFIG_DIR: &str = "/etc/agt";
/// System-wide global config filename inside `SYSTEM_CONFIG_DIR`.
pub const SYSTEM_CONFIG_FILE: &str = "agt.toml";
/// Per-user global config filename inside `${XDG_CONFIG_HOME:-~/.config}/agt`.
pub const USER_CONFIG_FILE: &str = "config.toml";
/// Subdirectory holding `*.toml` repository definitions.
pub const REPOS_DIR_NAME: &str = "repos.d";

/// Default global HTTP timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Minimum allowed HTTP timeout in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed HTTP timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 600;

/// Canonical identifier of the built-in official marketplace repository.
pub const OFFICIAL_REPO_ID: &str = "official";
/// Human-readable display name of the built-in official marketplace repository.
pub const OFFICIAL_REPO_NAME: &str = "Aegyce Official Marketplace";
/// Default priority for the official marketplace repository.
pub const OFFICIAL_REPO_PRIORITY: u32 = 10;
/// Default priority for newly added user/custom repositories.
pub const DEFAULT_REPO_PRIORITY: u32 = 100;
/// Maximum allowed repository priority value.
pub const MAX_REPO_PRIORITY: u32 = 9_999;
/// Maximum number of catalog URLs per repository.
pub const MAX_REPO_URLS: usize = 16;

const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;
const MAX_REPO_NAME_CHARS: usize = 128;

/// Origin scope of a repository definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoScope {
    Builtin,
    System,
    User,
}

impl RepoScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::System => "system",
            Self::User => "user",
        }
    }
}

/// System and user configuration root directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigPaths {
    pub system_dir: PathBuf,
    pub user_dir: Option<PathBuf>,
}

impl ConfigPaths {
    /// Resolves configuration directories from standard environment variables.
    ///
    /// - System dir: `AGT_SYSTEM_CONFIG_DIR` (if set and non-empty), else `/etc/agt`.
    /// - User dir: `$XDG_CONFIG_HOME/agt` (if absolute), else `$HOME/.config/agt`.
    pub fn from_env() -> Self {
        let system_dir = env::var_os("AGT_SYSTEM_CONFIG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(SYSTEM_CONFIG_DIR));
        let user_dir = env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("agt"))
            .or_else(|| {
                env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .map(|h| PathBuf::from(h).join(".config").join("agt"))
            });
        Self {
            system_dir,
            user_dir,
        }
    }

    pub fn system_config_file(&self) -> PathBuf {
        self.system_dir.join(SYSTEM_CONFIG_FILE)
    }

    pub fn system_repos_dir(&self) -> PathBuf {
        self.system_dir.join(REPOS_DIR_NAME)
    }

    pub fn user_config_file(&self) -> Option<PathBuf> {
        self.user_dir.as_ref().map(|d| d.join(USER_CONFIG_FILE))
    }

    pub fn user_repos_dir(&self) -> Option<PathBuf> {
        self.user_dir.as_ref().map(|d| d.join(REPOS_DIR_NAME))
    }
}

/// On-disk global configuration file (`agt.toml` / `config.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgtConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_official_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_dir: Option<PathBuf>,
}

/// Merged, validated runtime configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgtConfig {
    pub default_target: InstallTarget,
    pub timeout_secs: u64,
    pub strict_official_only: bool,
    pub trust_dir: Option<PathBuf>,
}

impl Default for AgtConfig {
    fn default() -> Self {
        Self {
            default_target: InstallTarget::Auto,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            strict_official_only: false,
            trust_dir: None,
        }
    }
}

/// On-disk repository file (`repos.d/<id>.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepoFile {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_dir: Option<PathBuf>,
}

/// Fully resolved and validated repository entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: u32,
    pub urls: Vec<String>,
    pub trust_dir: Option<PathBuf>,
    pub scope: RepoScope,
    pub path: Option<PathBuf>,
}

impl RepoConfig {
    /// Built-in default official repository used when no repo file defines `official`.
    pub fn builtin_official() -> Self {
        Self {
            id: OFFICIAL_REPO_ID.to_owned(),
            name: OFFICIAL_REPO_NAME.to_owned(),
            enabled: true,
            priority: OFFICIAL_REPO_PRIORITY,
            urls: vec![
                DEFAULT_CATALOG_URL.to_owned(),
                FALLBACK_CATALOG_URL.to_owned(),
            ],
            trust_dir: None,
            scope: RepoScope::Builtin,
            path: None,
        }
    }

    /// Converts to a JSON-friendly representation.
    pub fn to_view(&self) -> RepoView {
        RepoView {
            id: self.id.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            priority: self.priority,
            scope: self.scope,
            urls: self.urls.clone(),
            trust_dir: self.trust_dir.as_ref().map(|p| p.display().to_string()),
            path: self.path.as_ref().map(|p| p.display().to_string()),
        }
    }

    fn to_file(&self) -> RepoFile {
        RepoFile {
            id: self.id.clone(),
            name: Some(self.name.clone()),
            enabled: Some(self.enabled),
            priority: Some(self.priority),
            urls: Some(self.urls.clone()),
            trust_dir: self.trust_dir.clone(),
        }
    }
}

/// Fully loaded configuration and ordered repository list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedConfig {
    pub config: AgtConfig,
    pub repos: Vec<RepoConfig>,
}

/// Serializable repository entry for CLI `--json` output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoView {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: u32,
    pub scope: RepoScope,
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Serializable result for `agt repo list --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoListReport {
    pub count: usize,
    pub strict_official_only: bool,
    pub repos: Vec<RepoView>,
}

/// Serializable result for `agt repo add|remove|enable|disable --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoMutationReport {
    pub action: String,
    pub scope: RepoScope,
    pub path: String,
    pub repo: RepoView,
}

/// Parameters for `agt repo add`.
#[derive(Clone, Debug)]
pub struct AddRepoOptions {
    pub id: String,
    pub url: String,
    pub fallback_urls: Vec<String>,
    pub name: Option<String>,
    pub priority: Option<u32>,
    pub trust_dir: Option<PathBuf>,
    pub system: bool,
}

/// Validates repository ID against `[a-z0-9][a-z0-9._-]{0,63}`.
pub fn validate_repo_id(id: &str) -> Result<(), PackageError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(invalid(format!(
            "invalid repository id '{id}': must be 1..=64 characters matching [a-z0-9][a-z0-9._-]*"
        )));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(invalid(format!(
            "invalid repository id '{id}': must start with a lowercase letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(invalid(format!(
            "invalid repository id '{id}': allowed characters are [a-z0-9._-]"
        )));
    }
    Ok(())
}

/// Validates a repository catalog URL (credential-free HTTPS) or local file path.
pub fn validate_repo_url(raw: &str) -> Result<String, PackageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(invalid(format!("invalid repository URL or path: '{raw}'")));
    }
    if raw.starts_with("https://") {
        let url = validate_remote_https_url(raw)?;
        return Ok(url.to_string());
    }
    if raw.contains("://") {
        return Err(invalid(format!(
            "repository URL must use credential-free HTTPS or a local file path: '{raw}'"
        )));
    }
    Ok(raw.to_owned())
}

fn validate_repo_name(name: &str) -> Result<String, PackageError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_REPO_NAME_CHARS
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(invalid(format!("invalid repository name '{name}'")));
    }
    Ok(trimmed.to_owned())
}

fn validate_priority(priority: u32) -> Result<u32, PackageError> {
    if priority > MAX_REPO_PRIORITY {
        return Err(invalid(format!(
            "repository priority {priority} exceeds maximum {MAX_REPO_PRIORITY}"
        )));
    }
    Ok(priority)
}

fn validate_trust_dir_path(path: &Path) -> Result<PathBuf, PackageError> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid("trust_dir path must be valid UTF-8"))?;
    if text.trim().is_empty() || text.chars().any(|c| c.is_control()) {
        return Err(invalid(format!("invalid trust_dir path '{text}'")));
    }
    Ok(path.to_path_buf())
}

fn parse_target_name(raw: &str) -> Result<InstallTarget, PackageError> {
    match raw {
        "auto" => Ok(InstallTarget::Auto),
        "aegyce" => Ok(InstallTarget::Aegyce),
        "local" => Ok(InstallTarget::Local),
        other => Err(invalid(format!(
            "invalid default_target '{other}': expected 'auto', 'aegyce', or 'local'"
        ))),
    }
}

fn read_regular_config_if_exists(path: &Path) -> Result<Option<String>, PackageError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid(format!(
            "config file must be a regular file (not symlink): {}",
            path.display()
        )));
    }
    let bytes = bounded_read(path, MAX_CONFIG_FILE_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        invalid(format!(
            "config file {} is not UTF-8: {err}",
            path.display()
        ))
    })?;
    Ok(Some(text))
}

fn load_config_file(path: &Path) -> Result<Option<AgtConfigFile>, PackageError> {
    let Some(text) = read_regular_config_if_exists(path)? else {
        return Ok(None);
    };
    let parsed: AgtConfigFile = toml::from_str(&text)
        .map_err(|err| invalid(format!("invalid config file {}: {err}", path.display())))?;
    if let Some(ref target) = parsed.default_target {
        parse_target_name(target)?;
    }
    if let Some(timeout) = parsed.timeout_secs
        && !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&timeout)
    {
        return Err(invalid(format!(
            "timeout_secs in {} must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS}",
            path.display()
        )));
    }
    if let Some(ref dir) = parsed.trust_dir {
        validate_trust_dir_path(dir)?;
    }
    Ok(Some(parsed))
}

fn list_sorted_toml_files(dir: &Path) -> Result<Vec<PathBuf>, PackageError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid(format!(
            "repository directory must be a real directory (not symlink): {}",
            dir.display()
        )));
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let fmeta = fs::symlink_metadata(&path)?;
        if fmeta.file_type().is_symlink() || !fmeta.is_file() {
            return Err(invalid(format!(
                "repository file must be a regular file (not symlink): {}",
                path.display()
            )));
        }
        files.push(path);
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

fn parse_repo_file(path: &Path) -> Result<RepoFile, PackageError> {
    let bytes = bounded_read(path, MAX_CONFIG_FILE_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        invalid(format!(
            "repository file {} is not UTF-8: {err}",
            path.display()
        ))
    })?;
    let parsed: RepoFile = toml::from_str(&text)
        .map_err(|err| invalid(format!("invalid repository file {}: {err}", path.display())))?;
    validate_repo_id(&parsed.id)?;
    if let Some(ref name) = parsed.name {
        validate_repo_name(name)?;
    }
    if let Some(priority) = parsed.priority {
        validate_priority(priority)?;
    }
    if let Some(ref dir) = parsed.trust_dir {
        validate_trust_dir_path(dir)?;
    }
    if let Some(ref urls) = parsed.urls {
        if urls.len() > MAX_REPO_URLS {
            return Err(invalid(format!(
                "repository '{}' defines too many URLs (max {MAX_REPO_URLS})",
                parsed.id
            )));
        }
        for raw in urls {
            validate_repo_url(raw)?;
        }
    }
    Ok(parsed)
}

fn resolve_repo_entry(
    file: RepoFile,
    path: PathBuf,
    scope: RepoScope,
    inherited: Option<&RepoConfig>,
) -> Result<RepoConfig, PackageError> {
    let enabled = file.enabled.unwrap_or(true);
    let urls = match file.urls {
        Some(urls) if !urls.is_empty() => urls
            .into_iter()
            .map(|u| validate_repo_url(&u))
            .collect::<Result<Vec<_>, _>>()?,
        None if !enabled && inherited.is_some() => inherited.unwrap().urls.clone(),
        _ => {
            return Err(invalid(format!(
                "repository '{}' in {} must define at least one URL",
                file.id,
                path.display()
            )));
        }
    };
    let name = match file.name {
        Some(n) => validate_repo_name(&n)?,
        None => inherited
            .map(|base| base.name.clone())
            .unwrap_or_else(|| file.id.clone()),
    };
    let priority = match file.priority {
        Some(p) => validate_priority(p)?,
        None => inherited
            .map(|base| base.priority)
            .unwrap_or(DEFAULT_REPO_PRIORITY),
    };
    let trust_dir = match file.trust_dir {
        Some(dir) => Some(validate_trust_dir_path(&dir)?),
        None if !enabled && inherited.is_some() => inherited.and_then(|b| b.trust_dir.clone()),
        None => None,
    };
    Ok(RepoConfig {
        id: file.id,
        name,
        enabled,
        priority,
        urls,
        trust_dir,
        scope,
        path: Some(path),
    })
}

/// Loads and merges global config and `repos.d/*.toml` across built-in, system, and user scopes.
pub fn load_resolved_config(paths: &ConfigPaths) -> Result<ResolvedConfig, PackageError> {
    let system_cfg = load_config_file(&paths.system_config_file())?;
    let user_cfg = paths
        .user_config_file()
        .as_deref()
        .map(load_config_file)
        .transpose()?
        .flatten();

    let mut config = AgtConfig::default();
    for layer in [system_cfg, user_cfg].into_iter().flatten() {
        if let Some(target) = layer.default_target {
            config.default_target = parse_target_name(&target)?;
        }
        if let Some(timeout) = layer.timeout_secs {
            config.timeout_secs = timeout;
        }
        if let Some(strict) = layer.strict_official_only {
            config.strict_official_only = strict;
        }
        if let Some(dir) = layer.trust_dir {
            config.trust_dir = Some(dir);
        }
    }

    let mut map: BTreeMap<String, RepoConfig> = BTreeMap::new();

    for path in list_sorted_toml_files(&paths.system_repos_dir())? {
        let parsed = parse_repo_file(&path)?;
        let inherited = map.get(&parsed.id).cloned();
        let repo = resolve_repo_entry(parsed, path, RepoScope::System, inherited.as_ref())?;
        map.insert(repo.id.clone(), repo);
    }

    if let Some(user_repos_dir) = paths.user_repos_dir() {
        for path in list_sorted_toml_files(&user_repos_dir)? {
            let parsed = parse_repo_file(&path)?;
            let inherited = map
                .get(&parsed.id)
                .cloned()
                .or_else(|| (parsed.id == OFFICIAL_REPO_ID).then(RepoConfig::builtin_official));
            let repo = resolve_repo_entry(parsed, path, RepoScope::User, inherited.as_ref())?;
            map.insert(repo.id.clone(), repo);
        }
    }

    if !map.contains_key(OFFICIAL_REPO_ID) {
        let official = RepoConfig::builtin_official();
        map.insert(official.id.clone(), official);
    }

    let mut repos: Vec<RepoConfig> = map.into_values().collect();
    repos.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    Ok(ResolvedConfig { config, repos })
}

/// Selects enabled repositories to query, respecting optional `--repo` filter and `strict_official_only`.
pub fn select_repositories<'a>(
    resolved: &'a ResolvedConfig,
    repo_filter: Option<&str>,
) -> Result<Vec<&'a RepoConfig>, PackageError> {
    if let Some(id) = repo_filter {
        validate_repo_id(id)?;
        if resolved.config.strict_official_only && id != OFFICIAL_REPO_ID {
            return Err(invalid(format!(
                "strict_official_only is enabled; repository '{id}' is disallowed (only '{OFFICIAL_REPO_ID}' is permitted)"
            )));
        }
        let repo = resolved
            .repos
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| invalid(format!("repository '{id}' not found")))?;
        if !repo.enabled {
            return Err(invalid(format!(
                "repository '{id}' is disabled; enable it with `agt repo enable {id}`"
            )));
        }
        return Ok(vec![repo]);
    }

    let selected: Vec<&RepoConfig> = resolved
        .repos
        .iter()
        .filter(|r| {
            r.enabled && (!resolved.config.strict_official_only || r.id == OFFICIAL_REPO_ID)
        })
        .collect();
    if selected.is_empty() {
        return Err(invalid(
            "no enabled repositories configured; enable one with `agt repo enable <id>` or add one with `agt repo add <id> <url>`",
        ));
    }
    Ok(selected)
}

/// Returns a structured listing of all resolved repositories.
pub fn list_repos(paths: &ConfigPaths) -> Result<RepoListReport, PackageError> {
    let resolved = load_resolved_config(paths)?;
    let repos: Vec<RepoView> = resolved.repos.iter().map(RepoConfig::to_view).collect();
    Ok(RepoListReport {
        count: repos.len(),
        strict_official_only: resolved.config.strict_official_only,
        repos,
    })
}

fn target_repos_dir(
    paths: &ConfigPaths,
    system: bool,
) -> Result<(PathBuf, RepoScope), PackageError> {
    if system {
        Ok((paths.system_repos_dir(), RepoScope::System))
    } else {
        let dir = paths.user_repos_dir().ok_or_else(|| {
            invalid("HOME or XDG_CONFIG_HOME is not set; cannot resolve user repository directory")
        })?;
        Ok((dir, RepoScope::User))
    }
}

fn find_repo_file_in_dir(
    dir: &Path,
    id: &str,
) -> Result<Option<(PathBuf, RepoFile)>, PackageError> {
    let mut matched = None;
    for path in list_sorted_toml_files(dir)? {
        let parsed = parse_repo_file(&path)?;
        if parsed.id == id {
            matched = Some((path, parsed));
        }
    }
    Ok(matched)
}

fn serialize_repo_toml(file: &RepoFile) -> Result<Vec<u8>, PackageError> {
    let rendered = toml::to_string_pretty(file)
        .map_err(|err| invalid(format!("failed to serialize repository TOML: {err}")))?;
    Ok(rendered.into_bytes())
}

/// Adds a new repository definition to user or system `repos.d/<id>.toml`.
pub fn add_repo(
    paths: &ConfigPaths,
    options: AddRepoOptions,
) -> Result<RepoMutationReport, PackageError> {
    validate_repo_id(&options.id)?;
    let mut urls = Vec::with_capacity(1 + options.fallback_urls.len());
    urls.push(validate_repo_url(&options.url)?);
    for fallback in &options.fallback_urls {
        urls.push(validate_repo_url(fallback)?);
    }
    if urls.len() > MAX_REPO_URLS {
        return Err(invalid(format!(
            "too many repository URLs (max {MAX_REPO_URLS})"
        )));
    }
    let name = match options.name {
        Some(n) => validate_repo_name(&n)?,
        None => options.id.clone(),
    };
    let priority = validate_priority(options.priority.unwrap_or(DEFAULT_REPO_PRIORITY))?;
    let trust_dir = options
        .trust_dir
        .as_deref()
        .map(validate_trust_dir_path)
        .transpose()?;

    let (dir, scope) = target_repos_dir(paths, options.system)?;
    if find_repo_file_in_dir(&dir, &options.id)?.is_some() {
        return Err(invalid(format!(
            "repository '{}' already exists in {} config; remove it first with `agt repo remove {}{}`",
            options.id,
            scope.as_str(),
            options.id,
            if options.system { " --system" } else { "" }
        )));
    }

    let path = dir.join(format!("{}.toml", options.id));
    let repo = RepoConfig {
        id: options.id,
        name,
        enabled: true,
        priority,
        urls,
        trust_dir,
        scope,
        path: Some(path.clone()),
    };
    let bytes = serialize_repo_toml(&repo.to_file())?;
    write_atomic_checked(&path, &bytes)?;

    Ok(RepoMutationReport {
        action: "added".to_owned(),
        scope,
        path: path.display().to_string(),
        repo: repo.to_view(),
    })
}

/// Removes a repository definition from user or system `repos.d/`.
pub fn remove_repo(
    paths: &ConfigPaths,
    id: &str,
    system: bool,
) -> Result<RepoMutationReport, PackageError> {
    validate_repo_id(id)?;
    let (dir, scope) = target_repos_dir(paths, system)?;
    let Some((path, parsed)) = find_repo_file_in_dir(&dir, id)? else {
        if !system && find_repo_file_in_dir(&paths.system_repos_dir(), id)?.is_some() {
            return Err(invalid(format!(
                "repository '{id}' is defined in system config; pass --system to remove it or run `agt repo disable {id}` to disable it for your user"
            )));
        }
        return Err(invalid(format!(
            "repository '{id}' not found in {} config",
            scope.as_str()
        )));
    };

    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid(format!(
            "refusing to remove non-regular repository file: {}",
            path.display()
        )));
    }
    let resolved = load_resolved_config(paths)?;
    let view = resolved
        .repos
        .iter()
        .find(|r| r.id == id && r.scope == scope)
        .map(RepoConfig::to_view)
        .unwrap_or_else(|| RepoView {
            id: parsed.id,
            name: parsed.name.unwrap_or_else(|| id.to_owned()),
            enabled: parsed.enabled.unwrap_or(true),
            priority: parsed.priority.unwrap_or(DEFAULT_REPO_PRIORITY),
            scope,
            urls: parsed.urls.unwrap_or_default(),
            trust_dir: parsed.trust_dir.map(|p| p.display().to_string()),
            path: Some(path.display().to_string()),
        });
    fs::remove_file(&path)?;

    Ok(RepoMutationReport {
        action: "removed".to_owned(),
        scope,
        path: path.display().to_string(),
        repo: view,
    })
}

/// Enables or disables a repository in user or system `repos.d/`.
pub fn set_repo_enabled(
    paths: &ConfigPaths,
    id: &str,
    enabled: bool,
    system: bool,
) -> Result<RepoMutationReport, PackageError> {
    validate_repo_id(id)?;
    let resolved = load_resolved_config(paths)?;
    let (dir, scope) = target_repos_dir(paths, system)?;

    let (path, mut updated) =
        if let Some((existing_path, existing_file)) = find_repo_file_in_dir(&dir, id)? {
            let base = resolved.repos.iter().find(|r| r.id == id);
            let mut repo = resolve_repo_entry(existing_file, existing_path.clone(), scope, base)?;
            repo.enabled = enabled;
            (existing_path, repo)
        } else if system {
            if id == OFFICIAL_REPO_ID {
                let mut repo = RepoConfig::builtin_official();
                let path = dir.join(format!("{id}.toml"));
                repo.enabled = enabled;
                repo.scope = RepoScope::System;
                repo.path = Some(path.clone());
                (path, repo)
            } else {
                return Err(invalid(format!(
                    "repository '{id}' not found in system config"
                )));
            }
        } else {
            let mut base = resolved
                .repos
                .into_iter()
                .find(|r| r.id == id)
                .ok_or_else(|| invalid(format!("repository '{id}' not found")))?;
            let path = dir.join(format!("{id}.toml"));
            base.enabled = enabled;
            base.scope = RepoScope::User;
            base.path = Some(path.clone());
            (path, base)
        };

    updated.scope = scope;
    updated.path = Some(path.clone());
    let bytes = serialize_repo_toml(&updated.to_file())?;
    write_atomic_checked(&path, &bytes)?;

    Ok(RepoMutationReport {
        action: if enabled { "enabled" } else { "disabled" }.to_owned(),
        scope,
        path: path.display().to_string(),
        repo: updated.to_view(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths(root: &Path) -> ConfigPaths {
        ConfigPaths {
            system_dir: root.join("etc-agt"),
            user_dir: Some(root.join("user-agt")),
        }
    }

    #[test]
    fn repo_id_and_url_validation() {
        for good in ["official", "corp-internal", "a1.b_2-c", "0"] {
            assert!(validate_repo_id(good).is_ok(), "should accept {good}");
        }
        for bad in [
            "",
            "-leading",
            ".dot",
            "_under",
            "Upper",
            "has space",
            "a/b",
            &"a".repeat(65),
        ] {
            assert!(validate_repo_id(bad).is_err(), "should reject {bad}");
        }
        assert!(validate_repo_url("https://marketplace.aegyce.com/catalog.json").is_ok());
        assert!(validate_repo_url("/srv/agt/catalog.json").is_ok());
        for bad_url in [
            "",
            "http://example.com/catalog.json",
            "ftp://example.com/catalog.json",
            "file:///etc/passwd",
            "https://user:pass@example.com/catalog.json",
            " https://aegyce.com/catalog.json",
        ] {
            assert!(
                validate_repo_url(bad_url).is_err(),
                "should reject {bad_url}"
            );
        }
    }

    #[test]
    fn precedence_builtin_system_user_override_and_disable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = temp_paths(tmp.path());

        // 1. Empty dirs fall back to built-in official
        let resolved = load_resolved_config(&paths).unwrap();
        assert_eq!(resolved.config, AgtConfig::default());
        assert_eq!(resolved.repos.len(), 1);
        assert_eq!(resolved.repos[0].id, "official");
        assert_eq!(resolved.repos[0].scope, RepoScope::Builtin);
        assert_eq!(resolved.repos[0].priority, 10);

        // 2. System config + system repos
        fs::create_dir_all(paths.system_repos_dir()).unwrap();
        fs::write(
            paths.system_config_file(),
            "default_target = \"local\"\ntimeout_secs = 30\nstrict_official_only = false\n",
        )
        .unwrap();
        fs::write(
            paths.system_repos_dir().join("10-official.toml"),
            r#"
id = "official"
name = "System Official"
enabled = true
priority = 20
urls = ["https://marketplace.aegyce.com/catalog.json"]
trust_dir = "/etc/aegyce-runtime/publishers"
"#,
        )
        .unwrap();
        fs::write(
            paths.system_repos_dir().join("20-corp.toml"),
            r#"
id = "corp"
name = "Corp Agents"
enabled = true
priority = 5
urls = ["https://corp.example.com/catalog.json"]
"#,
        )
        .unwrap();

        let resolved = load_resolved_config(&paths).unwrap();
        assert_eq!(resolved.config.default_target, InstallTarget::Local);
        assert_eq!(resolved.config.timeout_secs, 30);
        // Sorted by priority ascending: corp (5), then official (20)
        assert_eq!(
            resolved
                .repos
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["corp", "official"]
        );
        assert_eq!(resolved.repos[1].scope, RepoScope::System);

        // 3. User config overrides system config and disables corp repo cleanly
        fs::create_dir_all(paths.user_repos_dir().unwrap()).unwrap();
        fs::write(
            paths.user_config_file().unwrap(),
            "default_target = \"auto\"\ntimeout_secs = 45\n",
        )
        .unwrap();
        fs::write(
            paths.user_repos_dir().unwrap().join("corp.toml"),
            "id = \"corp\"\nenabled = false\n",
        )
        .unwrap();

        let resolved = load_resolved_config(&paths).unwrap();
        assert_eq!(resolved.config.default_target, InstallTarget::Auto);
        assert_eq!(resolved.config.timeout_secs, 45);
        let corp = resolved.repos.iter().find(|r| r.id == "corp").unwrap();
        assert!(!corp.enabled);
        assert_eq!(corp.scope, RepoScope::User);
        assert_eq!(corp.urls, vec!["https://corp.example.com/catalog.json"]);

        let active = select_repositories(&resolved, None).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, "official");
        assert!(select_repositories(&resolved, Some("corp")).is_err());
    }

    #[test]
    fn repo_add_disable_enable_remove_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = temp_paths(tmp.path());

        let added = add_repo(
            &paths,
            AddRepoOptions {
                id: "dev".into(),
                url: "/tmp/dev-catalog.json".into(),
                fallback_urls: vec!["https://mirror.example.com/catalog.json".into()],
                name: Some("Dev Repo".into()),
                priority: Some(5),
                trust_dir: Some(PathBuf::from("/tmp/dev-trust")),
                system: false,
            },
        )
        .unwrap();
        assert_eq!(added.action, "added");
        assert_eq!(added.repo.priority, 5);
        assert_eq!(added.repo.urls.len(), 2);

        let listed = list_repos(&paths).unwrap();
        assert_eq!(listed.count, 2);
        assert_eq!(listed.repos[0].id, "dev");
        assert_eq!(listed.repos[1].id, "official");

        let disabled = set_repo_enabled(&paths, "dev", false, false).unwrap();
        assert!(!disabled.repo.enabled);
        let enabled = set_repo_enabled(&paths, "dev", true, false).unwrap();
        assert!(enabled.repo.enabled);

        let removed = remove_repo(&paths, "dev", false).unwrap();
        assert_eq!(removed.action, "removed");
        let listed = list_repos(&paths).unwrap();
        assert_eq!(listed.count, 1);
        assert_eq!(listed.repos[0].id, "official");
    }
}
