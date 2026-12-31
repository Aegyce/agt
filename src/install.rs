//! Marketplace catalog discovery, verified installation, runtime handoff,
//! and local standalone agent registry management.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::{
    Agent,
    config::{Config, RedirectAuthHeaders},
    tls::{RootCerts, TlsConfig, TlsProvider},
};
use url::Url;

use crate::{
    AGT_VERSION, PackageError,
    archive::{Archive, VerifiedArchiveFile},
    catalog::{Catalog, CatalogAgent, MAX_CATALOG_BYTES},
    crypto::{PublisherPolicy, TrustStore, TrustVerification, verify_verified_file_signature},
    format_byte_size,
    guard::{bounded_read, open_regular_file},
    identity::{AgentOrigin, github_repository, name_key, source_directory},
    invalid, is_large_archive,
    repo::{
        ConfigPaths, RepoConfig, ResolvedConfig, load_resolved_config, select_repositories,
        write_atomic_checked,
    },
    spec::{agent_id as valid_agent_id, identifier as valid_namespace, parse_version},
};

pub use crate::repo::{
    DEFAULT_CATALOG_URL, FALLBACK_CATALOG_URL, InstallTarget, validate_remote_https_url,
};

/// Compiled-in public Aegyce OS Official Publisher Root X.509 certificate.
pub const OFFICIAL_ROOT_PEM: &[u8] = include_bytes!("official_root.pem");

/// Official marketplace CRL bundle URL.
pub const DEFAULT_TRUST_REVOCATIONS_URL: &str =
    "https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/trust/revocations.pem";
/// Official marketplace publisher trust policy URL.
pub const DEFAULT_TRUST_POLICY_URL: &str =
    "https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/trust/policy.json";

/// System-managed trust directory on Aegyce OS.
pub const SYSTEM_TRUST_DIR: &str = "/etc/aegyce-runtime/publishers";
/// System-managed Aegyce access portal Unix socket path.
pub const SYSTEM_LOGIN_SOCK: &str = "/run/aegyce-runtime-access-portal/login.sock";
/// Default Aegyce CLI path on Aegyce OS.
pub const SYSTEM_AEGYCE_BIN: &str = "/usr/bin/aegyce";

/// Maximum size for remote or local trust metadata files (2 MiB).
pub const MAX_TRUST_BYTES: usize = 2 * 1024 * 1024;

const MAX_REDIRECTS: usize = 5;
const REGISTRY_SCHEMA_VERSION: &str = "agt-registry/1";

/// Origin of a loaded marketplace catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogOrigin {
    /// Fetched from an HTTPS URL.
    Remote(String),
    /// Loaded from a local filesystem path (stores parent directory).
    LocalFile { path: PathBuf, dir: PathBuf },
}

/// Loaded catalog together with its resolved source origin.
#[derive(Clone, Debug)]
pub struct LoadedCatalog {
    pub origin: CatalogOrigin,
    pub source_display: String,
    pub catalog: Catalog,
}

impl CatalogAgent {
    fn resolve_asset(&self, origin: &CatalogOrigin) -> Result<AssetSource, PackageError> {
        if let Some(raw) = self.download_url.as_deref() {
            if raw.starts_with("https://") {
                return Ok(AssetSource::Https(validate_remote_https_url(raw)?));
            }
            if raw.contains("://") {
                return Err(invalid(format!(
                    "catalog download_url must use credential-free HTTPS: {raw}"
                )));
            }
            return match origin {
                CatalogOrigin::LocalFile { dir, .. } => {
                    Ok(AssetSource::LocalFile(resolve_safe_local_child(dir, raw)?))
                }
                CatalogOrigin::Remote(_) => Err(invalid(
                    "remote catalog must not reference local filesystem paths",
                )),
            };
        }

        match self.distribution.as_str() {
            "github-release" => {
                if self.repository.is_empty()
                    || self.release_tag.is_empty()
                    || self.asset_name.is_empty()
                {
                    return Err(invalid(format!(
                        "catalog entry '{}' missing github-release coordinates",
                        self.agent_uid
                    )));
                }
                validate_url_segment(&self.release_tag, "release_tag")?;
                validate_url_segment(&self.asset_name, "asset_name")?;
                let repo = self.repository.trim_end_matches('/');
                let raw_url = format!(
                    "{repo}/releases/download/{}/{}",
                    self.release_tag, self.asset_name
                );
                Ok(AssetSource::Https(validate_remote_https_url(&raw_url)?))
            }
            "local" => match origin {
                CatalogOrigin::LocalFile { dir, .. } => {
                    if self.asset_name.is_empty() {
                        return Err(invalid(format!(
                            "local catalog entry '{}' missing asset_name",
                            self.agent_uid
                        )));
                    }
                    Ok(AssetSource::LocalFile(resolve_safe_local_child(
                        dir,
                        &self.asset_name,
                    )?))
                }
                CatalogOrigin::Remote(_) => Err(invalid(
                    "remote catalog must not use local file distribution",
                )),
            },
            other => Err(invalid(format!(
                "unsupported catalog distribution '{other}' for '{}'",
                self.agent_uid
            ))),
        }
    }
}

enum AssetSource {
    Https(Url),
    LocalFile(PathBuf),
}

/// Parsed install target (publisher@package, UID, unique slug, or local archive).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallSpec {
    LocalFile(PathBuf),
    Marketplace {
        selector: String,
        version: Option<String>,
    },
}

/// Options for `agt install`.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// Reserve standard output for a single JSON receipt, including delegated installs.
    pub json: bool,
    pub spec: String,
    pub catalog: Option<String>,
    pub repo: Option<String>,
    pub trust_dir: Option<PathBuf>,
    pub target: Option<InstallTarget>,
    pub dir: Option<PathBuf>,
    pub allow_unsigned: bool,
    pub dry_run: bool,
}

/// Structured result for `agt install` (used for `--json` and tests).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallReport {
    pub installed: bool,
    pub dry_run: bool,
    pub target: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_uid: Option<String>,
    pub agent_source_id: String,
    pub agent_id: String,
    pub display_name: String,
    pub kind: String,
    pub version: String,
    pub publisher_namespace: String,
    pub sha256: String,
    pub archive_size: u64,
    pub large_package_risk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_package_reason: Option<String>,
    pub descriptor_sha256: String,
    pub tree_sha256: String,
    pub signed: bool,
    pub trust_verified: bool,
    pub certified_namespace: bool,
    pub origin: AgentOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_repo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_anchor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aegyce_bin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_command: Option<Vec<String>>,
}

/// Outcome returned by [`install_agent`].
#[derive(Clone, Debug)]
pub enum InstallOutcome {
    /// Handed off live to `aegyce agent install <abs.agt>`.
    DelegatedToAegyce(InstallReport),
    /// Completed in local managed mode or `--dry-run`.
    Report(InstallReport),
}

/// Local standalone registry persisted at `<local_dir>/registry.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalRegistry {
    pub schema_version: String,
    #[serde(default)]
    pub agents: Vec<InstalledAgentRecord>,
}

impl Default for LocalRegistry {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION.to_owned(),
            agents: Vec::new(),
        }
    }
}

/// Single installed agent record inside `registry.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledAgentRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_uid: Option<String>,
    pub agent_id: String,
    pub display_name: String,
    pub kind: String,
    pub version: String,
    pub publisher_namespace: String,
    pub agent_source_id: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_package_reason: Option<String>,
    pub descriptor_sha256: String,
    pub tree_sha256: String,
    pub signed: bool,
    pub trust_verified: bool,
    pub certified_namespace: bool,
    pub origin: AgentOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_repo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_anchor: Option<String>,
    pub source: String,
    pub install_path: String,
    pub installed_at: String,
}

/// Structured result for `agt search`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchReport {
    pub catalog: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
    pub count: usize,
    pub agents: Vec<CatalogAgent>,
}

/// Structured result for `agt list` in local mode.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListReport {
    pub target: String,
    pub dir: String,
    pub count: usize,
    pub agents: Vec<InstalledAgentRecord>,
}

/// Structured result for `agt remove` in local mode.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoveReport {
    pub removed: bool,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_uid: Option<String>,
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub dir: String,
}

fn validate_url_segment(segment: &str, label: &str) -> Result<(), PackageError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains(['/', '\\', '?', '#', '@'])
        || segment.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid(format!("invalid catalog {label}: {segment}")));
    }
    Ok(())
}

fn resolve_safe_local_child(base: &Path, relative: &str) -> Result<PathBuf, PackageError> {
    if relative.is_empty() {
        return Err(invalid("empty local asset path in catalog"));
    }
    let rel = Path::new(relative);
    if rel.is_absolute() {
        return Err(invalid(format!(
            "catalog local path must be relative: {relative}"
        )));
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => {
                return Err(invalid(format!(
                    "catalog local path contains forbidden traversal: {relative}"
                )));
            }
        }
    }
    Ok(base.join(rel))
}

fn build_https_agent(timeout_secs: u64) -> Agent {
    let connect_secs = timeout_secs.clamp(1, 15);
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(crypto_provider)
        .build();
    Config::builder()
        .https_only(true)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .redirect_auth_headers(RedirectAuthHeaders::Never)
        .user_agent(format!("agt/{AGT_VERSION}"))
        .timeout_connect(Some(Duration::from_secs(connect_secs)))
        .timeout_global(Some(Duration::from_secs(timeout_secs.max(1))))
        .tls_config(tls)
        .build()
        .new_agent()
}

fn build_streaming_https_agent(timeout_secs: u64) -> Agent {
    let connect_secs = timeout_secs.clamp(1, 15);
    let io_secs = timeout_secs.max(1);
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(crypto_provider)
        .build();
    Config::builder()
        .https_only(true)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .redirect_auth_headers(RedirectAuthHeaders::Never)
        .user_agent(format!("agt/{AGT_VERSION}"))
        .timeout_connect(Some(Duration::from_secs(connect_secs)))
        .timeout_recv_response(Some(Duration::from_secs(io_secs)))
        .timeout_per_read(Some(Duration::from_secs(io_secs)))
        .tls_config(tls)
        .build()
        .new_agent()
}

/// Streams a remote credential-free HTTPS `.agt` archive directly to `dest` without a hard
/// byte cap, returning `(bytes_written, sha256_hex)`.
pub fn fetch_https_to_file_with_timeout(
    raw_url: &str,
    dest: &mut File,
    timeout_secs: u64,
) -> Result<(u64, String), PackageError> {
    let mut current_url = validate_remote_https_url(raw_url)?;
    let agent = build_streaming_https_agent(timeout_secs);

    for hop in 0..=MAX_REDIRECTS {
        let response = agent
            .get(current_url.as_str())
            .call()
            .map_err(|err| invalid(format!("HTTPS request failed for {current_url}: {err}")))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err(invalid(format!(
                    "too many HTTPS redirects while fetching {raw_url}"
                )));
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    invalid(format!("redirect missing Location header: {current_url}"))
                })?;
            let resolved = current_url
                .join(location)
                .map_err(|err| invalid(format!("invalid redirect target '{location}': {err}")))?;
            current_url = validate_remote_https_url(resolved.as_str())?;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(invalid(format!(
                "HTTPS request failed with status {status} for {current_url}"
            )));
        }
        let mut reader = response.into_body().into_reader();
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dest.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        dest.sync_all()?;
        return Ok((total, format!("{:x}", hasher.finalize())));
    }
    Err(invalid(format!(
        "exceeded redirect limit while fetching {raw_url}"
    )))
}

/// Fetches a remote credential-free HTTPS resource using an explicit global timeout in seconds.
pub fn fetch_https_bounded_with_timeout(
    raw_url: &str,
    max_bytes: usize,
    timeout_secs: u64,
) -> Result<Vec<u8>, PackageError> {
    let mut current_url = validate_remote_https_url(raw_url)?;
    let agent = build_https_agent(timeout_secs);

    for hop in 0..=MAX_REDIRECTS {
        let response = agent
            .get(current_url.as_str())
            .call()
            .map_err(|err| invalid(format!("HTTPS request failed for {current_url}: {err}")))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err(invalid(format!(
                    "too many HTTPS redirects while fetching {raw_url}"
                )));
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    invalid(format!("redirect missing Location header: {current_url}"))
                })?;
            let resolved = current_url
                .join(location)
                .map_err(|err| invalid(format!("invalid redirect target '{location}': {err}")))?;
            current_url = validate_remote_https_url(resolved.as_str())?;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(invalid(format!(
                "HTTPS request failed with status {status} for {current_url}"
            )));
        }
        if let Some(len) = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && len > max_bytes as u64
        {
            return Err(invalid(format!(
                "remote response from {current_url} exceeds {max_bytes} byte limit"
            )));
        }
        let mut bytes = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(max_bytes as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > max_bytes {
            return Err(invalid(format!(
                "remote response from {current_url} exceeds {max_bytes} byte limit"
            )));
        }
        return Ok(bytes);
    }
    Err(invalid(format!(
        "exceeded redirect limit while fetching {raw_url}"
    )))
}

// Reserve version-shaped suffixes for existing slug@X.Y and UID@X.Y commands.
fn version_suffix(value: &str) -> bool {
    value.split_once('.').is_some_and(|(major, rest)| {
        !major.is_empty()
            && major.bytes().all(|b| b.is_ascii_digit())
            && rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
    })
}

/// Return a copyable publisher@package argument, or None if the UID is needed.
pub fn publisher_selector(publisher: &str, slug: &str) -> Option<String> {
    (valid_namespace(publisher)
        && !publisher.starts_with('-')
        && valid_agent_id(slug)
        && !version_suffix(slug)
        && !slug.ends_with(".agt"))
    .then(|| format!("{publisher}@{slug}"))
}

/// Parses an install `<spec>` into either a local `.agt` file path or a marketplace identifier.
pub fn parse_install_spec(spec: &str) -> Result<InstallSpec, PackageError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(invalid("install target specification must not be empty"));
    }
    if trimmed.contains("://") {
        return Err(invalid(
            "install target must be publisher@package, a UID, a unique package slug, or a local .agt file path",
        ));
    }
    let path = Path::new(trimmed);
    let looks_like_path = trimmed.ends_with(".agt")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
        || (!trimmed.contains('@') && path.exists());
    if looks_like_path {
        return Ok(InstallSpec::LocalFile(path.to_path_buf()));
    }
    let (selector, version) = match trimmed.split_once('@') {
        Some((selector, version)) if version_suffix(version) => {
            parse_version(version)?;
            (selector, Some(version.to_owned()))
        }
        Some((publisher, slug)) => {
            let selector =
                publisher_selector(&publisher.to_ascii_lowercase(), &slug.to_ascii_lowercase())
                    .ok_or_else(|| {
                        invalid("expected publisher@package (use -v X.Y for a version)")
                    })?;
            return Ok(InstallSpec::Marketplace {
                selector,
                version: None,
            });
        }
        None => (trimmed, None),
    };
    if !valid_agent_id(selector) {
        return Err(invalid(format!(
            "invalid agent_uid or package_slug '{selector}'"
        )));
    }
    Ok(InstallSpec::Marketplace {
        selector: selector.to_owned(),
        version,
    })
}

/// Loads a catalog from a configured repository by trying its `urls` in order.
pub fn load_repo_catalog(
    repo: &RepoConfig,
    timeout_secs: u64,
) -> Result<LoadedCatalog, PackageError> {
    let mut errors = Vec::new();
    for (idx, url) in repo.urls.iter().enumerate() {
        match load_single_catalog_with_timeout(url, timeout_secs) {
            Ok(loaded) => return Ok(loaded),
            Err(err) => {
                if idx + 1 < repo.urls.len() {
                    eprintln!(
                        "agt: repo '{}' URL '{}' unavailable ({err}); trying fallback '{}'",
                        repo.id,
                        url,
                        repo.urls[idx + 1]
                    );
                }
                errors.push(format!("{url}: {err}"));
            }
        }
    }
    Err(invalid(format!(
        "failed to load catalog for repository '{}' ({})",
        repo.id,
        errors.join("; ")
    )))
}

fn load_single_catalog_with_timeout(
    source: &str,
    timeout_secs: u64,
) -> Result<LoadedCatalog, PackageError> {
    let (origin, source_display, bytes) = if source.starts_with("https://") {
        let url = validate_remote_https_url(source)?;
        let bytes =
            fetch_https_bounded_with_timeout(url.as_str(), MAX_CATALOG_BYTES, timeout_secs)?;
        (
            CatalogOrigin::Remote(url.to_string()),
            url.to_string(),
            bytes,
        )
    } else if source.contains("://") {
        return Err(invalid(format!(
            "catalog must be a credential-free HTTPS URL or local file path: {source}"
        )));
    } else {
        let path = PathBuf::from(source);
        let bytes = bounded_read(&path, MAX_CATALOG_BYTES)?;
        let canonical = fs::canonicalize(&path)?;
        let dir = canonical
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        (
            CatalogOrigin::LocalFile {
                path: canonical.clone(),
                dir,
            },
            canonical.display().to_string(),
            bytes,
        )
    };

    let catalog = Catalog::parse(&bytes)?;
    Ok(LoadedCatalog {
        origin,
        source_display,
        catalog,
    })
}

/// Matches every keyword or publisher constraint, in any order.
pub fn search_catalog(loaded: &LoadedCatalog, query: Option<&str>) -> SearchReport {
    let query = query.unwrap_or_default().to_ascii_lowercase();
    let terms = query.split_whitespace();
    let agents: Vec<_> = loaded
        .catalog
        .agents
        .iter()
        .filter(|agent| {
            terms.clone().all(|term| {
                if let Some(ns) = term.strip_prefix('@') {
                    return agent.publisher_namespace.eq_ignore_ascii_case(ns);
                }
                if let Some((publisher, slug)) = term.split_once('@') {
                    return agent.publisher_namespace == publisher && agent.package_slug == slug;
                }
                [
                    agent.agent_uid.as_str(),
                    agent.package_slug.as_str(),
                    agent.source_label(),
                    agent.display_name.as_str(),
                    agent.publisher_namespace.as_str(),
                    agent.summary.en.as_str(),
                    agent.summary.zh_cn.as_str(),
                ]
                .iter()
                .any(|field| field.to_ascii_lowercase().contains(term))
            })
        })
        .cloned()
        .collect();

    SearchReport {
        catalog: loaded.source_display.clone(),
        repos: Vec::new(),
        count: agents.len(),
        agents,
    }
}

/// Searches enabled repositories in ascending `(priority, id)` order (or an explicit `--catalog`).
pub fn search_repositories(
    paths: &ConfigPaths,
    query: Option<&str>,
    catalog_override: Option<&str>,
    repo_filter: Option<&str>,
) -> Result<SearchReport, PackageError> {
    if catalog_override.is_some() && repo_filter.is_some() {
        return Err(invalid("--catalog and --repo cannot be combined"));
    }
    let resolved = load_resolved_config(paths)?;
    if let Some(source) = catalog_override {
        let loaded = load_single_catalog_with_timeout(source, resolved.config.timeout_secs)?;
        return Ok(search_catalog(&loaded, query));
    }

    let selected = select_repositories(&resolved, repo_filter)?;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut combined_agents = Vec::new();
    let mut queried_repos = Vec::new();
    let mut catalog_displays = Vec::new();
    let mut failures = Vec::new();

    for repo in selected {
        match load_repo_catalog(repo, resolved.config.timeout_secs) {
            Ok(loaded) => {
                queried_repos.push(repo.id.clone());
                catalog_displays.push(loaded.source_display.clone());
                let partial = search_catalog(&loaded, query);
                for mut agent in partial.agents {
                    let key = (agent.agent_uid.clone(), agent.version.clone());
                    if seen.insert(key) {
                        agent.repo = Some(repo.id.clone());
                        combined_agents.push(agent);
                    }
                }
            }
            Err(err) => {
                eprintln!(
                    "agt: warning: skipping unavailable repository '{}': {err}",
                    repo.id
                );
                failures.push(format!("{}: {err}", repo.id));
            }
        }
    }

    if queried_repos.is_empty() {
        return Err(invalid(format!(
            "failed to query any enabled repository ({})",
            failures.join("; ")
        )));
    }

    Catalog::check_publishers(&combined_agents)?;
    Ok(SearchReport {
        catalog: catalog_displays.join(", "),
        repos: queried_repos,
        count: combined_agents.len(),
        agents: combined_agents,
    })
}

/// Detects an active Aegyce OS runtime CLI binary via `AEGYCE_CLI_BIN` or system portal socket.
pub fn detect_aegyce_bin() -> Option<PathBuf> {
    if let Some(val) = env::var_os("AEGYCE_CLI_BIN")
        && !val.is_empty()
    {
        return Some(PathBuf::from(val));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let sock_ok = fs::metadata(SYSTEM_LOGIN_SOCK)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false);
        let bin_path = Path::new(SYSTEM_AEGYCE_BIN);
        let bin_ok = fs::metadata(bin_path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false);
        if sock_ok && bin_ok {
            return Some(bin_path.to_path_buf());
        }
    }
    None
}

fn resolve_target_bin(target: InstallTarget) -> Result<Option<PathBuf>, PackageError> {
    match target {
        InstallTarget::Local => Ok(None),
        InstallTarget::Auto => Ok(detect_aegyce_bin()),
        InstallTarget::Aegyce => detect_aegyce_bin().map(Some).ok_or_else(|| {
            invalid(
                "Aegyce OS runtime not detected (expected /run/aegyce-runtime-access-portal/login.sock and /usr/bin/aegyce, or AEGYCE_CLI_BIN)",
            )
        }),
    }
}

/// Resolves the local standalone management directory (`--dir`, `$XDG_DATA_HOME/agt`, or `~/.local/share/agt`).
pub fn resolve_local_dir(dir_override: Option<&Path>) -> Result<PathBuf, PackageError> {
    if let Some(dir) = dir_override {
        return Ok(dir.to_path_buf());
    }
    if let Some(xdg) = env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Ok(p.join("agt"));
        }
    }
    let home = env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid("HOME environment variable is not set; pass --dir <DIR>"))?;
    Ok(PathBuf::from(home).join(".local").join("share").join("agt"))
}

fn default_trust_cache_dir() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p.join("agt").join("trust"));
        }
    }
    env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".config").join("agt").join("trust"))
}

fn read_optional_regular(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, PackageError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid(format!(
            "trust file must be a regular file (not symlink): {}",
            path.display()
        )));
    }
    Ok(Some(bounded_read(path, max_bytes)?))
}

fn validate_crl_pem(bytes: &[u8]) -> Result<(), PackageError> {
    let blocks = pem::parse_many(bytes)
        .map_err(|err| invalid(format!("invalid revocations.pem PEM: {err}")))?;
    if blocks.is_empty() || blocks.iter().any(|b| b.tag() != "X509 CRL") {
        return Err(invalid("revocations.pem must contain X509 CRL PEM blocks"));
    }
    Ok(())
}

fn parse_policy_json(bytes: &[u8]) -> Result<PublisherPolicy, PackageError> {
    serde_json::from_slice(bytes).map_err(|err| invalid(format!("invalid policy.json: {err}")))
}

fn cache_trust_file(cache_dir: &Path, name: &str, bytes: &[u8]) {
    let path = cache_dir.join(name);
    if let Err(err) = write_atomic_checked(&path, bytes) {
        eprintln!("agt: warning: failed to cache {}: {err}", path.display());
    }
}

/// Explicit and system trust stores take precedence. Online installs refresh policy and
/// revocations; offline local files can also use the signed release's public trust snapshot.
fn resolve_trust_store(
    trust_dir: Option<&Path>,
    catalog: Option<&LoadedCatalog>,
    refresh_timeout: Option<u64>,
) -> Result<TrustStore, PackageError> {
    if let Some(dir) = trust_dir {
        return TrustStore::from_dir(dir);
    }

    let system_dir = Path::new(SYSTEM_TRUST_DIR);
    if system_dir.join("publishers.pem").is_file()
        && File::open(system_dir.join("publishers.pem")).is_ok()
    {
        return TrustStore::from_dir(system_dir);
    }

    // Always anchor to compiled-in official root CA; never accept root CA from network/cache.
    let anchors_pem = OFFICIAL_ROOT_PEM.to_vec();

    // If using a local catalog, check sibling trust/ directory first.
    if let Some(loaded) = catalog
        && let CatalogOrigin::LocalFile { dir, .. } = &loaded.origin
    {
        let rev_rel = loaded
            .catalog
            .trust
            .as_ref()
            .map(|t| t.revocations.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("trust/revocations.pem");
        let pol_rel = loaded
            .catalog
            .trust
            .as_ref()
            .map(|t| t.policy.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("trust/policy.json");

        let rev_path = resolve_safe_local_child(dir, rev_rel)?;
        let pol_path = resolve_safe_local_child(dir, pol_rel)?;
        let revocations_pem = read_optional_regular(&rev_path, MAX_TRUST_BYTES)?;
        if let Some(ref bytes) = revocations_pem {
            validate_crl_pem(bytes)?;
        }
        let policy = read_optional_regular(&pol_path, MAX_TRUST_BYTES)?
            .map(|b| parse_policy_json(&b))
            .transpose()?;

        if revocations_pem.is_some() || policy.is_some() {
            if revocations_pem.is_none() || policy.is_none() {
                return Err(invalid(format!(
                    "local catalog trust directory incomplete under {}",
                    dir.display()
                )));
            }
            return Ok(TrustStore {
                anchors_pem,
                revocations_pem,
                policy,
            });
        }
    }

    // An unavailable network must not erase an earlier revocation or replace an
    // invalid cache with the bundled policy. Catalog downloads still need live or cached data.
    let local = catalog.is_none();
    let revocations_pem = trust_material(
        "revocations.pem",
        DEFAULT_TRUST_REVOCATIONS_URL,
        refresh_timeout,
        local.then_some(include_bytes!("official_revocations.pem").as_slice()),
        |bytes| {
            validate_crl_pem(bytes)?;
            Ok(bytes.to_vec())
        },
    )?;
    let policy = trust_material(
        "policy.json",
        DEFAULT_TRUST_POLICY_URL,
        refresh_timeout,
        local.then_some(include_bytes!("official_policy.json").as_slice()),
        parse_policy_json,
    )?;
    Ok(TrustStore {
        anchors_pem,
        revocations_pem: Some(revocations_pem),
        policy: Some(policy),
    })
}

fn trust_material<T>(
    name: &str,
    url: &str,
    refresh_timeout: Option<u64>,
    bundled: Option<&[u8]>,
    parse: impl Fn(&[u8]) -> Result<T, PackageError>,
) -> Result<T, PackageError> {
    let cache = default_trust_cache_dir();
    if let Some(timeout) = refresh_timeout
        && let Ok(bytes) = fetch_https_bounded_with_timeout(url, MAX_TRUST_BYTES, timeout)
    {
        let value = parse(&bytes)?;
        if let Some(dir) = cache {
            cache_trust_file(&dir, name, &bytes);
        }
        return Ok(value);
    }
    if let Some(dir) = cache
        && let Some(bytes) = read_optional_regular(&dir.join(name), MAX_TRUST_BYTES)?
    {
        return parse(&bytes);
    }
    parse(bundled.ok_or_else(|| invalid(format!("failed to fetch {name} and no cache exists")))?)
}

/// Verify the CMS signature and publisher of a local file without loading a catalog.
/// Unknown authorities can still sign developer packages. All other verification errors are final.
pub fn local_publisher(
    verified: &VerifiedArchiveFile,
    trust_dir: Option<&Path>,
    refresh_timeout: Option<u64>,
) -> Result<TrustVerification, PackageError> {
    let store = resolve_trust_store(trust_dir, None, None)?;
    let result = match verify_verified_file_signature(verified, Some(&store)) {
        Err(PackageError::UntrustedPublisher) if trust_dir.is_none() => {
            return Ok(TrustVerification::default());
        }
        result => result?,
    };
    // Only a publisher certified after this tool shipped might need a policy download.
    // Never replace an explicit policy or override a withdrawal in the local cache.
    if let Some(timeout) = refresh_timeout
        && !result.certified_namespace
        && trust_dir.is_none()
        && !Path::new(SYSTEM_TRUST_DIR).join("publishers.pem").is_file()
        && !default_trust_cache_dir().is_some_and(|d| d.join("policy.json").exists())
    {
        let refreshed = resolve_trust_store(None, None, Some(timeout))?;
        return verify_verified_file_signature(verified, Some(&refreshed));
    }
    Ok(result)
}

/// Installs an agent from configured repositories or a local `.agt` file.
pub fn install_agent(options: &InstallOptions) -> Result<InstallOutcome, PackageError> {
    install_agent_with_paths(options, &ConfigPaths::from_env())
}

/// Installs an agent using explicit configuration root paths.
pub fn install_agent_with_paths(
    options: &InstallOptions,
    paths: &ConfigPaths,
) -> Result<InstallOutcome, PackageError> {
    install_agent_with_version(options, paths, None)
}

/// Install a specific marketplace release, or the current release when omitted.
pub fn install_agent_with_version(
    options: &InstallOptions,
    paths: &ConfigPaths,
    package_version: Option<&str>,
) -> Result<InstallOutcome, PackageError> {
    if options.catalog.is_some() && options.repo.is_some() {
        return Err(invalid("--catalog and --repo cannot be combined"));
    }
    let mut spec = parse_install_spec(&options.spec)?;
    if let Some(requested) = package_version {
        let InstallSpec::Marketplace { version, .. } = &mut spec else {
            return Err(invalid("--pkg-version cannot be used with a local file"));
        };
        if version.is_some() {
            return Err(invalid("specify the package version only once"));
        }
        parse_version(requested)?;
        *version = Some(requested.to_owned());
    }
    let resolved = load_resolved_config(paths)?;
    let effective_target = options.target.unwrap_or(resolved.config.default_target);
    let target_bin = resolve_target_bin(effective_target)?;

    match spec {
        InstallSpec::Marketplace { selector, version } => install_from_marketplace(
            options,
            &resolved,
            &selector,
            version.as_deref(),
            target_bin.as_deref(),
        ),
        InstallSpec::LocalFile(path) => {
            install_from_local_file(options, &resolved, &path, target_bin.as_deref())
        }
    }
}

fn is_uid(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn install_from_marketplace(
    options: &InstallOptions,
    resolved: &ResolvedConfig,
    selector: &str,
    requested_version: Option<&str>,
    target_bin: Option<&Path>,
) -> Result<InstallOutcome, PackageError> {
    let timeout_secs = resolved.config.timeout_secs;
    let by_uid = is_uid(selector);
    let (publisher, slug) = selector
        .split_once('@')
        .map_or((None, selector), |(p, s)| (Some(p), s));
    let mut matched = None;
    let mut candidates = BTreeMap::new();
    // Keep repository priority. A version selects a release, never a publisher.
    let mut consider =
        |loaded: LoadedCatalog, repo: Option<&RepoConfig>| -> Result<bool, PackageError> {
            let mut best = None;
            for (i, agent) in loaded.catalog.agents.iter().enumerate() {
                let key = if by_uid {
                    &agent.agent_uid
                } else {
                    &agent.package_slug
                };
                if key != slug || publisher.is_some_and(|p| agent.publisher_namespace != p) {
                    continue;
                }
                candidates
                    .entry(agent.agent_uid.clone())
                    .or_insert_with(|| {
                        (
                            agent.publisher_namespace.clone(),
                            agent.source_label().to_owned(),
                        )
                    });
                if matched.is_some() || requested_version.is_some_and(|v| agent.version != v) {
                    continue;
                }
                let version = parse_version(&agent.version)?;
                if best.as_ref().is_none_or(|(_, current)| version > *current) {
                    best = Some((i, version));
                }
            }
            if let Some((index, _)) = best {
                matched = Some((
                    loaded,
                    index,
                    repo.and_then(|r| r.trust_dir.clone()),
                    repo.map(|r| r.id.clone()),
                ));
                return Ok(by_uid);
            }
            Ok(false)
        };
    if let Some(source) = options.catalog.as_deref() {
        consider(
            load_single_catalog_with_timeout(source, timeout_secs)?,
            None,
        )?;
    } else {
        let selected = select_repositories(resolved, options.repo.as_deref())?;
        let mut failures = Vec::new();
        for repo in &selected {
            match load_repo_catalog(repo, timeout_secs) {
                Ok(loaded) => {
                    if consider(loaded, Some(repo))? {
                        break;
                    }
                }
                Err(err) => {
                    eprintln!("agt: warning: repository '{}' unavailable ({err})", repo.id);
                    failures.push(format!("{}: {err}", repo.id));
                }
            }
        }
        if failures.len() == selected.len() {
            return Err(invalid(format!(
                "failed to query any enabled repository ({})",
                failures.join("; ")
            )));
        }
    }
    if candidates.len() > 1 {
        let labels = candidates
            .into_iter()
            .map(
                |(uid, (namespace, source))| match publisher_selector(&namespace, slug) {
                    Some(name) if publisher.is_none() => format!("{name} ({source}, {uid})"),
                    _ => format!("{uid} ({source})"),
                },
            )
            .collect::<Vec<_>>();
        return Err(invalid(format!(
            "ambiguous package_slug '{selector}'. Choose a source: {}",
            labels.join(", ")
        )));
    }
    let (loaded, index, repo_trust_dir, repo_id) = matched.ok_or_else(|| {
        let version = requested_version
            .map(|v| format!(" version {v}"))
            .unwrap_or_default();
        invalid(format!(
            "agent '{selector}'{version} not found in marketplace catalog"
        ))
    })?;
    let entry = &loaded.catalog.agents[index];

    if !options.json
        && let Some(sz) = entry.size_bytes
        && is_large_archive(sz)
    {
        emit_large_package_stderr_warning(
            &entry.agent_uid,
            &entry.version,
            sz,
            entry.large_package_reason.as_deref(),
        );
    }

    let mut downloaded_temp: Option<tempfile::NamedTempFile> = None;
    let archive_path: PathBuf = match entry.resolve_asset(&loaded.origin)? {
        AssetSource::Https(url) => {
            let mut temp = tempfile::Builder::new()
                .prefix(&format!("agt-{}-", entry.agent_uid))
                .suffix(".agt")
                .tempfile()?;
            let (downloaded_len, downloaded_sha256) =
                fetch_https_to_file_with_timeout(url.as_str(), temp.as_file_mut(), timeout_secs)?;
            if downloaded_sha256 != entry.sha256 {
                return Err(invalid(format!(
                    "SHA-256 mismatch for '{}' (expected {}, got {})",
                    entry.agent_uid, entry.sha256, downloaded_sha256
                )));
            }
            if let Some(expected_size) = entry.size_bytes
                && downloaded_len != expected_size
            {
                return Err(invalid(format!(
                    "archive size_bytes mismatch for '{}' (expected {}, got {})",
                    entry.agent_uid, expected_size, downloaded_len
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                temp.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o644))?;
            }
            let path = temp.path().to_path_buf();
            downloaded_temp = Some(temp);
            path
        }
        AssetSource::LocalFile(path) => path,
    };

    let verified = Archive::verify_file_integrity(&archive_path)?;
    let actual_sha256 = verified.digest_hex();
    entry.check_archive(
        &actual_sha256,
        verified.archive_size,
        &verified.manifest,
        &verified.descriptor,
    )?;
    // Remote/catalog installs MUST ALWAYS be signed and verified against trusted roots.
    if !verified.signed {
        return Err(invalid(format!(
            "remote/catalog package '{}' is unsigned and cannot be installed (unsigned packages are only allowed for local .agt files with --allow-unsigned)",
            entry.agent_uid
        )));
    }

    let effective_trust_dir = options
        .trust_dir
        .as_deref()
        .or(repo_trust_dir.as_deref())
        .or(resolved.config.trust_dir.as_deref());
    let trust_store = resolve_trust_store(effective_trust_dir, Some(&loaded), Some(timeout_secs))?;
    let verification = verify_verified_file_signature(&verified, Some(&trust_store))?;
    if !verification.trust_verified || !verification.certified_namespace {
        return Err(invalid(format!(
            "marketplace package '{}' publisher namespace '{}' is not certified by trust policy",
            entry.agent_uid, verified.manifest.source.namespace
        )));
    }

    let outcome = finish_install(
        options,
        &verified,
        &archive_path,
        verification,
        Some(entry),
        repo_id,
        target_bin,
    );
    drop(downloaded_temp);
    outcome
}

fn install_from_local_file(
    options: &InstallOptions,
    resolved: &ResolvedConfig,
    path: &Path,
    target_bin: Option<&Path>,
) -> Result<InstallOutcome, PackageError> {
    // Always run full streaming archive verification: ZIP reproducibility, agent.toml schema + 1.0 + Python shebang,
    // descriptor.pb byte-for-byte equivalence, and full guard.rs security checks.
    let verified = Archive::verify_file_integrity(path)?;
    let canonical_source = fs::canonicalize(path)?;
    let effective_trust_dir = options
        .trust_dir
        .as_deref()
        .or(resolved.config.trust_dir.as_deref());
    let timeout_secs = resolved.config.timeout_secs;

    let verification = if verified.signed {
        match local_publisher(&verified, effective_trust_dir, Some(timeout_secs)) {
            Err(PackageError::UntrustedPublisher) if options.allow_unsigned => {
                TrustVerification::default()
            }
            result => result?,
        }
    } else {
        TrustVerification::default()
    };
    if !verification.certified_namespace && !options.allow_unsigned {
        let reason = if !verified.signed {
            "package is unsigned"
        } else if !verification.trust_verified {
            "package signature is not trusted by official publisher roots"
        } else {
            return Err(invalid(format!(
                "publisher namespace '{}' is not certified by the current policy. Check for an updated policy from your trusted publisher with --trust-dir",
                verified.manifest.source.namespace
            )));
        };
        return Err(uncertified_local_hint(
            &verified.descriptor.agent_id,
            reason,
            target_bin.is_some(),
        ));
    }

    finish_install(
        options,
        &verified,
        &canonical_source,
        verification,
        None,
        None,
        target_bin,
    )
}

fn emit_large_package_stderr_warning(
    agent_id: &str,
    version: &str,
    size_bytes: u64,
    reason: Option<&str>,
) {
    eprintln!(
        "agt: ⚠ Large package risk (>0.5 GiB): {agent_id} {version} is {}",
        format_byte_size(size_bytes)
    );
    match reason {
        Some(text) => eprintln!("agt:   reason: {text}"),
        None => eprintln!(
            "agt:   reason: (not provided; review storage, bandwidth, and package contents before proceeding)"
        ),
    }
}

fn uncertified_local_hint(agent_id: &str, reason: &str, aegyce_target: bool) -> PackageError {
    if aegyce_target {
        invalid(format!(
            "local package '{agent_id}' cannot be installed without explicit opt-in ({reason}); pass --allow-unsigned to trial-install on Aegyce OS (requires local console administrator confirmation)"
        ))
    } else {
        invalid(format!(
            "local package '{agent_id}' cannot be installed without explicit opt-in ({reason}); pass --allow-unsigned to install locally"
        ))
    }
}

// A signed source ID is stable across reissues and independent of the downloaded filename.
// Only a verified official chain can select a repository from this release snapshot.
fn release_repository(source: &str) -> Result<Option<String>, PackageError> {
    let sources: std::collections::BTreeMap<String, String> =
        crate::parse_json(include_bytes!("official_sources.json"))?;
    Ok(sources.get(source).cloned())
}

// Resolve an installation directory only from the verified source coordinates.
fn source_root(
    base: &Path,
    source: &str,
    uid: Option<&str>,
    repository: Option<&str>,
) -> Result<PathBuf, PackageError> {
    if uid
        != repository
            .map(|url| crate::digest(url.as_bytes())[..16].to_string())
            .as_deref()
    {
        return Err(invalid("repository identity does not match agent_uid"));
    }
    let relative = format!("agents/{}", source_directory(source, repository)?);
    crate::archive::ensure_no_symlink_components(base, &relative)?;
    Ok(base.join(relative))
}

// Serialize only the registry transaction. Downloads and signature checks run independently.
fn lock_registry(base: &Path) -> Result<File, PackageError> {
    fs::create_dir_all(base)?;
    let dir = File::open(base)?;
    #[cfg(unix)]
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::LockExclusive).map_err(io::Error::from)?;
    Ok(dir)
}

fn check_replacement(
    registry: &LocalRegistry,
    report: &mut InstallReport,
) -> Result<(), PackageError> {
    let repo = report.normalized_repo_url.as_deref();
    let owner = repo
        .map(github_repository)
        .transpose()?
        .flatten()
        .map(|pair| pair.0);
    let mut prior = None;
    let display = name_key(&report.display_name);
    for row in &registry.agents {
        if row.agent_source_id == report.agent_source_id {
            if row.publisher_namespace != report.publisher_namespace
                || row.agent_id != report.agent_id
                || row
                    .normalized_repo_url
                    .as_deref()
                    .zip(repo)
                    .is_some_and(|(a, b)| a != b)
            {
                return Err(invalid(
                    "package source is already bound to a different repository or publisher",
                ));
            }
            if row.trust_anchor.is_some() && row.trust_anchor != report.trust_anchor
                || row.certified_namespace && !report.certified_namespace
                || row.signed && !report.signed
            {
                return Err(invalid(
                    "update does not match the installed publisher authority",
                ));
            }
            let next = parse_version(&report.version)?;
            let current = parse_version(&row.version)?;
            if next < current {
                return Err(invalid("update would downgrade the installed package"));
            }
            if current == next && row.sha256 != report.sha256 && !report.trust_verified {
                return Err(invalid(
                    "same-version updates require a verified publisher signature",
                ));
            }
            prior = Some(row);
            continue;
        }
        if report.agent_uid.is_some() && row.agent_uid == report.agent_uid {
            return Err(invalid("repository changed its package source"));
        }
        let other = row
            .normalized_repo_url
            .as_deref()
            .map(github_repository)
            .transpose()?
            .flatten();
        if row.publisher_namespace == report.publisher_namespace
            || owner.is_some() && owner == other.map(|pair| pair.0)
        {
            let used = name_key(&row.display_name);
            if [&row.agent_id, &used]
                .iter()
                .any(|id| **id == report.agent_id || **id == display)
            {
                return Err(invalid(
                    "publisher already uses this agent name in another repository",
                ));
            }
        }
    }
    // A verified local file for a known source keeps its established repository.
    if repo.is_none()
        && let Some(row) = prior
    {
        report.agent_uid.clone_from(&row.agent_uid);
        report
            .normalized_repo_url
            .clone_from(&row.normalized_repo_url);
    }
    Ok(())
}

fn finish_install(
    options: &InstallOptions,
    verified: &VerifiedArchiveFile,
    archive_path: &Path,
    verification: TrustVerification,
    entry: Option<&CatalogAgent>,
    repo_id: Option<String>,
    target_bin: Option<&Path>,
) -> Result<InstallOutcome, PackageError> {
    let pb = &verified.descriptor;
    let local_file = entry.is_none();
    let origin = verification.origin(&pb.source_namespace)?;
    let source = &verified.manifest.agent_source_id;
    let repository = match entry {
        Some(agent) => Some(agent.normalized_repo_url.clone()),
        None if origin != AgentOrigin::Uncertified => release_repository(source)?,
        None => None,
    };
    let mut report = InstallReport {
        installed: !options.dry_run,
        dry_run: options.dry_run,
        target: if target_bin.is_some() {
            "aegyce"
        } else {
            "local"
        }
        .to_owned(),
        source: if local_file {
            "local-file"
        } else {
            "marketplace"
        }
        .to_owned(),
        repo: repo_id,
        agent_uid: repository
            .as_ref()
            .map(|url| crate::digest(url.as_bytes())[..16].to_owned()),
        agent_source_id: verified.manifest.agent_source_id.clone(),
        agent_id: pb.agent_id.clone(),
        display_name: pb.name.clone(),
        kind: pb.kind.clone(),
        version: pb.agent_version.clone(),
        publisher_namespace: pb.source_namespace.clone(),
        sha256: verified.digest_hex(),
        archive_size: verified.archive_size,
        large_package_risk: verified.is_large_package(),
        large_package_reason: entry
            .and_then(|e| e.large_package_reason.clone())
            .or_else(|| verified.large_package_reason.clone()),
        descriptor_sha256: verified.manifest.descriptor_sha256.clone(),
        tree_sha256: verified.manifest.tree_sha256.clone(),
        signed: verified.signed,
        trust_verified: verification.trust_verified,
        certified_namespace: verification.certified_namespace,
        origin,
        normalized_repo_url: repository,
        trust_anchor: verification
            .trust_anchor
            .map(|id| format!("{:x}", sha2::digest::Output::<Sha256>::from(id))),
        install_path: None,
        aegyce_bin: target_bin.map(|bin| bin.display().to_string()),
        handoff_command: None,
    };
    if let Some(aegyce_bin) = target_bin {
        let forward_allow_unsigned = local_file
            && options.allow_unsigned
            && (!verified.signed || !verification.certified_namespace);
        let preview_path = if local_file {
            archive_path.display().to_string()
        } else {
            format!("<staged:{}-{}.agt>", pb.agent_id, pb.agent_version)
        };
        let mut handoff_cmd = vec![
            aegyce_bin.display().to_string(),
            "agent".to_owned(),
            "install".to_owned(),
            preview_path,
        ];
        if forward_allow_unsigned {
            handoff_cmd.push("--allow-unsigned".to_owned());
        }
        report.handoff_command = Some(handoff_cmd);
        if options.dry_run {
            return Ok(InstallOutcome::Report(report));
        }
        if report.large_package_risk && !options.json {
            emit_large_package_stderr_warning(
                &pb.agent_id,
                &pb.agent_version,
                verified.archive_size,
                report.large_package_reason.as_deref(),
            );
        }
        handoff_to_aegyce_install(
            aegyce_bin,
            verified,
            archive_path,
            local_file,
            forward_allow_unsigned,
            options.json,
        )?;
        return Ok(InstallOutcome::DelegatedToAegyce(report));
    }

    let local_dir = resolve_local_dir(options.dir.as_deref())?;
    install_into_local_dir(&local_dir, verified, archive_path, &mut report)?;
    Ok(InstallOutcome::Report(report))
}

fn handoff_to_aegyce_install(
    aegyce_bin: &Path,
    verified: &VerifiedArchiveFile,
    archive_path: &Path,
    reuse_direct_local_path: bool,
    allow_unsigned: bool,
    json: bool,
) -> Result<(), PackageError> {
    let mut temp_guard = None;
    let abs_path = if reuse_direct_local_path {
        fs::canonicalize(archive_path)?
    } else {
        let mut temp = tempfile::Builder::new()
            .prefix(&format!("agt-{}-", verified.descriptor.agent_id))
            .suffix(".agt")
            .tempfile()?;
        let (mut src, _) = open_regular_file(archive_path)?;
        io::copy(&mut src, temp.as_file_mut())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        temp.as_file().sync_all()?;
        let canonical = fs::canonicalize(temp.path())?;
        temp_guard = Some(temp);
        canonical
    };

    let mut cmd = Command::new(aegyce_bin);
    cmd.args(["agent", "install"]).arg(&abs_path);
    if allow_unsigned {
        cmd.arg("--allow-unsigned");
    }
    if json {
        cmd.stdout(Stdio::null());
    }
    let status = cmd
        .status()
        .map_err(|err| invalid(format!("failed to execute {}: {err}", aegyce_bin.display())))?;

    drop(temp_guard);

    if !status.success() {
        return Err(invalid(format!(
            "{} agent install exited with status {status}",
            aegyce_bin.display()
        )));
    }
    Ok(())
}

fn install_into_local_dir(
    base_dir: &Path,
    verified: &VerifiedArchiveFile,
    archive_path: &Path,
    report: &mut InstallReport,
) -> Result<(), PackageError> {
    let pb = &verified.descriptor;
    let _lock = (!report.dry_run)
        .then(|| lock_registry(base_dir))
        .transpose()?;
    let mut registry = load_local_registry(base_dir)?;
    check_replacement(&registry, report)?;
    let root = source_root(
        base_dir,
        &report.agent_source_id,
        report.agent_uid.as_deref(),
        report.normalized_repo_url.as_deref(),
    )?;
    let release = format!(
        "{}/{}",
        report.version.replace(['.', '+'], "-"),
        report.sha256
    );
    crate::archive::ensure_no_symlink_components(&root, &release)?;
    let version_dir = root.join(&release);
    report.install_path = Some(version_dir.display().to_string());
    if report.dry_run {
        return Ok(());
    }

    // Never replace a live tree. A single atomic registry write selects the new
    // immutable location for subsequent users, including same-version reissues.
    if version_dir.try_exists()? {
        if crate::guard::scan_tree_streaming(&version_dir)?.manifest_entries()
            != verified.manifest.entries
        {
            return Err(invalid(
                "installed contents differ from the signed manifest",
            ));
        }
    } else {
        let parent = version_dir.parent().ok_or(PackageError::Invalid)?;
        fs::create_dir_all(parent)?;
        let staging = tempfile::Builder::new()
            .prefix("staging-")
            .tempdir_in(parent)?;
        let unpacked = Archive::unpack_file_to(archive_path, staging.path())?;
        if unpacked.sha256 != verified.sha256 {
            return Err(invalid("archive changed during local installation"));
        }
        fs::rename(staging.path(), &version_dir)?;
    }
    registry
        .agents
        .retain(|a| a.agent_source_id != report.agent_source_id);
    registry.agents.push(InstalledAgentRecord {
        agent_uid: report.agent_uid.clone(),
        agent_id: pb.agent_id.clone(),
        display_name: pb.name.clone(),
        kind: pb.kind.clone(),
        version: pb.agent_version.clone(),
        publisher_namespace: pb.source_namespace.clone(),
        agent_source_id: report.agent_source_id.clone(),
        sha256: report.sha256.clone(),
        archive_size: Some(verified.archive_size),
        large_package_reason: report.large_package_reason.clone(),
        descriptor_sha256: report.descriptor_sha256.clone(),
        tree_sha256: report.tree_sha256.clone(),
        signed: report.signed,
        trust_verified: report.trust_verified,
        certified_namespace: report.certified_namespace,
        origin: report.origin,
        normalized_repo_url: report.normalized_repo_url.clone(),
        trust_anchor: report.trust_anchor.clone(),
        source: report.source.clone(),
        install_path: version_dir.display().to_string(),
        installed_at: current_utc_timestamp(),
    });
    registry
        .agents
        .sort_by(|a, b| (&a.agent_id, &a.agent_uid).cmp(&(&b.agent_id, &b.agent_uid)));
    save_local_registry(base_dir, &registry)?;
    Ok(())
}

/// Lists installed agents, delegating to `aegyce agent list [--json]` when Aegyce runtime is active.
pub fn list_agents(
    target: Option<InstallTarget>,
    dir: Option<&Path>,
    json: bool,
) -> Result<Option<ListReport>, PackageError> {
    let effective_target = match target {
        Some(t) => t,
        None => {
            load_resolved_config(&ConfigPaths::from_env())?
                .config
                .default_target
        }
    };
    if let Some(aegyce_bin) = resolve_target_bin(effective_target)? {
        let mut cmd = Command::new(&aegyce_bin);
        cmd.args(["agent", "list"]);
        if json {
            cmd.arg("--json");
        }
        let status = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|err| invalid(format!("failed to execute {}: {err}", aegyce_bin.display())))?;
        if !status.success() {
            return Err(invalid(format!(
                "{} agent list exited with status {status}",
                aegyce_bin.display()
            )));
        }
        return Ok(None);
    }

    let local_dir = resolve_local_dir(dir)?;
    let registry = load_local_registry(&local_dir)?;
    Ok(Some(ListReport {
        target: "local".to_owned(),
        dir: local_dir.display().to_string(),
        count: registry.agents.len(),
        agents: registry.agents,
    }))
}

/// Removes a locally installed agent or reports OS governance policy in Aegyce runtime mode.
pub fn remove_agent(
    agent_id: &str,
    target: Option<InstallTarget>,
    dir: Option<&Path>,
) -> Result<RemoveReport, PackageError> {
    if !valid_agent_id(agent_id) {
        return Err(invalid(format!("invalid agent_id '{agent_id}'")));
    }
    let effective_target = match target {
        Some(t) => t,
        None => {
            load_resolved_config(&ConfigPaths::from_env())?
                .config
                .default_target
        }
    };
    if resolve_target_bin(effective_target)?.is_some() {
        return Err(invalid(
            "system-managed agents on Aegyce OS are governed via `aegyce` (`/agents`) to preserve OS immutability and audit boundaries; pass `--target local` to manage local standalone installations",
        ));
    }

    let local_dir = resolve_local_dir(dir)?;
    let _lock = lock_registry(&local_dir)?;
    let mut registry = load_local_registry(&local_dir)?;
    let mut matching = registry.agents.iter().enumerate().filter(|(_, row)| {
        if crate::spec::is_sha256_hex(agent_id) {
            row.agent_source_id == agent_id
        } else if is_uid(agent_id) && row.agent_uid.is_some() {
            row.agent_uid.as_deref() == Some(agent_id)
        } else {
            row.agent_id == agent_id
        }
    });
    let Some((index, _)) = matching.next() else {
        return Err(invalid(format!(
            "agent '{agent_id}' is not installed in {}",
            local_dir.display()
        )));
    };
    if matching.next().is_some() {
        return Err(invalid(format!(
            "ambiguous package_slug '{agent_id}'. Use a repository UID or source ID from agt list"
        )));
    }
    let record = registry.agents.remove(index);
    if !valid_agent_id(&record.agent_id) {
        return Err(invalid("invalid agent identity in registry"));
    }
    let root = source_root(
        &local_dir,
        &record.agent_source_id,
        record.agent_uid.as_deref(),
        record.normalized_repo_url.as_deref(),
    )?;
    // Keep the active contents available if the registry update fails.
    save_local_registry(&local_dir, &registry)?;
    if root.try_exists()? {
        fs::remove_dir_all(&root)?;
    }

    Ok(RemoveReport {
        removed: true,
        target: "local".to_owned(),
        agent_uid: record.agent_uid,
        agent_id: record.agent_id,
        version: Some(record.version),
        dir: local_dir.display().to_string(),
    })
}

/// Reads `<base_dir>/registry.json`, returning an empty registry if not present.
pub fn load_local_registry(base_dir: &Path) -> Result<LocalRegistry, PackageError> {
    let reg_path = base_dir.join("registry.json");
    let Some(bytes) = read_optional_regular(&reg_path, MAX_CATALOG_BYTES)? else {
        return Ok(LocalRegistry::default());
    };
    let registry: LocalRegistry = serde_json::from_slice(&bytes)
        .map_err(|err| invalid(format!("invalid local registry.json: {err}")))?;
    Ok(registry)
}

fn save_local_registry(base_dir: &Path, registry: &LocalRegistry) -> Result<(), PackageError> {
    fs::create_dir_all(base_dir)?;
    let reg_path = base_dir.join("registry.json");
    let mut json = serde_json::to_vec_pretty(registry)
        .map_err(|err| invalid(format!("failed to serialize registry.json: {err}")))?;
    json.push(b'\n');
    write_atomic_checked(&reg_path, &json)
}

fn current_utc_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_timestamp(secs)
}

fn format_utc_timestamp(unix_secs: u64) -> String {
    let secs_of_day = unix_secs % 86_400;
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_root_pem_is_valid_ca_certificate() {
        let blocks = pem::parse_many(OFFICIAL_ROOT_PEM).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].tag(), "CERTIFICATE");
        let (_, cert) = x509_parser::parse_x509_certificate(blocks[0].contents()).unwrap();
        assert!(cert.is_ca());
    }

    #[test]
    fn remote_https_url_guardrails() {
        assert!(validate_remote_https_url("https://marketplace.aegyce.com/catalog.json").is_ok());
        assert!(
            validate_remote_https_url(
                "https://objects.githubusercontent.com/release/aesy-1.0.agt?sig=abc&exp=123"
            )
            .is_ok()
        );
        for bad in [
            "http://marketplace.aegyce.com/catalog.json",
            "https://user:pass@aegyce.com/catalog.json",
            "https://user@aegyce.com/catalog.json",
            "file:///etc/passwd",
            "ftp://aegyce.com/catalog.json",
            "https://aegyce.com/catalog.json#frag",
            "https://aegyce.com/bad path",
        ] {
            assert!(validate_remote_https_url(bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn parse_install_spec_variants() {
        let name = publisher_selector("aegyce", "app-compat").unwrap();
        assert_eq!(name, "aegyce@app-compat");
        assert_eq!(
            parse_install_spec(&name).unwrap(),
            InstallSpec::Marketplace {
                selector: name,
                version: None
            }
        );
        for slug in ["", "1.0", "1.0.0", "demo.agt", "demo@1.0"] {
            assert!(publisher_selector("aegyce", slug).is_none());
        }
        assert!(parse_install_spec("aegyce@app-compat@1.0").is_err());
        assert_eq!(
            parse_install_spec("aesy").unwrap(),
            InstallSpec::Marketplace {
                selector: "aesy".into(),
                version: None,
            }
        );
        assert_eq!(
            parse_install_spec("app-compat@1.0").unwrap(),
            InstallSpec::Marketplace {
                selector: "app-compat".into(),
                version: Some("1.0".into()),
            }
        );
        assert_eq!(
            parse_install_spec("./demo-1.0.agt").unwrap(),
            InstallSpec::LocalFile(PathBuf::from("./demo-1.0.agt"))
        );
        assert!(parse_install_spec("aesy@1.0.0").is_err());
        assert!(parse_install_spec("https://example.com/a.agt").is_err());
    }

    #[test]
    fn utc_timestamp_formatting_epoch_and_known_date() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_timestamp(1_766_534_400), "2025-12-24T00:00:00Z");
    }
}
