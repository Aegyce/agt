//! Offline marketplace metadata and the binding between a repository and its signed archive.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    LARGE_ARCHIVE_WARN_BYTES, PackageError,
    guard::valid_large_package_reason,
    invalid, is_large_archive,
    proto::AgentDescriptorPb,
    spec::{
        AgentManifest, agent_id as valid_agent_id, identifier as valid_namespace, is_sha256_hex,
        parse_version,
    },
};

/// Maximum size of a local or remote catalog document.
pub const MAX_CATALOG_BYTES: usize = 2 * 1024 * 1024;
const CATALOG_SCHEMA_VERSION: &str = "aegyce-marketplace/1";

/// Marketplace `catalog.json` document.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Catalog {
    pub schema_version: String,
    #[serde(default)]
    pub marketplace: Option<CatalogMarketplace>,
    #[serde(default)]
    pub trust: Option<CatalogTrust>,
    #[serde(default)]
    pub agents: Vec<CatalogAgent>,
}

/// Marketplace metadata block in `catalog.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CatalogMarketplace {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub website: String,
    #[serde(default)]
    pub repository: String,
}

/// Relative trust file pointers in `catalog.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CatalogTrust {
    #[serde(default)]
    pub publishers: String,
    #[serde(default)]
    pub revocations: String,
    #[serde(default)]
    pub policy: String,
}

/// Multilingual summary block in `catalog.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LocalizedSummary {
    #[serde(default)]
    pub en: String,
    #[serde(default, rename = "zh-CN")]
    pub zh_cn: String,
}

/// Single agent release entry in `catalog.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogAgent {
    pub agent_uid: String,
    pub repo_sha256: String,
    pub normalized_repo_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_repository: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo_owner_login: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_slug: String,
    pub display_name: String,
    pub kind: String,
    pub version: String,
    #[serde(default)]
    pub format_version: String,
    pub publisher_namespace: String,
    pub agent_source_id: String,
    #[serde(default)]
    pub python_version: String,
    #[serde(default)]
    pub distribution: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub release_tag: String,
    #[serde(default)]
    pub asset_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_package_reason: Option<String>,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub summary: LocalizedSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

impl CatalogAgent {
    /// Unambiguous source repository label, independent of the release mirror.
    pub fn source_label(&self) -> &str {
        self.normalized_repo_url
            .strip_prefix("https://github.com/")
            .unwrap_or(&self.normalized_repo_url)
    }

    fn validate_identity(&self) -> Result<(), PackageError> {
        let hash = crate::digest(self.normalized_repo_url.as_bytes());
        if crate::repo::validate_remote_https_url(&self.normalized_repo_url).is_err()
            || self.repo_sha256 != hash
            || self.agent_uid != hash[..16]
        {
            return Err(invalid(format!(
                "invalid catalog repository identity for '{}'",
                self.agent_uid
            )));
        }
        if self.distribution == "github-release" {
            let source = if self.source_repository.is_empty() {
                &self.repository
            } else {
                &self.source_repository
            };
            let url = source.trim_end_matches('/').to_ascii_lowercase();
            if !url.starts_with("https://github.com/")
                || url.strip_suffix(".git").unwrap_or(&url) != self.normalized_repo_url
            {
                return Err(invalid(format!(
                    "catalog source repository differs from agent_uid '{}'",
                    self.agent_uid
                )));
            }
        }
        if !self.package_slug.is_empty() && !valid_agent_id(&self.package_slug) {
            return Err(invalid(format!(
                "invalid catalog package_slug '{}'",
                self.package_slug
            )));
        }
        if !is_sha256_hex(&self.agent_source_id) {
            return Err(invalid(format!(
                "invalid catalog agent_source_id for '{}'",
                self.agent_uid
            )));
        }
        Ok(())
    }

    /// Returns the primary English summary (falling back to Chinese if English is empty).
    pub fn primary_summary(&self) -> &str {
        if !self.summary.en.is_empty() {
            &self.summary.en
        } else {
            &self.summary.zh_cn
        }
    }

    /// Returns true when the catalog declares a package size above [`LARGE_ARCHIVE_WARN_BYTES`].
    pub fn is_large_package(&self) -> bool {
        self.size_bytes.is_some_and(is_large_archive)
    }

    /// Verify the checksum, declared size and identity of an already parsed archive.
    /// Publisher signature verification remains a separate trust decision.
    pub fn check_archive(
        &self,
        actual_sha256: &str,
        actual_size: u64,
        manifest: &AgentManifest,
        pb: &AgentDescriptorPb,
    ) -> Result<(), PackageError> {
        if actual_sha256 != self.sha256 {
            return Err(invalid(format!(
                "SHA-256 mismatch for '{}' (expected {}, got {})",
                self.agent_uid, self.sha256, actual_sha256
            )));
        }
        if let Some(expected_size) = self.size_bytes
            && actual_size != expected_size
        {
            return Err(invalid(format!(
                "archive size_bytes mismatch for '{}' (expected {}, got {})",
                self.agent_uid, expected_size, actual_size
            )));
        }

        if !self.package_slug.is_empty() && pb.agent_id != self.package_slug {
            return Err(invalid(format!(
                "archive agent_id '{}' does not match catalog package_slug '{}'",
                pb.agent_id, self.package_slug
            )));
        }
        if pb.agent_version != self.version {
            return Err(invalid(format!(
                "archive version '{}' does not match catalog entry '{}'",
                pb.agent_version, self.version
            )));
        }
        if manifest.source.namespace != self.publisher_namespace {
            return Err(invalid(format!(
                "archive namespace '{}' does not match catalog publisher_namespace '{}'",
                manifest.source.namespace, self.publisher_namespace
            )));
        }
        if manifest.agent_source_id != self.agent_source_id {
            return Err(invalid(format!(
                "archive agent_source_id '{}' does not match catalog '{}'",
                manifest.agent_source_id, self.agent_source_id
            )));
        }
        Ok(())
    }
}

impl Catalog {
    /// Parse a complete marketplace snapshot without network or activation side effects.
    pub fn parse(bytes: &[u8]) -> Result<Self, PackageError> {
        let catalog: Self = serde_json::from_slice(bytes)
            .map_err(|err| invalid(format!("invalid marketplace catalog JSON: {err}")))?;
        if catalog.schema_version != CATALOG_SCHEMA_VERSION {
            return Err(invalid(format!(
                "unsupported catalog schema_version '{}'",
                catalog.schema_version
            )));
        }
        let mut releases = BTreeSet::new();
        for agent in &catalog.agents {
            agent.validate_identity()?;
            if !releases.insert((&agent.agent_uid, &agent.version)) {
                return Err(invalid(format!(
                    "duplicate catalog release '{}@{}'",
                    agent.agent_uid, agent.version
                )));
            }
            parse_version(&agent.version)?;
            if !is_sha256_hex(&agent.sha256) {
                return Err(invalid(format!(
                    "invalid catalog sha256 for '{}'",
                    agent.agent_uid
                )));
            }
            if !valid_namespace(&agent.publisher_namespace) {
                return Err(invalid(format!(
                    "invalid catalog publisher_namespace '{}' for '{}'",
                    agent.publisher_namespace, agent.agent_uid
                )));
            }
            if let Some(reason) = agent.large_package_reason.as_deref()
                && !valid_large_package_reason(reason)
            {
                return Err(invalid(format!(
                    "invalid catalog large_package_reason for '{}'",
                    agent.agent_uid
                )));
            }
            if let Some(size) = agent.size_bytes
                && size > LARGE_ARCHIVE_WARN_BYTES
                && agent
                    .large_package_reason
                    .as_deref()
                    .is_none_or(|reason| !valid_large_package_reason(reason))
            {
                return Err(invalid(format!(
                    "catalog entry '{}' exceeds 0.5 GiB ({size} bytes) and requires a non-empty large_package_reason",
                    agent.agent_uid
                )));
            }
        }
        Ok(catalog)
    }

    /// A package reference identifies its source, which can have releases
    /// across versions. A different repository claiming it makes the UID ambiguous.
    pub fn uid_for_source(&self, source_id: &str) -> Option<&str> {
        let mut matches = self
            .agents
            .iter()
            .filter(|a| a.agent_source_id == source_id);
        let uid = matches.next()?.agent_uid.as_str();
        matches.all(|a| a.agent_uid == uid).then_some(uid)
    }
}
