//! Publisher identity and source coordinates shared by repositories and installers.

use crate::{
    PackageError, digest, invalid,
    spec::{identifier, is_sha256_hex},
};
use serde::{Deserialize, Serialize};

/// A publisher classification is independent of package kind, installation scope and grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentOrigin {
    Native,
    CertifiedThirdParty,
    Uncertified,
}

impl AgentOrigin {
    /// Only call with a certification decision made against the Aegyce trust root.
    pub fn from_publisher(namespace: &str, certified: bool) -> Self {
        match (certified, namespace) {
            (false, _) => Self::Uncertified,
            (true, "aegyce") => Self::Native,
            (true, _) => Self::CertifiedThirdParty,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::CertifiedThirdParty => "certified third-party",
            Self::Uncertified => "uncertified",
        }
    }
}

/// Canonical identity for name reservations within a publisher's repositories.
pub fn name_key(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub fn publisher_label(name: &str, namespace: &str) -> String {
    format!("{} @{namespace}", name.trim())
}

/// Parse the already-normalized source URL. Release mirrors never determine identity.
pub fn github_repository(url: &str) -> Result<Option<(&str, &str)>, PackageError> {
    let Some(coordinates) = url.strip_prefix("https://github.com/") else {
        return Ok(None);
    };
    let (owner, repo) = coordinates.split_once('/').unwrap_or_default();
    if !identifier(owner)
        || owner.starts_with('-')
        || owner.ends_with('-')
        || repo.is_empty()
        || repo.len() > 100
        || matches!(repo, "." | "..")
        || !repo.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
    {
        return Err(invalid("invalid normalized GitHub repository"));
    }
    Ok(Some((owner, repo)))
}

// Keep ordinary slugs readable. Escape a literal hyphen before a digit so that
// e.g. "a.b", "a_b", "a-b" and "a-1b" remain distinct on any filesystem.
fn directory_slug(repo: &str) -> String {
    let mut out = String::with_capacity(repo.len());
    for (i, b) in repo.bytes().enumerate() {
        match b {
            b'.' => out.push_str("-1"),
            b'_' => out.push_str("-2"),
            b'-' if repo.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit) => {
                out.push_str("-0")
            }
            _ => out.push(b as char),
        }
    }
    out
}

/// Relative, validated directory for an agent. Unregistered packages use their
/// manifest source ID, never a display name, archive filename or raw URL.
pub fn source_directory(source_id: &str, repository: Option<&str>) -> Result<String, PackageError> {
    if !is_sha256_hex(source_id) {
        return Err(invalid("invalid agent source ID"));
    }
    let Some(url) = repository else {
        return Ok(format!("local/{source_id}"));
    };
    Ok(match github_repository(url)? {
        Some((owner, repo)) => format!("github/{owner}/{}", directory_slug(repo)),
        None => format!("repos/{}", digest(url.as_bytes())),
    })
}

/// Immutable content selected for a workflow. Re-signing a draft leaves the
/// canonical manifest unchanged. A payload edit always creates a new revision.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PackageRef<'a> {
    pub source: &'a str,
    pub version: &'a str,
    pub manifest: &'a str,
}

impl<'a> PackageRef<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        let (source, rest) = text.split_once('.')?;
        let (version, manifest) = rest.rsplit_once('.')?;
        if !is_sha256_hex(source)
            || !is_sha256_hex(manifest)
            || crate::spec::parse_version(version).is_err()
        {
            return None;
        }
        Some(Self {
            source,
            version,
            manifest,
        })
    }

    pub fn of(archive: &'a crate::archive::Archive) -> Self {
        Self {
            source: &archive.manifest.agent_source_id,
            version: &archive.manifest.version,
            manifest: archive.manifest_digest(),
        }
    }
}

impl std::fmt::Display for PackageRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.source, self.version, self.manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_display_name_cannot_supply_its_own_publisher_suffix() {
        assert!(!crate::guard::valid_display_name("Agent @aegyce"));
        assert!(!crate::guard::valid_display_name("Agent\u{3000}@aegyce"));
        assert!(crate::guard::valid_display_name("Build Tools"));
        assert_eq!(publisher_label("Build Tools", "acme"), "Build Tools @acme");
    }

    #[test]
    fn special_repository_names_are_distinct_safe_and_case_insensitive_on_disk() {
        let mut names = std::collections::BTreeSet::new();
        for name in [
            "a-b", "a.b", "a_b", "a-1b", "a-2b", "a-01b", "a--1b", "a-.b", ".github",
        ] {
            let path = source_directory(
                &"a".repeat(64),
                Some(&format!("https://github.com/acme/{name}")),
            )
            .unwrap();
            assert!(path.split('/').all(identifier));
            assert!(names.insert(path));
        }
        for repo in ["", "..", "a/b", "a%2Fb", "Test", "demo?ref=1"] {
            assert!(github_repository(&format!("https://github.com/acme/{repo}")).is_err());
        }
    }
}
