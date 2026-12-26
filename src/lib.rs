//! Standalone, zero-daemon Rust library for Aegyce `.agt` agent packages (`1.0`).
//!
//! Provides deterministic ZIP packaging, security & content validation,
//! byte-for-byte `META-INF/descriptor.pb` compilation, pure-Rust RFC 5652 CMS
//! Ed25519 signing/verification, RFC 5280 X.509/CRL trust verification,
//! zero-unpack inspection, safe unpacking, and source scaffolding.

pub mod archive;
#[cfg(feature = "cli")]
pub mod crypto;
pub mod guard;
#[cfg(feature = "cli")]
pub mod init;
#[cfg(feature = "cli")]
pub mod install;
pub mod proto;
pub mod repo;
pub mod spec;
pub mod zip;

use sha2::{Digest, Sha256};

/// Canonical two-part tool and package baseline version (`1.0`).
pub const AGT_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION_MAJOR"),
    ".",
    env!("CARGO_PKG_VERSION_MINOR")
);

/// Errors returned by `.agt` packaging, validation, cryptographic, and archive operations.
#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    #[error("invalid Agent package: {0}")]
    Format(String),
    #[error("invalid Agent package")]
    Invalid,
    #[error("immutable Agent version conflict")]
    Conflict,
    #[error("Agent package I/O error: {0}")]
    Storage(#[from] std::io::Error),
}

impl From<zip::ArchiveError> for PackageError {
    fn from(error: zip::ArchiveError) -> Self {
        match error {
            zip::ArchiveError::Format(message) => Self::Format(message),
            zip::ArchiveError::Io(error) => Self::Storage(error),
        }
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> PackageError {
    PackageError::Format(message.into())
}

/// Computes a lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, PackageError> {
    serde_json::from_slice(bytes).map_err(|error| invalid(error.to_string()))
}

pub fn parse_toml<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, PackageError> {
    let text = std::str::from_utf8(bytes).map_err(|error| invalid(error.to_string()))?;
    toml::from_str(text).map_err(|error| invalid(error.to_string()))
}
