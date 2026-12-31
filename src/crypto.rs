//! Pure-Rust RFC 5652 CMS Ed25519 signing/verification and RFC 5280 X.509/CRL trust verification.
//!
//! Produces and verifies detached RFC 5652 CMS `SignedData` structures over
//! `SHA-256(canonical_manifest)` using SHA-512 `messageDigest` and Ed25519
//! signatures, matching Aegyce OS `1.0` byte-for-byte with zero external binary
//! dependencies.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_SIG_ED25519, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER},
    prelude::FromDer,
    revocation_list::CertificateRevocationList,
    time::ASN1Time,
};
use zeroize::Zeroizing;

use crate::{
    PackageError,
    archive::{Archive, MAX_CHAIN, VerifiedArchiveFile},
    digest, guard, invalid,
    spec::{DESCRIPTOR_PB, MANIFEST, Mode, SIGNATURE, SIGNER},
    zip::{AgtReader, AgtWriter},
};

const MAX_TRUST_FILE: u64 = 8 * 1024 * 1024;
const MAX_CHAIN_DEPTH: usize = 10;

// DER-encoded OID content bytes (without tag 0x06 or length).
const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Publisher trust policy parsed from `policy.json`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublisherPolicy {
    #[serde(default)]
    pub certified: BTreeSet<String>,
    #[serde(default)]
    pub revoked_keys: BTreeSet<String>,
}

/// Trust directory materials loaded from `--trust-dir`.
#[derive(Clone, Debug)]
pub struct TrustStore {
    pub anchors_pem: Vec<u8>,
    pub revocations_pem: Option<Vec<u8>>,
    pub policy: Option<PublisherPolicy>,
}

impl TrustStore {
    /// Loads `publishers.pem` (required), `revocations.pem` (optional), and
    /// `policy.json` (optional) from `dir`.
    pub fn from_dir(dir: &Path) -> Result<Self, PackageError> {
        let anchors_pem = read_trust_file(dir, "publishers.pem")?
            .ok_or_else(|| invalid(format!("missing publishers.pem in {}", dir.display())))?;
        let revocations_pem = read_trust_file(dir, "revocations.pem")?;
        let policy = match read_trust_file(dir, "policy.json")? {
            Some(bytes) => Some(
                serde_json::from_slice(&bytes)
                    .map_err(|err| invalid(format!("invalid policy.json: {err}")))?,
            ),
            None => None,
        };
        Ok(Self {
            anchors_pem,
            revocations_pem,
            policy,
        })
    }
}

fn read_trust_file(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, PackageError> {
    let file = match File::open(dir.join(name)) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid(format!(
            "trust entry is not a regular file: {name}"
        )));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TRUST_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TRUST_FILE {
        return Err(invalid(format!("trust entry exceeds size limit: {name}")));
    }
    Ok(Some(bytes))
}

/// Outcome of verifying a signed `.agt` archive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrustVerification {
    pub trust_verified: bool,
    pub certified_namespace: bool,
    /// Actual authority that anchored this signature, independent of the store path.
    pub trust_anchor: Option<[u8; 32]>,
}
impl TrustVerification {
    /// A locally configured trust root cannot certify an Aegyce native agent.
    pub fn origin(self, namespace: &str) -> Result<crate::identity::AgentOrigin, PackageError> {
        let official = parse_single_cert_der(crate::install::OFFICIAL_ROOT_PEM)?;
        let certified =
            self.certified_namespace && self.trust_anchor == Some(Sha256::digest(official).into());
        Ok(crate::identity::AgentOrigin::from_publisher(
            namespace, certified,
        ))
    }
}

/// Parses a single PEM or DER X.509 certificate into strict DER bytes.
pub fn parse_single_cert_der(input: &[u8]) -> Result<Vec<u8>, PackageError> {
    let der = if input.starts_with(b"-----BEGIN ") {
        let blocks = pem::parse_many(input)
            .map_err(|err| invalid(format!("invalid certificate PEM: {err}")))?;
        let certs: Vec<_> = blocks
            .into_iter()
            .filter(|b| b.tag() == "CERTIFICATE")
            .collect();
        if certs.len() != 1 {
            return Err(invalid(
                "signer certificate PEM must contain exactly one CERTIFICATE block",
            ));
        }
        certs[0].contents().to_vec()
    } else {
        input.to_vec()
    };
    parse_certificate(&der)?;
    Ok(der)
}

/// Parses one or more intermediate CA certificates from PEM or a single DER file.
pub fn parse_chain_certs_der(input: &[u8]) -> Result<Vec<Vec<u8>>, PackageError> {
    let ders = if input.starts_with(b"-----BEGIN ") {
        let blocks =
            pem::parse_many(input).map_err(|err| invalid(format!("invalid chain PEM: {err}")))?;
        let certs: Vec<Vec<u8>> = blocks
            .into_iter()
            .filter(|b| b.tag() == "CERTIFICATE")
            .map(|b| b.into_contents())
            .collect();
        if certs.is_empty() {
            return Err(invalid("chain PEM contains no CERTIFICATE blocks"));
        }
        certs
    } else {
        vec![input.to_vec()]
    };
    if ders.len() > MAX_CHAIN {
        return Err(invalid(format!(
            "certificate chain exceeds maximum of {MAX_CHAIN} intermediates"
        )));
    }
    for der in &ders {
        let cert = parse_certificate(der)?;
        if !cert.is_ca() {
            return Err(invalid("intermediate chain certificate must have CA:TRUE"));
        }
    }
    Ok(ders)
}

/// Signs an `.agt` archive using an Ed25519 PKCS#8 private key and publisher leaf certificate.
pub fn sign_archive(
    archive: &Archive,
    cert_bytes: &[u8],
    key_bytes: &Zeroizing<Vec<u8>>,
    chain_bytes: Option<&[u8]>,
) -> Result<Archive, PackageError> {
    let signer_der = parse_single_cert_der(cert_bytes)?;
    let chain_ders = match chain_bytes {
        Some(bytes) => parse_chain_certs_der(bytes)?,
        None => Vec::new(),
    };
    let now = current_asn1_time()?;
    let signer_cert =
        validate_publisher_cert(&signer_der, &archive.manifest.source.namespace, now)?;
    let key_pair = parse_ed25519_keypair(key_bytes)?;
    if key_pair.public_key().as_ref() != signer_cert.public_key().subject_public_key.as_ref() {
        return Err(invalid(
            "private key does not match the signer certificate public key",
        ));
    }
    let canonical = archive.manifest.canonical()?;
    let cms = build_cms_signed_data(&canonical, &signer_cert, &key_pair)?;
    verify_cms_signature(&cms, &canonical, &signer_cert)?;
    archive.signed_with_chain(&cms, &signer_der, &chain_ders)
}

/// Signs an on-disk `.agt` archive streamingly in constant RAM and writes the signed
/// archive atomically to `output` (which may equal `input`).
pub fn sign_archive_file(
    input: &Path,
    output: &Path,
    cert_bytes: &[u8],
    key_bytes: &Zeroizing<Vec<u8>>,
    chain_bytes: Option<&[u8]>,
) -> Result<VerifiedArchiveFile, PackageError> {
    let (mut in_file, archive_size) = guard::open_regular_file(input)?;
    let verified = Archive::verify_open_file_integrity(&mut in_file, archive_size)?;

    let signer_der = parse_single_cert_der(cert_bytes)?;
    let chain_ders = match chain_bytes {
        Some(bytes) => parse_chain_certs_der(bytes)?,
        None => Vec::new(),
    };
    let now = current_asn1_time()?;
    let signer_cert =
        validate_publisher_cert(&signer_der, &verified.manifest.source.namespace, now)?;
    let key_pair = parse_ed25519_keypair(key_bytes)?;
    if key_pair.public_key().as_ref() != signer_cert.public_key().subject_public_key.as_ref() {
        return Err(invalid(
            "private key does not match the signer certificate public key",
        ));
    }
    let canonical = verified.canonical_manifest();
    let cms = build_cms_signed_data(canonical, &signer_cert, &key_pair)?;
    verify_cms_signature(&cms, canonical, &signer_cert)?;

    let mut meta_entries: BTreeMap<String, &[u8]> = BTreeMap::new();
    meta_entries.insert(DESCRIPTOR_PB.to_owned(), verified.raw_descriptor_pb());
    meta_entries.insert(MANIFEST.to_owned(), canonical);
    meta_entries.insert(SIGNATURE.to_owned(), &cms);
    meta_entries.insert(SIGNER.to_owned(), &signer_der);
    for (idx, der) in chain_ders.iter().enumerate() {
        meta_entries.insert(format!("META-INF/chain/{:02}.der", idx + 1), der.as_slice());
    }

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;

    in_file.seek(SeekFrom::Start(0))?;
    let mut reader = AgtReader::open(&mut in_file)?;
    let written_len = {
        let mut writer = AgtWriter::new(temp.as_file_mut())?;
        for entry in &verified.manifest.entries {
            writer.copy_verified_entry(&entry.path, &mut reader)?;
        }
        for (path, bytes) in meta_entries {
            writer.write_bytes(&path, Mode::Read, bytes)?;
        }
        let (_, total_len) = writer.finish()?;
        total_len
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    temp.as_file().sync_all()?;
    let signed_verified = Archive::verify_open_file_integrity(temp.as_file_mut(), written_len)?;
    verify_verified_file_signature(&signed_verified, None)?;
    temp.persist(output).map_err(|err| err.error)?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(signed_verified)
}

/// Verifies an archive's detached CMS signature and, when `trust` is provided,
/// validates the RFC 5280 certificate chain, CRL revocations, and publisher policy.
pub fn verify_archive_signature(
    archive: &Archive,
    trust: Option<&TrustStore>,
) -> Result<TrustVerification, PackageError> {
    verify_archive_signature_at(archive, trust, current_unix_seconds()?)
}

/// Verifies an archive's signature and optional trust chain at a specific UNIX timestamp.
pub fn verify_archive_signature_at(
    archive: &Archive,
    trust: Option<&TrustStore>,
    unix_seconds: i64,
) -> Result<TrustVerification, PackageError> {
    let signature = archive
        .file(SIGNATURE)
        .ok_or_else(|| invalid("missing META-INF/signature.cms"))?;
    let signer_der = archive
        .file(SIGNER)
        .ok_or_else(|| invalid("missing META-INF/signer.der"))?;
    let canonical = archive.manifest.canonical()?;
    let chain_raw = archive.chain_certificates();
    verify_detached_signature_at(
        &archive.manifest.source.namespace,
        &canonical,
        signature,
        signer_der,
        &chain_raw,
        trust,
        unix_seconds,
    )
}

/// Verifies a streamingly validated [`VerifiedArchiveFile`]'s detached CMS signature and optional trust chain.
pub fn verify_verified_file_signature(
    verified: &VerifiedArchiveFile,
    trust: Option<&TrustStore>,
) -> Result<TrustVerification, PackageError> {
    verify_verified_file_signature_at(verified, trust, current_unix_seconds()?)
}

/// Verifies a [`VerifiedArchiveFile`]'s signature and optional trust chain at a specific UNIX timestamp.
pub fn verify_verified_file_signature_at(
    verified: &VerifiedArchiveFile,
    trust: Option<&TrustStore>,
    unix_seconds: i64,
) -> Result<TrustVerification, PackageError> {
    let signature = verified
        .signature_cms()
        .ok_or_else(|| invalid("missing META-INF/signature.cms"))?;
    let signer_der = verified
        .signer_der()
        .ok_or_else(|| invalid("missing META-INF/signer.der"))?;
    let chain_raw = verified.chain_certificates();
    verify_detached_signature_at(
        &verified.manifest.source.namespace,
        verified.canonical_manifest(),
        signature,
        signer_der,
        &chain_raw,
        trust,
        unix_seconds,
    )
}

/// Streamingly verifies an on-disk `.agt` archive's integrity and (when signed) its
/// CMS signature and optional [`TrustStore`]. Unsigned archives fail if `trust` is `Some`.
pub fn verify_archive_file(
    path: &Path,
    trust: Option<&TrustStore>,
) -> Result<(VerifiedArchiveFile, Option<TrustVerification>), PackageError> {
    let verified = Archive::verify_file_integrity(path)?;
    let outcome = check_verified_file_trust(&verified, trust)?;
    Ok((verified, outcome))
}

/// Streamingly verifies an on-disk `.agt` archive's integrity, CMS signature, and optional
/// [`TrustStore`], then unpacks it into `output` using the same open file descriptor to avoid
/// TOCTOU races and duplicate scans on large archives.
pub fn verify_and_unpack_file(
    path: &Path,
    output: &Path,
    trust: Option<&TrustStore>,
) -> Result<(VerifiedArchiveFile, Option<TrustVerification>), PackageError> {
    let (mut file, archive_size) = guard::open_regular_file(path)?;
    let verified = Archive::verify_open_file_integrity(&mut file, archive_size)?;
    let outcome = check_verified_file_trust(&verified, trust)?;
    Archive::extract_verified_open_file(file, &verified, output)?;
    Ok((verified, outcome))
}

fn check_verified_file_trust(
    verified: &VerifiedArchiveFile,
    trust: Option<&TrustStore>,
) -> Result<Option<TrustVerification>, PackageError> {
    if verified.signed {
        let outcome = verify_verified_file_signature(verified, trust)?;
        Ok(Some(outcome))
    } else if trust.is_some() {
        Err(invalid(
            "package is unsigned; cannot verify against trust directory",
        ))
    } else {
        Ok(None)
    }
}

fn verify_detached_signature_at(
    namespace: &str,
    canonical: &[u8],
    signature: &[u8],
    signer_der: &[u8],
    chain_raw: &[&[u8]],
    trust: Option<&TrustStore>,
    unix_seconds: i64,
) -> Result<TrustVerification, PackageError> {
    let now = ASN1Time::from_timestamp(unix_seconds)
        .map_err(|_| invalid("invalid verification timestamp"))?;
    let signer = validate_publisher_cert(signer_der, namespace, now)?;
    verify_cms_signature(signature, canonical, &signer)?;

    let Some(trust) = trust else {
        return Ok(TrustVerification::default());
    };

    if let Some(policy) = &trust.policy {
        let signer_hash = digest(signer.public_key().raw);
        if policy.revoked_keys.contains(&signer_hash) {
            return Err(invalid("signer key is revoked by trust policy"));
        }
    }

    let anchor_ders = parse_pem_blocks(&trust.anchors_pem, "CERTIFICATE", "publishers.pem")?;
    let mut anchors = Vec::with_capacity(anchor_ders.len());
    for der in &anchor_ders {
        anchors.push(parse_certificate(der)?);
    }

    let crl_ders = match &trust.revocations_pem {
        Some(bytes) => Some(parse_pem_blocks(bytes, "X509 CRL", "revocations.pem")?),
        None => None,
    };
    let mut crls = Vec::new();
    if let Some(ref ders) = crl_ders {
        for der in ders {
            crls.push(parse_crl(der)?);
        }
    }

    let mut intermediates = Vec::with_capacity(chain_raw.len());
    for der in chain_raw {
        intermediates.push(parse_certificate(der)?);
    }

    let anchor = verify_chain(
        &signer,
        &intermediates,
        &anchors,
        if crl_ders.is_some() {
            Some(&crls)
        } else {
            None
        },
        trust.policy.as_ref(),
        now,
    )?;

    let certified_namespace = trust
        .policy
        .as_ref()
        .is_some_and(|p| p.certified.contains(namespace));

    Ok(TrustVerification {
        trust_verified: true,
        certified_namespace,
        trust_anchor: Some(Sha256::digest(anchor).into()),
    })
}

fn current_unix_seconds() -> Result<i64, PackageError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("system clock is before UNIX epoch"))?
        .as_secs();
    i64::try_from(secs).map_err(|_| invalid("system clock overflow"))
}

fn current_asn1_time() -> Result<ASN1Time, PackageError> {
    ASN1Time::from_timestamp(current_unix_seconds()?)
        .map_err(|_| invalid("invalid current timestamp"))
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, PackageError> {
    let (rest, cert) = X509Certificate::from_der(der)
        .map_err(|err| invalid(format!("invalid X.509 certificate: {err}")))?;
    if !rest.is_empty() {
        return Err(invalid("trailing bytes after X.509 certificate"));
    }
    Ok(cert)
}

fn parse_crl(der: &[u8]) -> Result<CertificateRevocationList<'_>, PackageError> {
    let (rest, crl) = CertificateRevocationList::from_der(der)
        .map_err(|err| invalid(format!("invalid X.509 CRL: {err}")))?;
    if !rest.is_empty() {
        return Err(invalid("trailing bytes after X.509 CRL"));
    }
    Ok(crl)
}

fn parse_pem_blocks(
    bytes: &[u8],
    expected_tag: &str,
    label: &str,
) -> Result<Vec<Vec<u8>>, PackageError> {
    let blocks =
        pem::parse_many(bytes).map_err(|err| invalid(format!("invalid PEM in {label}: {err}")))?;
    if blocks.is_empty() {
        return Err(invalid(format!("{label} contains no PEM blocks")));
    }
    let mut out = Vec::with_capacity(blocks.len());
    for block in blocks {
        if block.tag() != expected_tag {
            return Err(invalid(format!(
                "unexpected PEM block `{}` in {label} (expected `{expected_tag}`)",
                block.tag()
            )));
        }
        out.push(block.into_contents());
    }
    Ok(out)
}

fn parse_ed25519_keypair(key_bytes: &Zeroizing<Vec<u8>>) -> Result<Ed25519KeyPair, PackageError> {
    let der = Zeroizing::new(if key_bytes.starts_with(b"-----BEGIN ") {
        let block = pem::parse(key_bytes.as_slice())
            .map_err(|err| invalid(format!("invalid private key PEM: {err}")))?;
        if block.tag() != "PRIVATE KEY" {
            return Err(invalid(format!(
                "expected PKCS#8 PRIVATE KEY PEM block, got `{}`",
                block.tag()
            )));
        }
        block.into_contents()
    } else {
        key_bytes.to_vec()
    });
    Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
        .map_err(|_| invalid("invalid Ed25519 PKCS#8 private key"))
}

/// Validates the publisher leaf certificate profile against `namespace` and `now`.
pub fn validate_publisher_cert<'a>(
    der: &'a [u8],
    namespace: &str,
    now: ASN1Time,
) -> Result<X509Certificate<'a>, PackageError> {
    let cert = parse_certificate(der)?;
    if !cert.validity().is_valid_at(now) {
        return Err(invalid("publisher certificate expired or not yet valid"));
    }
    if cert.is_ca() || cert.public_key().algorithm.algorithm != OID_SIG_ED25519 {
        return Err(invalid(
            "publisher requires an Ed25519 end-entity certificate",
        ));
    }
    if !cert
        .key_usage()
        .map_err(|err| invalid(format!("invalid keyUsage extension: {err}")))?
        .is_some_and(|usage| usage.value.digital_signature())
        || !cert
            .extended_key_usage()
            .map_err(|err| invalid(format!("invalid extendedKeyUsage extension: {err}")))?
            .is_some_and(|usage| usage.value.code_signing)
    {
        return Err(invalid(
            "publisher certificate requires digitalSignature and codeSigning",
        ));
    }
    let uri = format!("urn:aegyce:publisher:{namespace}");
    if !cert
        .subject_alternative_name()
        .map_err(|err| invalid(format!("invalid subjectAltName extension: {err}")))?
        .is_some_and(|san| san.value.general_names.contains(&GeneralName::URI(&uri)))
    {
        return Err(invalid(format!(
            "publisher certificate missing SAN URI {uri}"
        )));
    }
    Ok(cert)
}

fn verify_chain<'a>(
    leaf: &X509Certificate<'a>,
    intermediates: &[X509Certificate<'a>],
    anchors: &[X509Certificate<'a>],
    crls: Option<&[CertificateRevocationList<'a>]>,
    policy: Option<&PublisherPolicy>,
    now: ASN1Time,
) -> Result<&'a [u8], PackageError> {
    let mut visited = BTreeSet::new();
    visited.insert(leaf.as_raw().to_vec());
    verify_chain_step(
        leaf,
        intermediates,
        anchors,
        crls,
        policy,
        now,
        0,
        &mut visited,
    )?
    .ok_or(PackageError::UntrustedPublisher)
}

#[allow(clippy::too_many_arguments)]
fn verify_chain_step<'a>(
    child: &X509Certificate<'a>,
    intermediates: &[X509Certificate<'a>],
    anchors: &[X509Certificate<'a>],
    crls: Option<&[CertificateRevocationList<'a>]>,
    policy: Option<&PublisherPolicy>,
    now: ASN1Time,
    intermediates_below: usize,
    visited: &mut BTreeSet<Vec<u8>>,
) -> Result<Option<&'a [u8]>, PackageError> {
    if intermediates_below >= MAX_CHAIN_DEPTH {
        return Ok(None);
    }
    let mut last_error: Option<PackageError> = None;

    for anchor in anchors {
        if child.issuer().as_raw() != anchor.subject().as_raw() {
            continue;
        }
        match verify_issuer_link(child, anchor, true, intermediates_below, crls, policy, now) {
            Ok(()) => return Ok(Some(anchor.as_raw())),
            Err(err) => last_error = Some(err),
        }
    }

    for inter in intermediates {
        if child.issuer().as_raw() != inter.subject().as_raw() {
            continue;
        }
        let raw = inter.as_raw().to_vec();
        if visited.contains(&raw) {
            continue;
        }
        match verify_issuer_link(child, inter, false, intermediates_below, crls, policy, now) {
            Ok(()) => {
                visited.insert(raw.clone());
                let reached = verify_chain_step(
                    inter,
                    intermediates,
                    anchors,
                    crls,
                    policy,
                    now,
                    intermediates_below + 1,
                    visited,
                )?;
                visited.remove(&raw);
                if reached.is_some() {
                    return Ok(reached);
                }
            }
            Err(err) => last_error = Some(err),
        }
    }

    if let Some(err) = last_error {
        return Err(err);
    }
    Ok(None)
}

fn verify_issuer_link(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    is_anchor: bool,
    intermediates_below: usize,
    crls: Option<&[CertificateRevocationList<'_>]>,
    policy: Option<&PublisherPolicy>,
    now: ASN1Time,
) -> Result<(), PackageError> {
    if !issuer.validity().is_valid_at(now) {
        return Err(invalid("issuer CA certificate expired or not yet valid"));
    }
    let bc = issuer
        .basic_constraints()
        .map_err(|err| invalid(format!("invalid CA basicConstraints: {err}")))?
        .ok_or_else(|| invalid("issuer CA certificate missing basicConstraints"))?;
    if !bc.value.ca {
        return Err(invalid("issuer certificate is not a CA"));
    }
    if let Some(max_len) = bc.value.path_len_constraint
        && intermediates_below > max_len as usize
    {
        return Err(invalid("certificate chain exceeds CA pathLenConstraint"));
    }
    if !issuer
        .key_usage()
        .map_err(|err| invalid(format!("invalid CA keyUsage: {err}")))?
        .is_some_and(|usage| usage.value.key_cert_sign())
    {
        return Err(invalid("issuer CA certificate missing keyCertSign"));
    }
    if let Some(policy) = policy
        && policy
            .revoked_keys
            .contains(&digest(issuer.public_key().raw))
    {
        return Err(invalid("issuer CA key is revoked by trust policy"));
    }
    if is_anchor && issuer.issuer().as_raw() == issuer.subject().as_raw() {
        issuer
            .verify_signature(None)
            .map_err(|_| invalid("trust anchor self-signature verification failed"))?;
    }
    child
        .verify_signature(Some(issuer.public_key()))
        .map_err(|_| invalid("certificate signature verification failed"))?;

    if let Some(crls) = crls {
        verify_crl_for_link(child, issuer, crls, now)?;
    }
    Ok(())
}

fn verify_crl_for_link(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    crls: &[CertificateRevocationList<'_>],
    now: ASN1Time,
) -> Result<(), PackageError> {
    if !issuer
        .key_usage()
        .map_err(|err| invalid(format!("invalid CA keyUsage: {err}")))?
        .is_some_and(|usage| usage.value.crl_sign())
    {
        return Err(invalid(
            "issuer CA certificate missing cRLSign for CRL check",
        ));
    }
    let mut matched = false;
    for crl in crls {
        if crl.issuer().as_raw() != issuer.subject().as_raw() {
            continue;
        }
        crl.verify_signature(issuer.public_key())
            .map_err(|_| invalid("CRL signature verification failed"))?;
        if crl.last_update() > now {
            return Err(invalid("CRL is not yet valid"));
        }
        if let Some(next_update) = crl.next_update()
            && now > next_update
        {
            return Err(invalid("CRL has expired"));
        }
        for revoked in crl.iter_revoked_certificates() {
            if revoked.raw_serial() == child.raw_serial()
                || revoked.user_certificate == child.serial
            {
                return Err(invalid("certificate is revoked by CRL"));
            }
        }
        matched = true;
    }
    if !matched {
        return Err(invalid("missing CRL for issuer CA in certificate chain"));
    }
    Ok(())
}

// ============================================================================
// RFC 5652 CMS SignedData (Ed25519 + SHA-512) DER Encoder & Strict Verifier
// ============================================================================

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let first_non_zero = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first_non_zero..];
    let mut out = Vec::with_capacity(1 + significant.len());
    out.push(0x80 | (significant.len() as u8));
    out.extend_from_slice(significant);
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = der_len(body.len());
    let mut out = Vec::with_capacity(1 + len.len() + body.len());
    out.push(tag);
    out.extend_from_slice(&len);
    out.extend_from_slice(body);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

fn der_set(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(&item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_alg_id(oid_bytes: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_bytes);
    der_sequence(&[&oid])
}

fn build_cms_signed_data(
    manifest_canonical: &[u8],
    signer_cert: &X509Certificate<'_>,
    key_pair: &Ed25519KeyPair,
) -> Result<Vec<u8>, PackageError> {
    let content_digest = Sha256::digest(manifest_canonical);
    let message_digest = Sha512::digest(content_digest);

    let attr_content_type = der_sequence(&[
        &der_oid(OID_CONTENT_TYPE),
        &der_set(vec![der_oid(OID_PKCS7_DATA)]),
    ]);
    let attr_message_digest = der_sequence(&[
        &der_oid(OID_MESSAGE_DIGEST),
        &der_set(vec![der_tlv(0x04, &message_digest)]),
    ]);

    let mut attrs = vec![attr_content_type, attr_message_digest];
    attrs.sort();
    let mut attrs_body = Vec::new();
    for attr in &attrs {
        attrs_body.extend_from_slice(attr);
    }

    // RFC 5652 §5.4: sign the DER SET OF signedAttrs using EXPLICIT SET tag 0x31.
    let signed_attrs_for_sig = der_tlv(0x31, &attrs_body);
    let signature = key_pair.sign(&signed_attrs_for_sig);

    let version_1 = der_tlv(0x02, &[1]);
    let sid = der_sequence(&[
        signer_cert.issuer().as_raw(),
        &der_tlv(0x02, signer_cert.raw_serial()),
    ]);
    let sha512_alg = der_alg_id(OID_SHA512);
    let signed_attrs_implicit = der_tlv(0xA0, &attrs_body);
    let ed25519_alg = der_alg_id(OID_ED25519);
    let sig_octet = der_tlv(0x04, signature.as_ref());

    let signer_info = der_sequence(&[
        &version_1,
        &sid,
        &sha512_alg,
        &signed_attrs_implicit,
        &ed25519_alg,
        &sig_octet,
    ]);

    let digest_algs = der_set(vec![sha512_alg]);
    let encap_content = der_sequence(&[&der_oid(OID_PKCS7_DATA)]);
    let signer_infos = der_set(vec![signer_info]);

    let signed_data = der_sequence(&[&version_1, &digest_algs, &encap_content, &signer_infos]);
    let explicit_0 = der_tlv(0xA0, &signed_data);
    Ok(der_sequence(&[
        &der_oid(OID_PKCS7_SIGNED_DATA),
        &explicit_0,
    ]))
}

struct DerCursor<'a>(&'a [u8]);

impl<'a> DerCursor<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn finish(&self) -> Result<(), PackageError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("trailing bytes in CMS DER structure"))
        }
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), PackageError> {
        let start = self.0;
        let (&tag, rest) = self
            .0
            .split_first()
            .ok_or_else(|| invalid("unexpected end of CMS DER"))?;
        let (&first_len, rest) = rest
            .split_first()
            .ok_or_else(|| invalid("truncated CMS DER length"))?;
        let (len, rest) = if first_len < 0x80 {
            (usize::from(first_len), rest)
        } else {
            let count = usize::from(first_len & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return Err(invalid("invalid CMS DER length encoding"));
            }
            let (len_bytes, tail) = rest.split_at(count);
            if len_bytes[0] == 0 {
                return Err(invalid("non-canonical CMS DER length"));
            }
            let mut len = 0usize;
            for &b in len_bytes {
                len = (len << 8) | usize::from(b);
            }
            if len < 0x80 {
                return Err(invalid("non-canonical CMS DER short length"));
            }
            (len, tail)
        };
        if rest.len() < len {
            return Err(invalid("truncated CMS DER value"));
        }
        let (content, remaining) = rest.split_at(len);
        let consumed = start.len() - remaining.len();
        self.0 = remaining;
        Ok((tag, content, &start[..consumed]))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<&'a [u8], PackageError> {
        let (tag, content, _) = self.read_tlv()?;
        if tag != expected {
            return Err(invalid(format!(
                "unexpected CMS DER tag 0x{tag:02x} (expected 0x{expected:02x})"
            )));
        }
        Ok(content)
    }

    fn read_small_uint(&mut self) -> Result<u64, PackageError> {
        let bytes = self.expect_tag(0x02)?;
        if bytes.is_empty() || bytes.len() > 8 || (bytes[0] & 0x80) != 0 {
            return Err(invalid("invalid CMS integer"));
        }
        let mut value = 0u64;
        for &b in bytes {
            value = (value << 8) | u64::from(b);
        }
        Ok(value)
    }

    fn read_alg_id(&mut self) -> Result<(&'a [u8], Option<&'a [u8]>), PackageError> {
        let mut seq = DerCursor(self.expect_tag(0x30)?);
        let oid = seq.expect_tag(0x06)?;
        let params = if seq.is_empty() {
            None
        } else {
            let (_, _, raw) = seq.read_tlv()?;
            seq.finish()?;
            Some(raw)
        };
        Ok((oid, params))
    }
}

fn verify_cms_signature(
    signature_cms: &[u8],
    manifest_canonical: &[u8],
    signer_cert: &X509Certificate<'_>,
) -> Result<(), PackageError> {
    let mut root = DerCursor(signature_cms);
    let mut content_info = DerCursor(root.expect_tag(0x30)?);
    root.finish()?;

    if content_info.expect_tag(0x06)? != OID_PKCS7_SIGNED_DATA {
        return Err(invalid("CMS contentType is not pkcs7-signedData"));
    }
    let mut explicit_0 = DerCursor(content_info.expect_tag(0xA0)?);
    content_info.finish()?;

    let mut signed_data = DerCursor(explicit_0.expect_tag(0x30)?);
    explicit_0.finish()?;

    let sd_version = signed_data.read_small_uint()?;
    if !matches!(sd_version, 1 | 3) {
        return Err(invalid("unsupported CMS SignedData version"));
    }

    // digestAlgorithms SET OF AlgorithmIdentifier
    let mut digest_algs = DerCursor(signed_data.expect_tag(0x31)?);
    let mut saw_sha512 = false;
    while !digest_algs.is_empty() {
        let (oid, params) = digest_algs.read_alg_id()?;
        if oid == OID_SHA512 && matches!(params, None | Some(&[0x05, 0x00])) {
            saw_sha512 = true;
        }
    }
    if !saw_sha512 {
        return Err(invalid("CMS SignedData missing SHA-512 digest algorithm"));
    }

    // encapContentInfo (detached pkcs7-data)
    let mut encap = DerCursor(signed_data.expect_tag(0x30)?);
    if encap.expect_tag(0x06)? != OID_PKCS7_DATA {
        return Err(invalid("CMS encapContentInfo is not pkcs7-data"));
    }
    if !encap.is_empty() {
        return Err(invalid("CMS signature must be detached"));
    }

    // Skip optional certificates [0] and crls [1] if present (we verify strictly
    // against META-INF/signer.der, matching OpenSSL -nointern).
    if signed_data.peek_tag() == Some(0xA0) {
        signed_data.expect_tag(0xA0)?;
    }
    if signed_data.peek_tag() == Some(0xA1) {
        signed_data.expect_tag(0xA1)?;
    }

    // signerInfos SET OF SignerInfo (exactly one SignerInfo required)
    let mut signer_infos = DerCursor(signed_data.expect_tag(0x31)?);
    signed_data.finish()?;

    let mut signer_info = DerCursor(signer_infos.expect_tag(0x30)?);
    if !signer_infos.is_empty() {
        return Err(invalid(
            "CMS SignedData must contain exactly one SignerInfo",
        ));
    }

    let si_version = signer_info.read_small_uint()?;
    match si_version {
        1 => {
            let mut ias = DerCursor(signer_info.expect_tag(0x30)?);
            let (_, _, issuer_raw) = ias.read_tlv()?;
            let serial_raw = ias.expect_tag(0x02)?;
            ias.finish()?;
            if issuer_raw != signer_cert.issuer().as_raw() || serial_raw != signer_cert.raw_serial()
            {
                return Err(invalid(
                    "CMS SignerIdentifier does not match META-INF/signer.der",
                ));
            }
        }
        3 => {
            let ski_bytes = signer_info.expect_tag(0x80)?;
            let cert_ski = signer_cert
                .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
                .map_err(|_| invalid("invalid signer SKI extension"))?
                .and_then(|ext| match ext.parsed_extension() {
                    ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0),
                    _ => None,
                })
                .ok_or_else(|| invalid("signer certificate missing SKI for CMS v3"))?;
            if ski_bytes != cert_ski {
                return Err(invalid(
                    "CMS SubjectKeyIdentifier does not match META-INF/signer.der",
                ));
            }
        }
        _ => return Err(invalid("unsupported CMS SignerInfo version")),
    }

    let (digest_oid, digest_params) = signer_info.read_alg_id()?;
    if digest_oid != OID_SHA512 || !matches!(digest_params, None | Some(&[0x05, 0x00])) {
        return Err(invalid("CMS SignerInfo must use SHA-512 digest algorithm"));
    }

    let signed_attrs_body = signer_info.expect_tag(0xA0)?;
    let expected_digest = Sha512::digest(Sha256::digest(manifest_canonical));
    validate_signed_attrs(signed_attrs_body, &expected_digest)?;

    let (sig_oid, sig_params) = signer_info.read_alg_id()?;
    if sig_oid != OID_ED25519 || sig_params.is_some() {
        return Err(invalid(
            "CMS SignerInfo must use Ed25519 signature algorithm",
        ));
    }
    let sig_bytes = signer_info.expect_tag(0x04)?;
    if sig_bytes.len() != 64 {
        return Err(invalid("invalid Ed25519 signature length in CMS"));
    }
    // Optional unsignedAttrs [1]
    if signer_info.peek_tag() == Some(0xA1) {
        signer_info.expect_tag(0xA1)?;
    }
    signer_info.finish()?;

    // Verify Ed25519 signature over EXPLICIT SET OF signedAttrs (tag 0x31).
    let signed_attrs_set = der_tlv(0x31, signed_attrs_body);
    let pubkey = UnparsedPublicKey::new(
        &ED25519,
        signer_cert.public_key().subject_public_key.as_ref(),
    );
    pubkey
        .verify(&signed_attrs_set, sig_bytes)
        .map_err(|_| invalid("CMS Ed25519 signature verification failed"))
}

fn validate_signed_attrs(body: &[u8], expected_message_digest: &[u8]) -> Result<(), PackageError> {
    let mut attrs = DerCursor(body);
    let mut saw_content_type = false;
    let mut saw_message_digest = false;
    while !attrs.is_empty() {
        let mut attr = DerCursor(attrs.expect_tag(0x30)?);
        let oid = attr.expect_tag(0x06)?;
        let mut values = DerCursor(attr.expect_tag(0x31)?);
        attr.finish()?;
        if oid == OID_CONTENT_TYPE {
            if saw_content_type {
                return Err(invalid("duplicate CMS contentType signed attribute"));
            }
            let val = values.expect_tag(0x06)?;
            values.finish()?;
            if val != OID_PKCS7_DATA {
                return Err(invalid("CMS contentType attribute is not pkcs7-data"));
            }
            saw_content_type = true;
        } else if oid == OID_MESSAGE_DIGEST {
            if saw_message_digest {
                return Err(invalid("duplicate CMS messageDigest signed attribute"));
            }
            let val = values.expect_tag(0x04)?;
            values.finish()?;
            if val != expected_message_digest {
                return Err(invalid("CMS messageDigest mismatch"));
            }
            saw_message_digest = true;
        } else {
            // Ensure unknown signed attributes are still structurally valid DER.
            let mut count = 0usize;
            while !values.is_empty() {
                values.read_tlv()?;
                count += 1;
            }
            if count == 0 {
                return Err(invalid("empty CMS signed attribute value set"));
            }
        }
    }
    if !saw_content_type || !saw_message_digest {
        return Err(invalid(
            "CMS signedAttrs missing required contentType or messageDigest",
        ));
    }
    Ok(())
}
