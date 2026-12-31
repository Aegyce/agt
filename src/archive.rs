//! Validated `.agt` archive parsing, deterministic assembly, signing attachment,
//! streaming verification, and safe unpacking.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File},
    io::{Cursor, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
};

use prost::Message;
use sha2::{Digest, Sha256};

use crate::{
    PackageError, digest, guard, invalid, parse_json, parse_toml,
    proto::AgentDescriptorPb,
    spec::*,
    zip::{self, AgtReader, AgtWriter},
};

/// Maximum byte length of an individual signature or certificate metadata entry.
pub const MAX_CERT: usize = 64 * 1024;
/// Maximum number of intermediate certificates allowed in `META-INF/chain/`.
pub const MAX_CHAIN: usize = 8;

/// Strict upper bound (`64 MiB`) on the in-memory parsed `.agt` archive cache.
/// Archives whose in-memory footprint exceeds this threshold cleanly bypass the cache.
pub const CACHE_BYTES: usize = 64 * 1024 * 1024;
const CACHE_ENTRIES: usize = 32;
type ArchiveDigest = [u8; 32];

struct Cache<T>(Mutex<VecDeque<(ArchiveDigest, usize, T)>>);

impl<T: Clone> Cache<T> {
    const fn new() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }

    fn get(&self, digest: ArchiveDigest) -> Option<T> {
        let mut entries = self.0.lock().ok()?;
        let index = entries.iter().position(|(key, _, _)| *key == digest)?;
        let entry = entries.remove(index)?;
        let value = entry.2.clone();
        entries.push_back(entry);
        Some(value)
    }

    fn insert(&self, digest: ArchiveDigest, size: usize, value: &T) {
        if size <= CACHE_BYTES
            && let Ok(mut entries) = self.0.lock()
        {
            entries.retain(|(key, _, _)| *key != digest);
            let mut used: usize = entries
                .iter()
                .map(|(_, bytes, _)| *bytes)
                .fold(0usize, usize::saturating_add);
            while entries.len() >= CACHE_ENTRIES || used.saturating_add(size) > CACHE_BYTES {
                if let Some((_, bytes, _)) = entries.pop_front() {
                    used = used.saturating_sub(bytes);
                } else {
                    break;
                }
            }
            entries.push_back((digest, size, value.clone()));
        }
    }

    fn used_bytes(&self) -> usize {
        self.0
            .lock()
            .map(|entries| {
                entries
                    .iter()
                    .map(|(_, bytes, _)| *bytes)
                    .fold(0usize, usize::saturating_add)
            })
            .unwrap_or(0)
    }

    fn contains(&self, digest: ArchiveDigest) -> bool {
        self.0
            .lock()
            .map(|entries| entries.iter().any(|(key, _, _)| *key == digest))
            .unwrap_or(false)
    }
}

static ARCHIVES: Cache<Archive> = Cache::new();
static METADATA: Cache<(AgentManifest, AgentDescriptorPb, bool)> = Cache::new();

/// Returns the current byte footprint retained in the bounded in-memory archive cache
/// (always `<= CACHE_BYTES`).
pub fn archive_cache_used_bytes() -> usize {
    ARCHIVES.used_bytes()
}

/// Returns true if an archive with SHA-256 `digest` is currently retained in the bounded cache.
pub fn archive_cache_contains(digest: [u8; 32]) -> bool {
    ARCHIVES.contains(digest)
}

/// Zero-unpack metadata summary returned by [`Archive::inspect_file`].
#[derive(Clone, Debug)]
pub struct InspectedArchive {
    pub manifest: AgentManifest,
    pub descriptor: AgentDescriptorPb,
    pub signed: bool,
    pub archive_size: u64,
    pub uncompressed_size: u64,
    pub large_package_reason: Option<String>,
}

impl InspectedArchive {
    /// Returns true when the archive exceeds [`zip::LARGE_ARCHIVE_WARN_BYTES`] (`0.5 GiB`).
    pub fn is_large_package(&self) -> bool {
        self.archive_size > zip::LARGE_ARCHIVE_WARN_BYTES
    }
}

/// Fully verified on-disk `.agt` archive metadata produced in constant RAM via
/// [`Archive::verify_file_integrity`].
#[derive(Clone, Debug)]
pub struct VerifiedArchiveFile {
    pub manifest: AgentManifest,
    pub descriptor: AgentDescriptorPb,
    pub sha256: [u8; 32],
    pub archive_size: u64,
    pub uncompressed_size: u64,
    pub signed: bool,
    pub large_package_reason: Option<String>,
    canonical_manifest: Vec<u8>,
    raw_descriptor_pb: Vec<u8>,
    signature_cms: Option<Vec<u8>>,
    signer_der: Option<Vec<u8>>,
    chain_ders: Vec<Vec<u8>>,
}

impl VerifiedArchiveFile {
    /// Returns the lowercase hexadecimal SHA-256 digest of the complete archive file.
    pub fn digest_hex(&self) -> String {
        format!("{:x}", sha2::digest::Output::<Sha256>::from(self.sha256))
    }

    /// Returns the lowercase hexadecimal SHA-256 digest of canonical `META-INF/manifest.json`.
    pub fn manifest_digest(&self) -> String {
        digest(&self.canonical_manifest)
    }

    /// Returns canonical `META-INF/manifest.json` bytes.
    pub fn canonical_manifest(&self) -> &[u8] {
        &self.canonical_manifest
    }

    /// Returns compiled raw `META-INF/descriptor.pb` bytes.
    pub fn raw_descriptor_pb(&self) -> &[u8] {
        &self.raw_descriptor_pb
    }

    /// Returns detached `META-INF/signature.cms` bytes if signed.
    pub fn signature_cms(&self) -> Option<&[u8]> {
        self.signature_cms.as_deref()
    }

    /// Returns leaf `META-INF/signer.der` bytes if signed.
    pub fn signer_der(&self) -> Option<&[u8]> {
        self.signer_der.as_deref()
    }

    /// Returns intermediate chain certificate DER slices from `META-INF/chain/01.der..`.
    pub fn chain_certificates(&self) -> Vec<&[u8]> {
        self.chain_ders.iter().map(Vec::as_slice).collect()
    }

    /// Returns true when the archive exceeds [`zip::LARGE_ARCHIVE_WARN_BYTES`] (`0.5 GiB`).
    pub fn is_large_package(&self) -> bool {
        self.archive_size > zip::LARGE_ARCHIVE_WARN_BYTES
    }
}

/// Fully validated in-memory `.agt` archive.
#[derive(Clone, Debug)]
pub struct Archive {
    pub manifest: AgentManifest,
    bytes: Arc<Vec<u8>>,
    hash: [u8; 32],
    descriptor: Arc<AgentDescriptorPb>,
    canonical_digest: Arc<str>,
    files: Arc<BTreeMap<String, Vec<u8>>>,
}

fn archive_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hash_open_file(file: &mut File, expected_len: u64) -> Result<[u8; 32], PackageError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    if total != expected_len {
        return Err(invalid("archive file size changed while reading"));
    }
    Ok(hasher.finalize().into())
}

fn read_large_package_reason<R: Read + Seek>(
    reader: &mut AgtReader<R>,
) -> Result<Option<String>, PackageError> {
    let Some(entry) = reader.entries().get(DESCRIPTOR) else {
        return Ok(None);
    };
    if entry.mode != Mode::Read || entry.size > 2 * 1024 * 1024 {
        return Ok(None);
    }
    let Some(bytes) = reader.read_entry(DESCRIPTOR)? else {
        return Ok(None);
    };
    let desc: AgentDescriptor = parse_toml(&bytes)?;
    Ok(desc.large_package_reason)
}

impl Archive {
    fn read_metadata<R: Read + Seek>(
        reader: &mut AgtReader<R>,
    ) -> Result<(AgentManifest, Vec<u8>, AgentDescriptorPb, bool), PackageError> {
        let manifest = read_manifest(reader)?;
        let (raw, descriptor) = verify_descriptor_pb(reader, &manifest)?;
        let signed = reader.entries().contains_key(SIGNATURE);
        if signed != reader.entries().contains_key(SIGNER)
            || [SIGNATURE, SIGNER].into_iter().any(|path| {
                reader.entries().get(path).is_some_and(|entry| {
                    entry.mode != Mode::Read || entry.size == 0 || entry.size > MAX_CERT as u64
                })
            })
        {
            return Err(invalid("invalid ZIP signature metadata"));
        }
        let mut chain = 0usize;
        for (path, entry) in reader
            .entries()
            .iter()
            .filter(|(p, _)| p.starts_with("META-INF/"))
        {
            if matches!(path.as_str(), MANIFEST | DESCRIPTOR_PB | SIGNER | SIGNATURE) {
                continue;
            }
            chain += 1;
            if !signed
                || chain > MAX_CHAIN
                || *path != format!("META-INF/chain/{chain:02}.der")
                || entry.size == 0
                || entry.size > MAX_CERT as u64
                || entry.mode != Mode::Read
            {
                return Err(invalid("invalid ZIP intermediate certificate entry"));
            }
        }
        Ok((manifest, raw, descriptor, signed))
    }

    /// Parses and fully validates an `.agt` archive, including payload digests,
    /// content guards, and byte-for-byte `META-INF/descriptor.pb` equivalence.
    pub fn parse(bytes: &[u8]) -> Result<Self, PackageError> {
        Self::parse_hashed(Cow::Borrowed(bytes), archive_digest(bytes))
    }

    /// Reads an arbitrary-size regular `.agt` file from disk and parses it into memory.
    ///
    /// For multi-hundred-MiB archives where constant RAM is preferred, use
    /// [`Archive::verify_file_integrity`], [`Archive::inspect_file`], or [`Archive::unpack_file_to`].
    pub fn parse_file(path: &Path) -> Result<Self, PackageError> {
        let bytes = guard::read_regular_file(path)?;
        let digest = archive_digest(&bytes);
        Self::parse_hashed(Cow::Owned(bytes), digest)
    }

    /// Parses an `.agt` archive only when its SHA-256 digest matches `expected`.
    pub fn parse_expected<'a>(
        bytes: impl Into<Cow<'a, [u8]>>,
        expected: &[u8],
    ) -> Result<Option<Self>, PackageError> {
        let bytes = bytes.into();
        let hash = archive_digest(&bytes);
        if hash.as_slice() != expected {
            return Ok(None);
        }
        Self::parse_hashed(bytes, hash).map(Some)
    }

    fn parse_hashed(bytes: Cow<'_, [u8]>, hash: ArchiveDigest) -> Result<Self, PackageError> {
        if let Some(archive) = ARCHIVES.get(hash) {
            return Ok(archive);
        }
        let archive = Self::parse_uncached(bytes, hash)?;
        let size = archive.bytes.len().saturating_add(
            archive
                .files
                .values()
                .map(Vec::len)
                .fold(0usize, usize::saturating_add),
        );
        ARCHIVES.insert(hash, size, &archive);
        Ok(archive)
    }

    fn parse_uncached(bytes: Cow<'_, [u8]>, hash: ArchiveDigest) -> Result<Self, PackageError> {
        let mut reader = AgtReader::open(Cursor::new(bytes.as_ref()))?;
        let (manifest, raw, descriptor, _) = Self::read_metadata(&mut reader)?;
        if reader
            .entries()
            .keys()
            .filter(|path| !path.starts_with("META-INF/"))
            .map(String::as_str)
            .ne(manifest.entries.iter().map(|entry| entry.path.as_str()))
        {
            return Err(invalid("ZIP payload inventory differs from manifest"));
        }
        let mut files = BTreeMap::new();
        for entry in &manifest.entries {
            let zip_entry = &reader.entries()[&entry.path];
            if zip_entry.mode != entry.mode || zip_entry.size != entry.size {
                return Err(invalid(format!(
                    "ZIP metadata differs from manifest: {}",
                    entry.path
                )));
            }
            let entry_bytes = reader
                .read_entry(&entry.path)?
                .ok_or(PackageError::Invalid)?;
            if digest(&entry_bytes) != entry.sha256 {
                return Err(invalid(format!("ZIP file digest mismatch: {}", entry.path)));
            }
            guard::check_file(&entry.path, entry.mode, &entry_bytes)?;
            files.insert(entry.path.clone(), entry_bytes);
        }
        let paths = files.keys().map(String::as_str).collect();
        if guard::compile_descriptor_pb_with(&manifest.source, &manifest.version, &paths, |path| {
            Ok(files.get(path).cloned())
        })? != raw
        {
            return Err(invalid(
                "META-INF/descriptor.pb differs from compiled .toml configs",
            ));
        }
        let metadata: Vec<_> = reader
            .entries()
            .keys()
            .filter(|path| path.starts_with("META-INF/") && *path != DESCRIPTOR_PB)
            .cloned()
            .collect();
        for path in metadata {
            files.insert(
                path.clone(),
                reader.read_entry(&path)?.ok_or(PackageError::Invalid)?,
            );
        }
        files.insert(DESCRIPTOR_PB.into(), raw);
        let canonical_digest = digest(&files[MANIFEST]).into();
        Ok(Self {
            manifest,
            bytes: Arc::new(bytes.into_owned()),
            hash,
            descriptor: Arc::new(descriptor),
            canonical_digest,
            files: Arc::new(files),
        })
    }

    /// Reads `META-INF/manifest.json` and `META-INF/descriptor.pb` without
    /// unpacking or hashing all payload entries.
    pub fn inspect_metadata(
        bytes: &[u8],
    ) -> Result<(AgentManifest, AgentDescriptorPb, bool), PackageError> {
        let digest = archive_digest(bytes);
        if let Some(archive) = ARCHIVES.get(digest) {
            let signed = archive.is_signed();
            return Ok((archive.manifest, (*archive.descriptor).clone(), signed));
        }
        if let Some(metadata) = METADATA.get(digest) {
            return Ok(metadata);
        }
        let mut reader = AgtReader::open(Cursor::new(bytes))?;
        let (manifest, raw, pb, signed) = Self::read_metadata(&mut reader)?;
        let size = raw
            .len()
            .saturating_add(manifest.entries.len().saturating_mul(512));
        let metadata = (manifest, pb, signed);
        METADATA.insert(digest, size, &metadata);
        Ok(metadata)
    }

    /// Zero-unpack, constant-RAM metadata inspection directly from an on-disk `.agt` file.
    pub fn inspect_file(path: &Path) -> Result<InspectedArchive, PackageError> {
        let (file, archive_size) = guard::open_regular_file(path)?;
        let mut reader = AgtReader::open(file)?;
        let (manifest, _, descriptor, signed) = Self::read_metadata(&mut reader)?;
        let uncompressed_size = reader.uncompressed_size();
        let large_package_reason = read_large_package_reason(&mut reader)?;
        Ok(InspectedArchive {
            manifest,
            descriptor,
            signed,
            archive_size,
            uncompressed_size,
            large_package_reason,
        })
    }

    /// Streamingly verifies an on-disk `.agt` archive in constant RAM: full-file SHA-256,
    /// ZIP structure, CRC-32, per-entry SHA-256, all security guards, and byte-for-byte
    /// `META-INF/descriptor.pb` recompilation equivalence.
    pub fn verify_file_integrity(path: &Path) -> Result<VerifiedArchiveFile, PackageError> {
        let (mut file, archive_size) = guard::open_regular_file(path)?;
        Self::verify_open_file_integrity(&mut file, archive_size)
    }

    /// Verifies a previously opened regular file using the same descriptor that
    /// the caller will read from. The file length must match `archive_size`.
    pub fn verify_open_file_integrity(
        file: &mut File,
        archive_size: u64,
    ) -> Result<VerifiedArchiveFile, PackageError> {
        let sha256 = hash_open_file(file, archive_size)?;
        file.seek(SeekFrom::Start(0))?;
        let mut reader = AgtReader::open(&mut *file)?;
        let (manifest, raw_descriptor_pb, descriptor, signed) = Self::read_metadata(&mut reader)?;
        let uncompressed_size = reader.uncompressed_size();

        if reader
            .entries()
            .keys()
            .filter(|path| !path.starts_with("META-INF/"))
            .map(String::as_str)
            .ne(manifest.entries.iter().map(|entry| entry.path.as_str()))
        {
            return Err(invalid("ZIP payload inventory differs from manifest"));
        }

        let mut config_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut py_first_lines: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in &manifest.entries {
            let zip_entry = &reader.entries()[&entry.path];
            if zip_entry.mode != entry.mode || zip_entry.size != entry.size {
                return Err(invalid(format!(
                    "ZIP metadata differs from manifest: {}",
                    entry.path
                )));
            }
            let mut checker = guard::StreamFileChecker::new(&entry.path, entry.mode);
            reader.copy_entry(&entry.path, &mut checker)?;
            let checked = checker.finish()?;
            if checked.size != entry.size || checked.sha256 != entry.sha256 {
                return Err(invalid(format!("ZIP file digest mismatch: {}", entry.path)));
            }
            if let Some(cfg) = checked.config_bytes {
                config_files.insert(entry.path.clone(), cfg);
            }
            if let Some(first_line) = checked.py_first_line {
                py_first_lines.insert(entry.path.clone(), first_line);
            }
        }

        let paths: BTreeSet<&str> = manifest
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        if guard::compile_descriptor_pb_with(&manifest.source, &manifest.version, &paths, |path| {
            if let Some(bytes) = config_files.get(path) {
                Ok(Some(bytes.clone()))
            } else if let Some(first_line) = py_first_lines.get(path) {
                Ok(Some(first_line.clone()))
            } else {
                Ok(None)
            }
        })? != raw_descriptor_pb
        {
            return Err(invalid(
                "META-INF/descriptor.pb differs from compiled .toml configs",
            ));
        }

        let large_package_reason = config_files
            .get(DESCRIPTOR)
            .map(|bytes| parse_toml::<AgentDescriptor>(bytes))
            .transpose()?
            .and_then(|desc| desc.large_package_reason);

        let canonical_manifest = reader.read_entry(MANIFEST)?.ok_or(PackageError::Invalid)?;
        let signature_cms = if signed {
            Some(reader.read_entry(SIGNATURE)?.ok_or(PackageError::Invalid)?)
        } else {
            None
        };
        let signer_der = if signed {
            Some(reader.read_entry(SIGNER)?.ok_or(PackageError::Invalid)?)
        } else {
            None
        };
        let mut chain_ders = Vec::new();
        for idx in 1..=MAX_CHAIN {
            let path = format!("META-INF/chain/{idx:02}.der");
            let Some(bytes) = reader.read_entry(&path)? else {
                break;
            };
            chain_ders.push(bytes);
        }

        Ok(VerifiedArchiveFile {
            manifest,
            descriptor,
            sha256,
            archive_size,
            uncompressed_size,
            signed,
            large_package_reason,
            canonical_manifest,
            raw_descriptor_pb,
            signature_cms,
            signer_der,
            chain_ders,
        })
    }

    /// Streamingly validates and unpacks an on-disk `.agt` archive into a clean target
    /// directory in constant RAM (using the same open file descriptor to prevent TOCTOU).
    pub fn unpack_file_to(
        archive_path: &Path,
        root: &Path,
    ) -> Result<VerifiedArchiveFile, PackageError> {
        let (mut file, archive_size) = guard::open_regular_file(archive_path)?;
        let verified = Self::verify_open_file_integrity(&mut file, archive_size)?;
        Self::extract_verified_open_file(file, &verified, root)?;
        Ok(verified)
    }

    pub(crate) fn extract_verified_open_file(
        mut file: File,
        verified: &VerifiedArchiveFile,
        root: &Path,
    ) -> Result<(), PackageError> {
        prepare_empty_target_dir(root)?;

        file.seek(SeekFrom::Start(0))?;
        let mut reader = AgtReader::open(file)?;
        for entry in &verified.manifest.entries {
            if !guard::valid_path(&entry.path) {
                return Err(invalid(format!("unsafe unpack path: {}", entry.path)));
            }
            let target = root.join(&entry.path);
            let parent = target.parent().ok_or(PackageError::Invalid)?;
            ensure_no_symlink_components(root, &entry.path)?;
            fs::create_dir_all(parent)?;
            let mut out = File::create_new(&target)?;
            reader.copy_entry(&entry.path, &mut out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                out.set_permissions(fs::Permissions::from_mode(entry.mode.bits()))?;
            }
            out.sync_all()?;
        }
        Ok(())
    }

    /// Streamingly validates a source tree and packs it atomically to `output` in constant RAM,
    /// supporting arbitrary archive sizes (including automatic ZIP64 above 4 GiB).
    pub fn pack_to_file(
        source_dir: &Path,
        output: &Path,
        version_override: Option<&str>,
    ) -> Result<VerifiedArchiveFile, PackageError> {
        let tree = guard::scan_tree_streaming(source_dir)?;
        if tree.files.len() + 4 > zip::MAX_ENTRIES {
            return Err(invalid("Agent payload exceeds archive limits"));
        }
        let descriptor_bytes = tree
            .config_bytes
            .get(DESCRIPTOR)
            .ok_or_else(|| invalid(format!("missing {DESCRIPTOR}")))?;
        let descriptor: AgentDescriptor = parse_toml(descriptor_bytes)?;
        let source = descriptor
            .source
            .ok_or_else(|| invalid("agent.toml must declare [source]"))?;
        let version = version_override
            .or(descriptor.version.as_deref())
            .ok_or_else(|| invalid("version required via --version or agent.toml"))?;

        let paths: BTreeSet<&str> = tree.files.keys().map(String::as_str).collect();
        let descriptor_pb = guard::compile_descriptor_pb_with(&source, version, &paths, |path| {
            if let Some(bytes) = tree.config_bytes.get(path) {
                Ok(Some(bytes.clone()))
            } else if let Some(first_line) = tree.py_first_lines.get(path) {
                Ok(Some(first_line.clone()))
            } else {
                Ok(None)
            }
        })?;
        let entries = tree.manifest_entries();
        let manifest = AgentManifest {
            format_version: "agt/1".into(),
            agent_source_id: source.id()?,
            source,
            version: version.to_owned(),
            tree_sha256: compute_tree_sha256(&entries),
            entries,
            descriptor_sha256: digest(&descriptor_pb),
        };
        manifest.validate()?;
        let canonical = manifest.canonical()?;

        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;

        let written_len = {
            let mut writer = AgtWriter::new(temp.as_file_mut())?;
            for (rel_path, scanned) in &tree.files {
                let (mut src_file, len) = guard::open_regular_file(&scanned.path)?;
                if len != scanned.size {
                    return Err(invalid(format!(
                        "source file changed while packing: {rel_path}"
                    )));
                }
                let streamed_sha256 = writer.write_reader_hashed(
                    rel_path,
                    scanned.mode,
                    scanned.size,
                    &mut src_file,
                )?;
                if streamed_sha256 != scanned.sha256 {
                    return Err(invalid(format!(
                        "source file content changed while packing: {rel_path}"
                    )));
                }
            }
            // META-INF/* in strict lexicographical order: descriptor.pb < manifest.json
            writer.write_bytes(DESCRIPTOR_PB, Mode::Read, &descriptor_pb)?;
            writer.write_bytes(MANIFEST, Mode::Read, &canonical)?;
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
        // Self-validate written ZIP/ZIP64 headers and compute final archive SHA-256 without
        // re-scanning already-verified payloads a second time.
        let sha256 = hash_open_file(temp.as_file_mut(), written_len)?;
        temp.as_file_mut().seek(SeekFrom::Start(0))?;
        let mut reader = AgtReader::open(temp.as_file_mut())?;
        let (parsed_manifest, raw_pb, parsed_descriptor, signed) =
            Self::read_metadata(&mut reader)?;
        let uncompressed_size = reader.uncompressed_size();
        let verified = VerifiedArchiveFile {
            manifest: parsed_manifest,
            descriptor: parsed_descriptor,
            sha256,
            archive_size: written_len,
            uncompressed_size,
            signed,
            large_package_reason: descriptor.large_package_reason,
            canonical_manifest: canonical,
            raw_descriptor_pb: raw_pb,
            signature_cms: None,
            signer_der: None,
            chain_ders: Vec::new(),
        };
        temp.persist(output).map_err(|err| err.error)?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(verified)
    }

    /// Returns the raw archive ZIP bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the compressed archive byte length.
    pub fn archive_size(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Returns true when the archive exceeds [`zip::LARGE_ARCHIVE_WARN_BYTES`] (`0.5 GiB`).
    pub fn is_large_package(&self) -> bool {
        self.archive_size() > zip::LARGE_ARCHIVE_WARN_BYTES
    }

    /// Returns optional `large_package_reason` declared in `agent.toml`.
    pub fn large_package_reason(&self) -> Option<String> {
        self.descriptor()
            .ok()
            .and_then(|desc| desc.large_package_reason)
    }

    /// Returns the SHA-256 digest of the complete archive bytes.
    pub fn sha256(&self) -> [u8; 32] {
        self.hash
    }

    /// Returns the lowercase hexadecimal SHA-256 digest of the complete archive bytes.
    pub fn digest_hex(&self) -> String {
        format!("{:x}", sha2::digest::Output::<Sha256>::from(self.hash))
    }

    /// Returns true if the archive carries a detached CMS signature and signer certificate.
    pub fn is_signed(&self) -> bool {
        self.files.contains_key(SIGNATURE)
    }

    /// Returns the lowercase hexadecimal SHA-256 digest of canonical `META-INF/manifest.json`.
    pub fn manifest_digest(&self) -> &str {
        &self.canonical_digest
    }

    /// Returns the raw bytes of an entry inside the archive if present.
    pub fn file(&self, name: &str) -> Option<&[u8]> {
        self.files.get(name).map(Vec::as_slice)
    }

    /// Returns the intermediate chain certificates stored in `META-INF/chain/01.der..`.
    pub fn chain_certificates(&self) -> Vec<&[u8]> {
        let mut chain = Vec::new();
        for idx in 1..=MAX_CHAIN {
            let path = format!("META-INF/chain/{idx:02}.der");
            let Some(bytes) = self.file(&path) else {
                break;
            };
            chain.push(bytes);
        }
        chain
    }

    /// Parses and returns the primary `agent.toml` descriptor.
    pub fn descriptor(&self) -> Result<AgentDescriptor, PackageError> {
        parse_toml(self.files.get(DESCRIPTOR).ok_or(PackageError::Invalid)?)
    }

    /// Returns the compiled raw protobuf bytes from `META-INF/descriptor.pb`.
    pub fn raw_descriptor_pb(&self) -> &[u8] {
        &self.files[DESCRIPTOR_PB]
    }

    /// Returns the decoded `AgentDescriptorPb`.
    pub fn descriptor_pb(&self) -> &AgentDescriptorPb {
        &self.descriptor
    }

    /// Attaches a detached CMS signature, signer leaf certificate, and optional
    /// intermediate CA chain (`META-INF/chain/01.der..`) and re-validates the archive.
    pub fn signed_with_chain(
        &self,
        signature: &[u8],
        signer: &[u8],
        chain: &[Vec<u8>],
    ) -> Result<Self, PackageError> {
        if chain.len() > MAX_CHAIN {
            return Err(invalid(format!(
                "certificate chain exceeds maximum length of {MAX_CHAIN}"
            )));
        }
        let chain_entries: Vec<(String, &[u8])> = chain
            .iter()
            .enumerate()
            .map(|(idx, der)| (format!("META-INF/chain/{:02}.der", idx + 1), der.as_slice()))
            .collect();
        let mut metadata: Vec<(&str, &[u8])> = Vec::with_capacity(2 + chain_entries.len());
        metadata.push((SIGNATURE, signature));
        metadata.push((SIGNER, signer));
        for (path, der) in &chain_entries {
            metadata.push((path.as_str(), *der));
        }
        let bytes = write_archive(
            &self.files[MANIFEST],
            self.raw_descriptor_pb(),
            self.inventory(),
            &metadata,
        )?;
        Self::parse(&bytes)
    }

    /// Attaches a detached CMS signature and signer certificate with no intermediate chain.
    pub fn signed(&self, signature: &[u8], signer: &[u8]) -> Result<Self, PackageError> {
        self.signed_with_chain(signature, signer, &[])
    }

    /// Packs a source tree using the source identity and default version in `agent.toml`.
    pub fn pack(source_dir: &Path, version_override: Option<&str>) -> Result<Self, PackageError> {
        let files = guard::read_tree(source_dir)?;
        let (_, descriptor_bytes) = files
            .get(DESCRIPTOR)
            .ok_or_else(|| invalid(format!("missing {DESCRIPTOR}")))?;
        let descriptor: AgentDescriptor = parse_toml(descriptor_bytes)?;
        let source = descriptor
            .source
            .ok_or_else(|| invalid("agent.toml must declare [source]"))?;
        let version = version_override
            .or(descriptor.version.as_deref())
            .ok_or_else(|| invalid("version required via --version or agent.toml"))?;
        Self::unsigned(source, version, &files)
    }

    /// Builds and validates an unsigned `.agt` archive from a payload file map.
    pub fn unsigned(
        source: Source,
        version: &str,
        files: &guard::Files,
    ) -> Result<Self, PackageError> {
        let manifest = manifest_for(source, version.into(), files)?;
        Self::parse(&assemble_unsigned(&manifest, files)?)
    }

    /// Clones the validated payload files (excluding `META-INF/`) as a [`guard::Files`] map.
    pub fn payload(&self) -> guard::Files {
        self.inventory()
            .map(|(path, mode, bytes)| (path.into(), (mode, bytes.to_vec())))
            .collect()
    }

    /// Writes validated payload files (excluding `META-INF/`) into an existing staging root.
    pub fn write_tree(&self, root: &Path) -> Result<(), PackageError> {
        for entry in &self.manifest.entries {
            if !guard::valid_path(&entry.path) {
                return Err(invalid(format!("unsafe unpack path: {}", entry.path)));
            }
            let target = root.join(&entry.path);
            let parent = target.parent().ok_or(PackageError::Invalid)?;
            ensure_no_symlink_components(root, &entry.path)?;
            fs::create_dir_all(parent)?;
            let mut file = fs::File::create_new(&target)?;
            file.write_all(self.files.get(&entry.path).ok_or(PackageError::Invalid)?)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(entry.mode.bits()))?;
            }
            file.sync_all()?;
        }
        Ok(())
    }

    /// Safely unpacks all validated payload files (excluding `META-INF/`) into a
    /// clean target directory, rejecting symlinks, path traversal, and non-empty targets.
    pub fn unpack_to(&self, root: &Path) -> Result<usize, PackageError> {
        prepare_empty_target_dir(root)?;
        self.write_tree(root)?;
        Ok(self.manifest.entries.len())
    }

    fn inventory(&self) -> impl Iterator<Item = (&str, Mode, &[u8])> {
        self.manifest.entries.iter().map(|entry| {
            (
                entry.path.as_str(),
                entry.mode,
                self.files[&entry.path].as_slice(),
            )
        })
    }
}

fn prepare_empty_target_dir(root: &Path) -> Result<(), PackageError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(invalid("output directory must not be a symlink"));
            }
            if !meta.is_dir() {
                return Err(invalid("output path exists and is not a directory"));
            }
            if fs::read_dir(root)?.next().is_some() {
                return Err(invalid(format!(
                    "output directory is not empty: {}",
                    root.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

pub(crate) fn ensure_no_symlink_components(
    root: &Path,
    relative: &str,
) -> Result<(), PackageError> {
    let mut current = root.to_path_buf();
    for segment in relative.split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(invalid(format!(
                    "refusing to write through symlink: {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// Validates a complete payload tree and builds its canonical [`AgentManifest`].
pub fn manifest_for(
    source: Source,
    version: String,
    files: &guard::Files,
) -> Result<AgentManifest, PackageError> {
    if files.len() + 4 > zip::MAX_ENTRIES {
        return Err(invalid("Agent payload exceeds archive limits"));
    }
    for (path, (mode, bytes)) in files {
        guard::check_file(path, *mode, bytes)?;
    }
    let descriptor_pb = guard::compile_descriptor_pb(&source, &version, files)?;
    let entries = guard::entries(files);
    let result = AgentManifest {
        format_version: "agt/1".into(),
        agent_source_id: source.id()?,
        source,
        version,
        tree_sha256: compute_tree_sha256(&entries),
        entries,
        descriptor_sha256: digest(&descriptor_pb),
    };
    result.validate()?;
    Ok(result)
}

/// Deterministically assembles an unsigned `.agt` ZIP archive.
pub fn assemble_unsigned(
    manifest: &AgentManifest,
    files: &guard::Files,
) -> Result<Vec<u8>, PackageError> {
    let descriptor_pb = guard::compile_descriptor_pb(&manifest.source, &manifest.version, files)?;
    if digest(&descriptor_pb) != manifest.descriptor_sha256 {
        return Err(invalid("manifest descriptor_sha256 mismatch"));
    }
    let payload = files
        .iter()
        .map(|(path, (mode, bytes))| (path.as_str(), *mode, bytes.as_slice()));
    write_archive(&manifest.canonical()?, &descriptor_pb, payload, &[])
}

fn write_archive<'a>(
    canonical: &'a [u8],
    descriptor: &'a [u8],
    payload: impl IntoIterator<Item = (&'a str, Mode, &'a [u8])>,
    metadata: &'a [(&'a str, &'a [u8])],
) -> Result<Vec<u8>, PackageError> {
    zip::write(
        [
            (MANIFEST, Mode::Read, canonical),
            (DESCRIPTOR_PB, Mode::Read, descriptor),
        ]
        .into_iter()
        .chain(
            metadata
                .iter()
                .map(|&(path, bytes)| (path, Mode::Read, bytes)),
        )
        .chain(payload),
    )
    .map_err(Into::into)
}

fn read_manifest<R: Read + Seek>(reader: &mut AgtReader<R>) -> Result<AgentManifest, PackageError> {
    if !reader
        .entries()
        .get(MANIFEST)
        .is_some_and(|e| e.mode == Mode::Read && e.size <= 2 * 1024 * 1024)
    {
        return Err(invalid("missing or oversized ZIP manifest"));
    }
    let bytes = reader.read_entry(MANIFEST)?.ok_or(PackageError::Invalid)?;
    let manifest: AgentManifest = parse_json(&bytes)?;
    manifest.validate()?;
    if manifest.canonical()? != bytes {
        return Err(invalid("non-canonical manifest JSON"));
    }
    Ok(manifest)
}

fn verify_descriptor_pb<R: Read + Seek>(
    reader: &mut AgtReader<R>,
    manifest: &AgentManifest,
) -> Result<(Vec<u8>, AgentDescriptorPb), PackageError> {
    let entry = reader
        .entries()
        .get(DESCRIPTOR_PB)
        .ok_or_else(|| invalid("missing META-INF/descriptor.pb"))?;
    if entry.mode != Mode::Read || entry.size > 2 * 1024 * 1024 {
        return Err(invalid("invalid or oversized META-INF/descriptor.pb"));
    }
    if entry.method != 0 {
        return Err(invalid(
            "META-INF/descriptor.pb must use ZIP Store (method 0)",
        ));
    }
    let bytes = reader
        .read_entry(DESCRIPTOR_PB)?
        .ok_or_else(|| invalid("unreadable META-INF/descriptor.pb"))?;
    if digest(&bytes) != manifest.descriptor_sha256 {
        return Err(invalid(
            "META-INF/descriptor.pb sha256 differs from manifest",
        ));
    }
    let descriptor = AgentDescriptorPb::decode(bytes.as_slice())
        .map_err(|err| invalid(format!("invalid META-INF/descriptor.pb protobuf: {err}")))?;
    Ok((bytes, descriptor))
}
