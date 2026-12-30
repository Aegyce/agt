//! Deterministic ZIP 2.0 / ZIP64 subset used by the `agt/1` package format.
//!
//! Indexing reads ZIP headers and entry names only; payloads are read lazily
//! with strict expansion-ratio, path, structure, and CRC-32 validation.
//! Archives under 4 GiB emit standard ZIP 2.0 records byte-for-byte; larger
//! entries or archive offsets automatically emit canonical ZIP64 records.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom, Write},
};

use flate2::{Compression, Decompress, FlushDecompress, Status, write::DeflateEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Errors encountered while reading or writing a deterministic `.agt` ZIP archive.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("{0}")]
    Format(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn invalid(message: impl Into<String>) -> ArchiveError {
    ArchiveError::Format(message.into())
}

/// Allowed POSIX file permissions within an `.agt` archive.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Mode {
    #[serde(rename = "0644")]
    Read,
    #[serde(rename = "0755")]
    Execute,
}

impl Mode {
    /// Returns the numeric POSIX permission bits (`0o644` or `0o755`).
    pub fn bits(self) -> u32 {
        match self {
            Self::Read => 0o644,
            Self::Execute => 0o755,
        }
    }
}

const FORBIDDEN: &[&str] = &[
    "venv",
    "site-packages",
    "__pycache__",
    "node_modules",
    "session",
    "sessions",
    "private",
    "user-memory",
];

/// Validates that a relative archive path obeys `agt/1` path safety rules.
pub fn valid_path(path: &str) -> bool {
    path.len() <= 255
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !FORBIDDEN.contains(&part.to_ascii_lowercase().as_str())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

/// Path of the compiled protobuf descriptor inside an `.agt` archive.
pub const DESCRIPTOR_PB: &str = "META-INF/descriptor.pb";

/// Archive size threshold (`0.5 GiB` = `512 MiB`) above which `.agt` tooling and
/// marketplace catalogs display a large-package risk disclosure and require an explanation.
pub const LARGE_ARCHIVE_WARN_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum number of entries in an `.agt` archive.
pub const MAX_ENTRIES: usize = 2048;

/// Unbounded sentinel retained only for existing downstream callers passing a limit to
/// `guard::bounded_read` or checking `len > MAX_ARCHIVE`; `agt` itself enforces no hard `.agt`
/// archive size ceiling.
///
/// Uses `usize::MAX / 2` (8 EiB on 64-bit) instead of `usize::MAX` so downstream `usize`
/// comparisons such as `len > MAX_ARCHIVE` or `len <= MAX_ARCHIVE` do not trigger
/// `clippy::absurd_extreme_comparisons` under `-D warnings`.
pub const MAX_ARCHIVE: usize = usize::MAX / 2;

/// Maximum per-entry decompression ratio enforced for entries larger than [`MIN_RATIO_CHECK_BYTES`].
const MAX_RATIO: u64 = 100;
/// Entries up to 1 MiB uncompressed are exempt from the expansion-ratio guard so small sparse
/// files never false-positive while giant ZIP bombs are still blocked.
const MIN_RATIO_CHECK_BYTES: u64 = 1024 * 1024;

const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const ZIP64_END: u32 = 0x0606_4b50;
const ZIP64_LOCATOR: u32 = 0x0706_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const ZIP64_LIMIT: u64 = u32::MAX as u64;
const VERSION_20: u16 = 20;
const VERSION_45: u16 = 45;
const UNIX: u16 = (3 << 8) | VERSION_20;
const UNIX_ZIP64: u16 = (3 << 8) | VERSION_45;
const UTF8: u16 = 1 << 11;
const DOS_DATE: u16 = 0x21;

/// Returns true when an entry's decompression ratio indicates a ZIP bomb.
pub(crate) fn exceeds_bomb_ratio(uncompressed: u64, compressed: u64) -> bool {
    uncompressed > MIN_RATIO_CHECK_BYTES && uncompressed > compressed.saturating_mul(MAX_RATIO)
}

/// Indexed ZIP entry metadata.
#[derive(Clone, Debug)]
pub struct Entry {
    pub mode: Mode,
    pub size: u64,
    pub method: u16,
    pub(crate) crc: u32,
    pub(crate) compressed: u64,
    pub(crate) offset: u64,
}

/// Strict reader for deterministic `agt/1` ZIP archives (ZIP 2.0 and ZIP64).
#[derive(Clone, Debug)]
pub struct AgtReader<R> {
    input: R,
    entries: BTreeMap<String, Entry>,
    archive_size: u64,
    uncompressed_size: u64,
}

fn u16_at(bytes: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([bytes[i], bytes[i + 1]])
}

fn u32_at(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
}

fn u64_at(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        bytes[i],
        bytes[i + 1],
        bytes[i + 2],
        bytes[i + 3],
        bytes[i + 4],
        bytes[i + 5],
        bytes[i + 6],
        bytes[i + 7],
    ])
}

fn read_exact_array<const N: usize>(input: &mut impl Read) -> Result<[u8; N], ArchiveError> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn method(path: &str) -> u16 {
    if path == DESCRIPTOR_PB {
        return 0;
    }
    match path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("png" | "webp") => 0,
        _ => 8,
    }
}

pub(crate) fn ordered(name: &str) -> (bool, &str) {
    (name.starts_with("META-INF/"), name)
}

struct Zip64Fields {
    uncompressed: Option<u64>,
    compressed: Option<u64>,
    offset: Option<u64>,
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncomp: bool,
    need_comp: bool,
    need_offset: bool,
) -> Result<Zip64Fields, ArchiveError> {
    let expected_data =
        (usize::from(need_uncomp) + usize::from(need_comp) + usize::from(need_offset)) * 8;
    if extra.len() != 4 + expected_data
        || u16_at(extra, 0) != ZIP64_EXTRA_ID
        || usize::from(u16_at(extra, 2)) != expected_data
    {
        return Err(invalid("non-canonical ZIP64 extra field"));
    }
    let mut cursor = 4;
    let uncompressed = if need_uncomp {
        let v = u64_at(extra, cursor);
        cursor += 8;
        Some(v)
    } else {
        None
    };
    let compressed = if need_comp {
        let v = u64_at(extra, cursor);
        cursor += 8;
        Some(v)
    } else {
        None
    };
    let offset = if need_offset {
        let v = u64_at(extra, cursor);
        Some(v)
    } else {
        None
    };
    Ok(Zip64Fields {
        uncompressed,
        compressed,
        offset,
    })
}

impl<R: Read + Seek> AgtReader<R> {
    /// Opens and indexes a deterministic `agt/1` ZIP archive (ZIP 2.0 or ZIP64).
    pub fn open(mut input: R) -> Result<Self, ArchiveError> {
        let len = input.seek(SeekFrom::End(0))?;
        if len < 22 {
            return Err(invalid("ZIP size exceeds bounds"));
        }
        input.seek(SeekFrom::End(-22))?;
        let end = read_exact_array::<22>(&mut input)?;
        let count = u16_at(&end, 10) as usize;
        let cd_size_32 = u64::from(u32_at(&end, 12));
        let cd_offset_32 = u64::from(u32_at(&end, 16));
        if u32_at(&end, 0) != END
            || u32_at(&end, 4) != 0
            || usize::from(u16_at(&end, 8)) != count
            || !(1..=MAX_ENTRIES).contains(&count)
            || u16_at(&end, 20) != 0
        {
            return Err(invalid("invalid ZIP end-of-central-directory record"));
        }

        // Check for canonical ZIP64 EOCD Locator (20 bytes) + ZIP64 EOCD (56 bytes) before EOCD.
        let mut has_zip64_eocd = false;
        let (central, cd_size, cd_end) = if len >= 22 + 20 + 56 {
            input.seek(SeekFrom::Start(len - 22 - 20))?;
            let locator = read_exact_array::<20>(&mut input)?;
            if u32_at(&locator, 0) == ZIP64_LOCATOR {
                has_zip64_eocd = true;
                let z64_offset = u64_at(&locator, 8);
                let expected_z64_offset = len - 22 - 20 - 56;
                if u32_at(&locator, 4) != 0
                    || u32_at(&locator, 16) != 1
                    || z64_offset != expected_z64_offset
                {
                    return Err(invalid("invalid ZIP64 end-of-central-directory locator"));
                }
                input.seek(SeekFrom::Start(z64_offset))?;
                let z64 = read_exact_array::<56>(&mut input)?;
                let z64_cd_size = u64_at(&z64, 40);
                let z64_cd_offset = u64_at(&z64, 48);
                if u32_at(&z64, 0) != ZIP64_END
                    || u64_at(&z64, 4) != 44
                    || u16_at(&z64, 12) != UNIX_ZIP64
                    || u16_at(&z64, 14) != VERSION_45
                    || u32_at(&z64, 16) != 0
                    || u32_at(&z64, 20) != 0
                    || u64_at(&z64, 24) != count as u64
                    || u64_at(&z64, 32) != count as u64
                    || z64_cd_offset.checked_add(z64_cd_size) != Some(z64_offset)
                    || cd_size_32 != z64_cd_size.min(ZIP64_LIMIT)
                    || cd_offset_32 != z64_cd_offset.min(ZIP64_LIMIT)
                {
                    return Err(invalid("invalid ZIP64 end-of-central-directory record"));
                }
                (z64_cd_offset, z64_cd_size, z64_offset)
            } else {
                if cd_size_32 == ZIP64_LIMIT
                    || cd_offset_32 == ZIP64_LIMIT
                    || cd_offset_32.checked_add(cd_size_32) != Some(len - 22)
                {
                    return Err(invalid("invalid ZIP end-of-central-directory record"));
                }
                (cd_offset_32, cd_size_32, len - 22)
            }
        } else {
            if cd_size_32 == ZIP64_LIMIT
                || cd_offset_32 == ZIP64_LIMIT
                || cd_offset_32.checked_add(cd_size_32) != Some(len - 22)
            {
                return Err(invalid("invalid ZIP end-of-central-directory record"));
            }
            (cd_offset_32, cd_size_32, len - 22)
        };

        input.seek(SeekFrom::Start(central))?;
        let mut entries = BTreeMap::new();
        let mut total = 0u64;
        let mut next_local = 0u64;
        let mut previous = String::new();
        let mut dirs = BTreeSet::new();
        let mut any_entry_zip64 = false;

        for _ in 0..count {
            let head = read_exact_array::<46>(&mut input)?;
            let made_by = u16_at(&head, 4);
            let version_needed = u16_at(&head, 6);
            let name_len = usize::from(u16_at(&head, 28));
            let extra_len = usize::from(u16_at(&head, 30));
            let comment_len = u16_at(&head, 32);
            let disk_start = u16_at(&head, 34);
            let internal_attrs = u16_at(&head, 36);
            let mode = match u32_at(&head, 38) {
                0x81a4_0000 => Mode::Read,
                0x81ed_0000 => Mode::Execute,
                _ => return Err(invalid("invalid ZIP file type or permissions")),
            };

            let comp_32 = u64::from(u32_at(&head, 20));
            let size_32 = u64::from(u32_at(&head, 24));
            let offset_32 = u64::from(u32_at(&head, 42));
            let entry_is_zip64 =
                comp_32 == ZIP64_LIMIT || size_32 == ZIP64_LIMIT || offset_32 == ZIP64_LIMIT;

            let version_ok = if entry_is_zip64 {
                made_by == UNIX_ZIP64 && version_needed == VERSION_45 && extra_len > 0
            } else {
                made_by == UNIX && version_needed == VERSION_20 && extra_len == 0
            };

            if u32_at(&head, 0) != CENTRAL
                || !version_ok
                || u16_at(&head, 8) != UTF8
                || u16_at(&head, 12) != 0
                || u16_at(&head, 14) != DOS_DATE
                || comment_len != 0
                || disk_start != 0
                || internal_attrs != 0
                || !(1..=255).contains(&name_len)
            {
                return Err(invalid("non-canonical ZIP central directory header"));
            }

            let mut name_bytes = vec![0; name_len];
            input.read_exact(&mut name_bytes)?;
            let name =
                String::from_utf8(name_bytes).map_err(|_| invalid("invalid ZIP UTF-8 filename"))?;

            let (size, compressed, offset, needs_zip64_sizes) = if entry_is_zip64 {
                any_entry_zip64 = true;
                let need_sizes = size_32 == ZIP64_LIMIT || comp_32 == ZIP64_LIMIT;
                if need_sizes && (size_32 != ZIP64_LIMIT || comp_32 != ZIP64_LIMIT) {
                    return Err(invalid("non-canonical ZIP64 size sentinel"));
                }
                let need_offset = offset_32 == ZIP64_LIMIT;
                let mut extra = vec![0; extra_len];
                input.read_exact(&mut extra)?;
                let z64 = parse_zip64_extra(&extra, need_sizes, need_sizes, need_offset)?;
                let size = z64.uncompressed.unwrap_or(size_32);
                let compressed = z64.compressed.unwrap_or(comp_32);
                let offset = z64.offset.unwrap_or(offset_32);
                if (need_sizes && size < ZIP64_LIMIT && compressed < ZIP64_LIMIT)
                    || (need_offset && offset < ZIP64_LIMIT)
                {
                    return Err(invalid("unnecessary ZIP64 extra field"));
                }
                (size, compressed, offset, need_sizes)
            } else {
                (size_32, comp_32, offset_32, false)
            };

            if offset != next_local {
                return Err(invalid("non-canonical ZIP central directory header"));
            }

            let encoding = u16_at(&head, 10);
            let local_extra_len = if needs_zip64_sizes { 20u64 } else { 0u64 };
            let data = offset
                .checked_add(30)
                .and_then(|v| v.checked_add(name_len as u64))
                .and_then(|v| v.checked_add(local_extra_len))
                .ok_or_else(|| invalid("ZIP offset overflow"))?;
            next_local = data
                .checked_add(compressed)
                .ok_or_else(|| invalid("ZIP offset overflow"))?;
            total = total
                .checked_add(size)
                .ok_or_else(|| invalid("ZIP uncompressed size overflow"))?;

            if !valid_path(&name)
                || ordered(&name) <= ordered(&previous)
                || encoding != method(&name)
                || (encoding == 0 && size != compressed)
                || exceeds_bomb_ratio(size, compressed)
                || next_local > central
                || input.stream_position()? > cd_end
                || dirs.contains(&name)
            {
                return Err(invalid(format!("invalid ZIP entry or size: {name}")));
            }
            for (i, _) in name.match_indices('/') {
                if entries.contains_key(&name[..i]) {
                    return Err(invalid("ZIP file and directory path collision"));
                }
                dirs.insert(name[..i].to_owned());
            }

            let resume = input.stream_position()?;
            input.seek(SeekFrom::Start(offset))?;
            let local = read_exact_array::<30>(&mut input)?;
            let mut local_name = vec![0; name_len];
            input.read_exact(&mut local_name)?;
            let expected_local_ver = if needs_zip64_sizes {
                VERSION_45
            } else {
                VERSION_20
            };
            if u32_at(&local, 0) != LOCAL
                || u16_at(&local, 4) != expected_local_ver
                || local[6..28] != head[8..30]
                || u64::from(u16_at(&local, 28)) != local_extra_len
                || local_name != name.as_bytes()
            {
                return Err(invalid("ZIP local header differs from central index"));
            }
            if needs_zip64_sizes {
                let local_extra = read_exact_array::<20>(&mut input)?;
                let z64 = parse_zip64_extra(&local_extra, true, true, false)?;
                if z64.uncompressed != Some(size) || z64.compressed != Some(compressed) {
                    return Err(invalid("ZIP64 local header differs from central index"));
                }
            }
            input.seek(SeekFrom::Start(resume))?;
            let crc = u32_at(&head, 16);
            previous.clone_from(&name);
            entries.insert(
                name,
                Entry {
                    mode,
                    size,
                    method: encoding,
                    crc,
                    compressed,
                    offset: data,
                },
            );
        }

        if has_zip64_eocd != (any_entry_zip64 || central >= ZIP64_LIMIT || cd_size >= ZIP64_LIMIT) {
            return Err(invalid(
                "non-canonical ZIP64 end-of-central-directory state",
            ));
        }
        if next_local != central || input.stream_position()? != cd_end {
            return Err(invalid("ZIP archive contains unindexed trailing data"));
        }
        Ok(Self {
            input,
            entries,
            archive_size: len,
            uncompressed_size: total,
        })
    }

    /// Returns the map of indexed archive entries.
    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.entries
    }

    /// Returns the total byte length of the compressed `.agt` archive.
    pub fn archive_size(&self) -> u64 {
        self.archive_size
    }

    /// Returns the total uncompressed byte size across all archive entries.
    pub fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }

    /// Streams and verifies an entry's contents into `out`.
    pub fn copy_entry(&mut self, path: &str, mut out: impl Write) -> Result<(), ArchiveError> {
        let entry = self
            .entries
            .get(path)
            .ok_or_else(|| invalid(format!("ZIP entry missing: {path}")))?;
        self.input.seek(SeekFrom::Start(entry.offset))?;
        let mut source = (&mut self.input).take(entry.compressed);
        let mut size = 0u64;
        let mut crc = crc32fast::Hasher::new();
        let mut consume = |chunk: &[u8]| -> Result<(), ArchiveError> {
            size += chunk.len() as u64;
            if size > entry.size {
                return Err(invalid("ZIP entry exceeds indexed size"));
            }
            crc.update(chunk);
            out.write_all(chunk)?;
            Ok(())
        };
        let mut chunk = [0; 64 * 1024];
        if entry.method == 0 {
            loop {
                let n = source.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                consume(&chunk[..n])?;
            }
        } else {
            let mut source = io::BufReader::new(source);
            let mut decoder = Decompress::new(false);
            loop {
                let input = source.fill_buf()?;
                let (before_in, before_out) = (decoder.total_in(), decoder.total_out());
                let status = decoder
                    .decompress(input, &mut chunk, FlushDecompress::None)
                    .map_err(|_| invalid("invalid Deflate stream"))?;
                let used = (decoder.total_in() - before_in) as usize;
                let written = (decoder.total_out() - before_out) as usize;
                source.consume(used);
                consume(&chunk[..written])?;
                if status == Status::StreamEnd {
                    if decoder.total_in() != entry.compressed {
                        return Err(invalid("trailing bytes in Deflate entry"));
                    }
                    break;
                }
                if used == 0 && written == 0 {
                    return Err(invalid("incomplete Deflate entry"));
                }
            }
        }
        if size != entry.size || crc.finalize() != entry.crc {
            return Err(invalid("ZIP entry size or CRC-32 mismatch"));
        }
        Ok(())
    }

    /// Reads and verifies an entry into memory if present.
    pub fn read_entry(&mut self, path: &str) -> Result<Option<Vec<u8>>, ArchiveError> {
        if !self.entries.contains_key(path) {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        self.copy_entry(path, &mut bytes)?;
        Ok(Some(bytes))
    }

    /// Copies the raw compressed bytes of an already-indexed entry directly into `out`.
    #[cfg(feature = "cli")]
    pub(crate) fn copy_raw_payload(
        &mut self,
        path: &str,
        mut out: impl Write,
    ) -> Result<Entry, ArchiveError> {
        let entry = self
            .entries
            .get(path)
            .cloned()
            .ok_or_else(|| invalid(format!("ZIP entry missing: {path}")))?;
        self.input.seek(SeekFrom::Start(entry.offset))?;
        let mut limited = (&mut self.input).take(entry.compressed);
        let copied = io::copy(&mut limited, &mut out)?;
        if copied != entry.compressed {
            return Err(invalid("truncated ZIP entry payload"));
        }
        Ok(entry)
    }
}

fn put16(bytes: &mut Vec<u8>, n: u16) {
    bytes.extend(n.to_le_bytes());
}

fn put32(bytes: &mut Vec<u8>, n: u32) {
    bytes.extend(n.to_le_bytes());
}

fn put64(bytes: &mut Vec<u8>, n: u64) {
    bytes.extend(n.to_le_bytes());
}

fn build_local_header(
    name: &str,
    encoding: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    needs_zip64_sizes: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(30 + name.len() + if needs_zip64_sizes { 20 } else { 0 });
    put32(&mut buf, LOCAL);
    put16(
        &mut buf,
        if needs_zip64_sizes {
            VERSION_45
        } else {
            VERSION_20
        },
    );
    put16(&mut buf, UTF8);
    put16(&mut buf, encoding);
    put16(&mut buf, 0);
    put16(&mut buf, DOS_DATE);
    put32(&mut buf, crc);
    put32(
        &mut buf,
        if needs_zip64_sizes {
            u32::MAX
        } else {
            compressed as u32
        },
    );
    put32(
        &mut buf,
        if needs_zip64_sizes {
            u32::MAX
        } else {
            uncompressed as u32
        },
    );
    put16(&mut buf, name.len() as u16);
    put16(&mut buf, if needs_zip64_sizes { 20 } else { 0 });
    buf.extend_from_slice(name.as_bytes());
    if needs_zip64_sizes {
        put16(&mut buf, ZIP64_EXTRA_ID);
        put16(&mut buf, 16);
        put64(&mut buf, uncompressed);
        put64(&mut buf, compressed);
    }
    buf
}

struct CentralHeaderMeta<'a> {
    name: &'a str,
    mode: Mode,
    encoding: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    offset: u64,
}

fn append_central_header(central: &mut Vec<u8>, meta: CentralHeaderMeta<'_>) -> bool {
    let needs_zip64_sizes = meta.uncompressed >= ZIP64_LIMIT || meta.compressed >= ZIP64_LIMIT;
    let needs_zip64_offset = meta.offset >= ZIP64_LIMIT;
    let entry_zip64 = needs_zip64_sizes || needs_zip64_offset;

    let extra_data_len: u16 =
        (u16::from(needs_zip64_sizes) * 16) + (u16::from(needs_zip64_offset) * 8);
    let extra_len: u16 = if entry_zip64 { 4 + extra_data_len } else { 0 };

    put32(central, CENTRAL);
    put16(central, if entry_zip64 { UNIX_ZIP64 } else { UNIX });
    put16(central, if entry_zip64 { VERSION_45 } else { VERSION_20 });
    put16(central, UTF8);
    put16(central, meta.encoding);
    put16(central, 0);
    put16(central, DOS_DATE);
    put32(central, meta.crc);
    put32(
        central,
        if needs_zip64_sizes {
            u32::MAX
        } else {
            meta.compressed as u32
        },
    );
    put32(
        central,
        if needs_zip64_sizes {
            u32::MAX
        } else {
            meta.uncompressed as u32
        },
    );
    put16(central, meta.name.len() as u16);
    put16(central, extra_len);
    central.extend_from_slice(&[0; 6]);
    put32(central, (0o100000 | meta.mode.bits()) << 16);
    put32(
        central,
        if needs_zip64_offset {
            u32::MAX
        } else {
            meta.offset as u32
        },
    );
    central.extend_from_slice(meta.name.as_bytes());
    if entry_zip64 {
        put16(central, ZIP64_EXTRA_ID);
        put16(central, extra_data_len);
        if needs_zip64_sizes {
            put64(central, meta.uncompressed);
            put64(central, meta.compressed);
        }
        if needs_zip64_offset {
            put64(central, meta.offset);
        }
    }
    entry_zip64
}

/// Streaming writer for deterministic `agt/1` ZIP archives (ZIP 2.0 and automatic ZIP64).
///
/// Entries MUST be written in canonical `ordered(name)` sequence (sorted payload paths
/// followed by sorted `META-INF/*` paths).
pub struct AgtWriter<W: Write + Seek> {
    out: W,
    central: Vec<u8>,
    count: usize,
    previous: String,
    any_zip64: bool,
}

impl<W: Write + Seek> AgtWriter<W> {
    /// Creates a new deterministic streaming writer over `out`.
    pub fn new(mut out: W) -> Result<Self, ArchiveError> {
        out.seek(SeekFrom::Start(0))?;
        Ok(Self {
            out,
            central: Vec::new(),
            count: 0,
            previous: String::new(),
            any_zip64: false,
        })
    }

    fn validate_next_name(&mut self, name: &str) -> Result<(), ArchiveError> {
        if self.count >= MAX_ENTRIES {
            return Err(invalid("ZIP entry count out of range"));
        }
        if !valid_path(name) {
            return Err(invalid(format!("invalid ZIP path: {name}")));
        }
        if self.count > 0 && ordered(name) <= ordered(&self.previous) {
            return Err(invalid(format!(
                "ZIP entries out of canonical order: {name}"
            )));
        }
        Ok(())
    }

    /// Writes an in-memory entry into the archive.
    pub fn write_bytes(
        &mut self,
        name: &str,
        mode: Mode,
        contents: &[u8],
    ) -> Result<(), ArchiveError> {
        let mut cursor = Cursor::new(contents);
        self.write_reader(name, mode, contents.len() as u64, &mut cursor)
    }

    /// Streams an entry from `reader` directly into the archive without buffering the full payload.
    pub fn write_reader<R: Read>(
        &mut self,
        name: &str,
        mode: Mode,
        known_size: u64,
        reader: &mut R,
    ) -> Result<(), ArchiveError> {
        let _ = self.write_reader_hashed(name, mode, known_size, reader)?;
        Ok(())
    }

    /// Streams an entry from `reader` directly into the archive while computing its SHA-256 hex digest.
    pub(crate) fn write_reader_hashed<R: Read>(
        &mut self,
        name: &str,
        mode: Mode,
        known_size: u64,
        reader: &mut R,
    ) -> Result<String, ArchiveError> {
        self.validate_next_name(name)?;
        let encoding = method(name);
        let offset = self.out.stream_position()?;

        // Reserve ZIP64 local header only when uncompressed size already requires ZIP64,
        // or stream near-4GiB Deflate payloads via a sibling temp file to know exact compressed length.
        let near_u32_deflate =
            encoding == 8 && (ZIP64_LIMIT - 4 * 1024 * 1024..ZIP64_LIMIT).contains(&known_size);
        if near_u32_deflate {
            let mut tmp = tempfile::tempfile()?;
            let mut crc = crc32fast::Hasher::new();
            let mut sha = Sha256::new();
            let mut uncompressed = 0u64;
            let mut encoder = DeflateEncoder::new(&mut tmp, Compression::new(6));
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                uncompressed += n as u64;
                crc.update(&buf[..n]);
                sha.update(&buf[..n]);
                encoder.write_all(&buf[..n])?;
            }
            encoder.finish()?;
            if uncompressed != known_size {
                return Err(invalid(format!(
                    "ZIP entry size changed during read: {name}"
                )));
            }
            let compressed = tmp.stream_position()?;
            if exceeds_bomb_ratio(uncompressed, compressed) {
                return Err(invalid(format!(
                    "ZIP expansion ratio exceeds limit: {name}"
                )));
            }
            let crc_val = crc.finalize();
            let needs_zip64_sizes = uncompressed >= ZIP64_LIMIT || compressed >= ZIP64_LIMIT;
            let local = build_local_header(
                name,
                encoding,
                crc_val,
                compressed,
                uncompressed,
                needs_zip64_sizes,
            );
            self.out.write_all(&local)?;
            tmp.seek(SeekFrom::Start(0))?;
            io::copy(&mut tmp, &mut self.out)?;
            if append_central_header(
                &mut self.central,
                CentralHeaderMeta {
                    name,
                    mode,
                    encoding,
                    crc: crc_val,
                    compressed,
                    uncompressed,
                    offset,
                },
            ) {
                self.any_zip64 = true;
            }
            self.count += 1;
            self.previous = name.to_owned();
            return Ok(format!("{:x}", sha.finalize()));
        }

        let needs_zip64_sizes = known_size >= ZIP64_LIMIT;
        let placeholder = build_local_header(name, encoding, 0, 0, known_size, needs_zip64_sizes);
        self.out.write_all(&placeholder)?;
        let data_start = self.out.stream_position()?;

        let mut crc = crc32fast::Hasher::new();
        let mut sha = Sha256::new();
        let mut uncompressed = 0u64;
        let mut buf = [0u8; 64 * 1024];
        if encoding == 8 {
            let mut encoder = DeflateEncoder::new(&mut self.out, Compression::new(6));
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                uncompressed += n as u64;
                crc.update(&buf[..n]);
                sha.update(&buf[..n]);
                encoder.write_all(&buf[..n])?;
            }
            encoder.finish()?;
        } else {
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                uncompressed += n as u64;
                crc.update(&buf[..n]);
                sha.update(&buf[..n]);
                self.out.write_all(&buf[..n])?;
            }
        }
        let data_end = self.out.stream_position()?;
        let compressed = data_end - data_start;
        if uncompressed != known_size {
            return Err(invalid(format!(
                "ZIP entry size changed during read: {name}"
            )));
        }
        if exceeds_bomb_ratio(uncompressed, compressed) {
            return Err(invalid(format!(
                "ZIP expansion ratio exceeds limit: {name}"
            )));
        }
        if !needs_zip64_sizes && compressed >= ZIP64_LIMIT {
            return Err(invalid(format!(
                "compressed entry unexpectedly crossed ZIP64 boundary: {name}"
            )));
        }
        let crc_val = crc.finalize();
        let final_local = build_local_header(
            name,
            encoding,
            crc_val,
            compressed,
            uncompressed,
            needs_zip64_sizes,
        );
        self.out.seek(SeekFrom::Start(offset))?;
        self.out.write_all(&final_local)?;
        self.out.seek(SeekFrom::Start(data_end))?;

        if append_central_header(
            &mut self.central,
            CentralHeaderMeta {
                name,
                mode,
                encoding,
                crc: crc_val,
                compressed,
                uncompressed,
                offset,
            },
        ) {
            self.any_zip64 = true;
        }
        self.count += 1;
        self.previous = name.to_owned();
        Ok(format!("{:x}", sha.finalize()))
    }

    /// Streams an already-verified entry directly from an existing [`AgtReader`] without re-compressing.
    #[cfg(feature = "cli")]
    pub(crate) fn copy_verified_entry<R: Read + Seek>(
        &mut self,
        name: &str,
        reader: &mut AgtReader<R>,
    ) -> Result<(), ArchiveError> {
        self.validate_next_name(name)?;
        let entry = reader
            .entries()
            .get(name)
            .cloned()
            .ok_or_else(|| invalid(format!("ZIP entry missing: {name}")))?;
        if entry.method != method(name) || exceeds_bomb_ratio(entry.size, entry.compressed) {
            return Err(invalid(format!("invalid ZIP entry or size: {name}")));
        }
        let offset = self.out.stream_position()?;
        let needs_zip64_sizes = entry.size >= ZIP64_LIMIT || entry.compressed >= ZIP64_LIMIT;
        let local = build_local_header(
            name,
            entry.method,
            entry.crc,
            entry.compressed,
            entry.size,
            needs_zip64_sizes,
        );
        self.out.write_all(&local)?;
        reader.copy_raw_payload(name, &mut self.out)?;

        if append_central_header(
            &mut self.central,
            CentralHeaderMeta {
                name,
                mode: entry.mode,
                encoding: entry.method,
                crc: entry.crc,
                compressed: entry.compressed,
                uncompressed: entry.size,
                offset,
            },
        ) {
            self.any_zip64 = true;
        }
        self.count += 1;
        self.previous = name.to_owned();
        Ok(())
    }

    /// Writes the central directory and EOCD (plus ZIP64 EOCD/Locator when required).
    pub fn finish(mut self) -> Result<(W, u64), ArchiveError> {
        if !(1..=MAX_ENTRIES).contains(&self.count) {
            return Err(invalid("ZIP entry count out of range"));
        }
        let cd_offset = self.out.stream_position()?;
        let cd_size = self.central.len() as u64;
        self.out.write_all(&self.central)?;

        let need_zip64_eocd = self.any_zip64 || cd_offset >= ZIP64_LIMIT || cd_size >= ZIP64_LIMIT;
        let mut trailer = Vec::with_capacity(if need_zip64_eocd { 98 } else { 22 });
        if need_zip64_eocd {
            let zip64_eocd_offset = cd_offset
                .checked_add(cd_size)
                .ok_or_else(|| invalid("ZIP64 offset overflow"))?;
            put32(&mut trailer, ZIP64_END);
            put64(&mut trailer, 44);
            put16(&mut trailer, UNIX_ZIP64);
            put16(&mut trailer, VERSION_45);
            put32(&mut trailer, 0);
            put32(&mut trailer, 0);
            put64(&mut trailer, self.count as u64);
            put64(&mut trailer, self.count as u64);
            put64(&mut trailer, cd_size);
            put64(&mut trailer, cd_offset);

            put32(&mut trailer, ZIP64_LOCATOR);
            put32(&mut trailer, 0);
            put64(&mut trailer, zip64_eocd_offset);
            put32(&mut trailer, 1);
        }

        put32(&mut trailer, END);
        put32(&mut trailer, 0);
        put16(&mut trailer, self.count as u16);
        put16(&mut trailer, self.count as u16);
        put32(&mut trailer, cd_size.min(ZIP64_LIMIT) as u32);
        put32(&mut trailer, cd_offset.min(ZIP64_LIMIT) as u32);
        put16(&mut trailer, 0);
        self.out.write_all(&trailer)?;
        let total_len = self.out.stream_position()?;
        Ok((self.out, total_len))
    }
}

/// Writes a deterministic `agt/1` ZIP archive into memory and self-validates the result.
pub fn write<'a>(
    files: impl IntoIterator<Item = (&'a str, Mode, &'a [u8])>,
) -> Result<Vec<u8>, ArchiveError> {
    let mut files: Vec<_> = files.into_iter().take(MAX_ENTRIES + 1).collect();
    if !(1..=MAX_ENTRIES).contains(&files.len()) {
        return Err(invalid("ZIP entry count out of range"));
    }
    files.sort_unstable_by(|a, b| ordered(a.0).cmp(&ordered(b.0)));
    let mut writer = AgtWriter::new(Cursor::new(Vec::new()))?;
    for (name, mode, contents) in &files {
        writer.write_bytes(name, *mode, contents)?;
    }
    let (cursor, _) = writer.finish()?;
    let zip = cursor.into_inner();
    AgtReader::open(Cursor::new(&zip))?;
    Ok(zip)
}

#[cfg(test)]
mod tests {
    use super::MAX_ARCHIVE;

    #[test]
    fn max_archive_sentinel_avoids_extreme_comparison_lint() {
        let probe: usize = 64 * 1024 * 1024;
        assert!(probe <= MAX_ARCHIVE);
        let exceeds = probe > MAX_ARCHIVE;
        assert!(!exceeds);
        let sentinel: usize = MAX_ARCHIVE;
        assert!(sentinel < usize::MAX);
    }
}
