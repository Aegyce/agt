//! Deterministic ZIP 2.0 subset used by the `agt/1` package format.
//!
//! Indexing reads ZIP headers and entry names only; payloads are read lazily
//! with strict size, expansion-ratio, path, and CRC-32 validation.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
};

use flate2::{Compression, Decompress, FlushDecompress, Status, write::DeflateEncoder};
use serde::{Deserialize, Serialize};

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

/// Maximum compressed `.agt` archive size (32 MiB).
pub const MAX_ARCHIVE: usize = 32 * 1024 * 1024;
/// Maximum total uncompressed content size (128 MiB).
pub const MAX_CONTENT: usize = 128 * 1024 * 1024;
/// Maximum number of entries in an `.agt` archive.
pub const MAX_ENTRIES: usize = 2048;

const MAX_RATIO: u64 = 100;
const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const UNIX: u16 = (3 << 8) | 20;
const UTF8: u16 = 1 << 11;
const DOS_DATE: u16 = 0x21;

/// Indexed ZIP entry metadata.
#[derive(Clone, Debug)]
pub struct Entry {
    pub mode: Mode,
    pub size: u64,
    pub method: u16,
    crc: u32,
    compressed: u64,
    offset: u64,
}

/// Strict reader for deterministic `agt/1` ZIP archives.
#[derive(Clone, Debug)]
pub struct AgtReader<R> {
    input: R,
    entries: BTreeMap<String, Entry>,
}

fn u16_at(bytes: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([bytes[i], bytes[i + 1]])
}

fn u32_at(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
}

fn read_exact_array<const N: usize>(input: &mut impl Read) -> Result<[u8; N], ArchiveError> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn method(path: &str) -> u16 {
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

fn ordered(name: &str) -> (bool, &str) {
    (name.starts_with("META-INF/"), name)
}

impl<R: Read + Seek> AgtReader<R> {
    /// Opens and indexes a deterministic `agt/1` ZIP archive.
    pub fn open(mut input: R) -> Result<Self, ArchiveError> {
        let len = input.seek(SeekFrom::End(0))?;
        if !(22..=MAX_ARCHIVE as u64).contains(&len) {
            return Err(invalid("ZIP size exceeds bounds"));
        }
        input.seek(SeekFrom::End(-22))?;
        let end = read_exact_array::<22>(&mut input)?;
        let count = u16_at(&end, 10) as usize;
        let central = u64::from(u32_at(&end, 16));
        if u32_at(&end, 0) != END
            || u32_at(&end, 4) != 0
            || usize::from(u16_at(&end, 8)) != count
            || !(1..=MAX_ENTRIES).contains(&count)
            || u16_at(&end, 20) != 0
            || central + u64::from(u32_at(&end, 12)) != len - 22
        {
            return Err(invalid("invalid ZIP end-of-central-directory record"));
        }
        input.seek(SeekFrom::Start(central))?;
        let mut entries = BTreeMap::new();
        let mut total = 0u64;
        let mut next_local = 0u64;
        let mut previous = String::new();
        let mut dirs = BTreeSet::new();
        for _ in 0..count {
            let head = read_exact_array::<46>(&mut input)?;
            let name_len = usize::from(u16_at(&head, 28));
            let offset = u64::from(u32_at(&head, 42));
            let mode = match u32_at(&head, 38) {
                0x81a4_0000 => Mode::Read,
                0x81ed_0000 => Mode::Execute,
                _ => return Err(invalid("invalid ZIP file type or permissions")),
            };
            if u32_at(&head, 0) != CENTRAL
                || u16_at(&head, 4) != UNIX
                || u16_at(&head, 6) != 20
                || u16_at(&head, 8) != UTF8
                || u16_at(&head, 12) != 0
                || u16_at(&head, 14) != DOS_DATE
                || head[30..38] != [0; 8]
                || offset != next_local
                || !(1..=255).contains(&name_len)
            {
                return Err(invalid("non-canonical ZIP central directory header"));
            }
            let mut name = vec![0; name_len];
            input.read_exact(&mut name)?;
            let name =
                String::from_utf8(name).map_err(|_| invalid("invalid ZIP UTF-8 filename"))?;
            let size = u64::from(u32_at(&head, 24));
            let compressed = u64::from(u32_at(&head, 20));
            let encoding = u16_at(&head, 10);
            let data = offset + 30 + name_len as u64;
            next_local = data + compressed;
            total += size;
            if !valid_path(&name)
                || ordered(&name) <= ordered(&previous)
                || encoding != method(&name)
                || (encoding == 0 && size != compressed)
                || size > compressed.saturating_mul(MAX_RATIO)
                || total > MAX_CONTENT as u64
                || next_local > central
                || input.stream_position()? > len - 22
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
            if u32_at(&local, 0) != LOCAL
                || local[4..28] != head[6..30]
                || u16_at(&local, 28) != 0
                || local_name != name.as_bytes()
            {
                return Err(invalid("ZIP local header differs from central index"));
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
        if next_local != central || input.stream_position()? != len - 22 {
            return Err(invalid("ZIP archive contains unindexed trailing data"));
        }
        Ok(Self { input, entries })
    }

    /// Returns the map of indexed archive entries.
    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        &self.entries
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
        let mut chunk = [0; 16 * 1024];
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
}

fn put16(bytes: &mut Vec<u8>, n: u16) {
    bytes.extend(n.to_le_bytes());
}

fn put32(bytes: &mut Vec<u8>, n: u32) {
    bytes.extend(n.to_le_bytes());
}

/// Writes a deterministic `agt/1` ZIP archive and self-validates the result.
pub fn write<'a>(
    files: impl IntoIterator<Item = (&'a str, Mode, &'a [u8])>,
) -> Result<Vec<u8>, ArchiveError> {
    let mut files: Vec<_> = files.into_iter().take(MAX_ENTRIES + 1).collect();
    if !(1..=MAX_ENTRIES).contains(&files.len()) {
        return Err(invalid("ZIP entry count out of range"));
    }
    files.sort_unstable_by(|a, b| ordered(a.0).cmp(&ordered(b.0)));
    let mut zip = Vec::new();
    let mut central = Vec::new();
    let mut total = 0usize;
    for (name, mode, contents) in &files {
        if !valid_path(name) {
            return Err(invalid(format!("invalid ZIP path: {name}")));
        }
        total = total.saturating_add(contents.len());
        if total > MAX_CONTENT {
            return Err(invalid("ZIP content size limit exceeded"));
        }
        let encoding = method(name);
        let deflated;
        let data = if encoding == 8 {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(6));
            encoder.write_all(contents)?;
            deflated = encoder.finish()?;
            deflated.as_slice()
        } else {
            contents
        };
        if contents.len() as u64 > (data.len() as u64).saturating_mul(MAX_RATIO) {
            return Err(invalid(format!(
                "ZIP expansion ratio exceeds limit: {name}"
            )));
        }
        let offset = zip.len() as u32;
        let mut header = Vec::with_capacity(26);
        for n in [20, UTF8, encoding, 0, DOS_DATE] {
            put16(&mut header, n);
        }
        put32(&mut header, crc32fast::hash(contents));
        put32(&mut header, data.len() as u32);
        put32(&mut header, contents.len() as u32);
        put16(&mut header, name.len() as u16);

        put32(&mut zip, LOCAL);
        zip.extend(&header);
        put16(&mut zip, 0);
        zip.extend(name.as_bytes());
        zip.extend(data);

        put32(&mut central, CENTRAL);
        put16(&mut central, UNIX);
        central.extend(header);
        central.extend([0; 8]);
        put32(&mut central, (0o100000 | mode.bits()) << 16);
        put32(&mut central, offset);
        central.extend(name.as_bytes());
        if zip.len() + central.len() + 22 > MAX_ARCHIVE {
            return Err(invalid("ZIP archive size limit exceeded"));
        }
    }
    let offset = zip.len() as u32;
    let size = central.len() as u32;
    zip.extend(central);
    put32(&mut zip, END);
    put32(&mut zip, 0);
    put16(&mut zip, files.len() as u16);
    put16(&mut zip, files.len() as u16);
    put32(&mut zip, size);
    put32(&mut zip, offset);
    put16(&mut zip, 0);
    AgtReader::open(io::Cursor::new(&zip))?;
    Ok(zip)
}
