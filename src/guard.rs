//! Content validation, source-tree scanning, and deterministic protobuf compilation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};

use prost::Message;
use sha2::{Digest, Sha256};

use crate::{
    PackageError, digest, invalid, parse_toml,
    proto::{
        AgentDescriptorPb, AgentHookDescriptor, AgentKeyValue, AgentKnowledgeIndexEntry,
        AgentMcpDescriptor, AgentMemoryFieldDescriptor, AgentMemorySchemaDescriptor,
        AgentSharedMemoryEntry, AgentToolDescriptor,
    },
    spec::*,
    zip,
};

pub use crate::zip::valid_path;

/// Map of relative package paths to `(Mode, bytes)`.
pub type Files = BTreeMap<String, (Mode, Vec<u8>)>;

/// Returns true if `version` is one of the supported managed Python minor versions.
pub fn python_version(version: &str) -> bool {
    matches!(version, "3.11" | "3.12" | "3.13" | "3.14")
}

/// Validates that `value` is an HTTPS URL without embedded credentials or whitespace.
pub fn validate_https_url(value: &str) -> Result<url::Url, PackageError> {
    let url = url::Url::parse(value).map_err(|_| invalid("invalid HTTPS URL"))?;
    let authority = value
        .strip_prefix("https://")
        .and_then(|tail| tail.split(['/', '?', '#']).next())
        .unwrap_or_default();
    if url.scheme() != "https"
        || url.host_str().is_none()
        || authority.is_empty()
        || authority.contains('@')
        || value.contains(['\\', '?', '#'])
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid("requires an HTTPS URL without credentials"));
    }
    Ok(url)
}

fn extension(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map_or("", |(_, ext)| ext)
}

fn contains_bytes(data: &[u8], pattern: &[u8]) -> bool {
    data.windows(pattern.len()).any(|v| v == pattern)
}

pub(crate) fn public_text(text: &str) -> bool {
    !text.as_bytes().contains(&0)
        && !contains_bytes(text.as_bytes(), b"PRIVATE KEY-----")
        && !contains_bytes(text.as_bytes(), b"OPENSSH PRIVATE KEY")
}

/// Validates a Python script shebang against the strict minor-version policy.
///
/// Scripts may either omit `#!` or declare `#!/usr/bin/env python3.<minor>`
/// matching the package's declared Python minor version. Bare `python` or
/// `python3` shebangs are rejected.
pub fn valid_python_shebang(body: &str, version: Option<&str>) -> bool {
    let line = body
        .split('\n')
        .next()
        .unwrap_or_default()
        .trim_end_matches('\r');
    if !line
        .trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with("#!")
    {
        return true;
    }
    line.strip_prefix("#!/usr/bin/env ")
        .and_then(|command| command.strip_prefix("python"))
        .is_some_and(|declared| python_version(declared) && version.is_none_or(|v| v == declared))
}

fn valid_interpreter_line(path: &str, body: &str) -> bool {
    if extension(path) == "py" {
        return valid_python_shebang(body, None);
    }
    let Some(line) = body.lines().next().and_then(|line| line.strip_prefix("#!")) else {
        return true;
    };
    matches!(
        line.trim(),
        "/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash"
    ) || line
        .trim()
        .strip_prefix("/usr/bin/env ")
        .is_some_and(|cmd| matches!(cmd, "sh" | "bash"))
}

fn is_script(path: &str) -> bool {
    matches!(extension(path), "py" | "sh")
}

fn read_only_data(path: &str, bytes: &[u8], text: bool) -> bool {
    match extension(path) {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        "sqlite" | "sqlite3" | "db" if path.starts_with("knowledge/") => {
            bytes.starts_with(b"SQLite format 3\0")
        }
        "svg" | "md" | "json" | "csv" | "tsv" | "txt" | "yaml" | "yml" | "toml" => text,
        _ => false,
    }
}

/// Returns true if the file path or content is prohibited in an `.agt` archive
/// (prebuilt native binaries, shared libraries, bytecode, or private keys).
pub fn forbidden_payload(path: &str, bytes: &[u8]) -> bool {
    const SUFFIXES: &[&str] = &[
        "so", "dll", "dylib", "exe", "o", "a", "pyc", "key", "pk8", "p8", "p12", "pfx",
    ];
    const MACH_O: [u32; 8] = [
        0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcefaedfe, 0xcffaedfe, 0xbebafeca, 0xcafebabf,
        0xbfbafeca,
    ];
    let ext = extension(path);
    !valid_path(path)
        || SUFFIXES.contains(&ext.to_ascii_lowercase().as_str())
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(b"!<arch>\n")
        || bytes
            .first_chunk::<4>()
            .is_some_and(|magic| MACH_O.contains(&u32::from_be_bytes(*magic)))
        || contains_bytes(bytes, b"PRIVATE KEY-----")
        || contains_bytes(bytes, b"OPENSSH PRIVATE KEY")
}

/// Validates a single payload file's path, permissions, format, and content policy.
pub fn check_file(path: &str, mode: Mode, bytes: &[u8]) -> Result<(), PackageError> {
    if forbidden_payload(path, bytes) {
        return Err(invalid(format!("prohibited Agent file: {path}")));
    }
    let ext = extension(path);
    let body = std::str::from_utf8(bytes)
        .ok()
        .filter(|body| public_text(body));
    let text = body.is_some();
    let read = mode == Mode::Read;
    let script = || is_script(path) && body.is_some_and(|body| valid_interpreter_line(path, body));
    let scripts = || {
        script() || text && read && matches!(ext, "json" | "toml" | "yaml" | "yml" | "txt" | "md")
    };
    let parts: Vec<_> = path.split('/').collect();
    let allowed = match parts.as_slice() {
        [DESCRIPTOR | "LICENSE" | "COMMERCIAL-LICENSE.md" | "README.md"] => read && text,
        ["rules", "AGENT.md"] | ["rules", "conditional", _, ..] => {
            read && text && matches!(ext, "md" | "yaml" | "yml" | "toml" | "json")
        }
        ["skills", id, "SKILL.md" | "references", ..] if identifier(id) => {
            read && text && matches!(ext, "md" | "yaml" | "yml" | "json" | "txt" | "csv" | "tsv")
        }
        ["skills", id, "scripts", _, ..] if identifier(id) => scripts(),
        ["skills", id, "assets", _, ..] if identifier(id) => {
            read && read_only_data(path, bytes, text)
        }
        ["memory", "schema.toml"] | ["memory", "shared", _] => read && text && ext == "toml",
        ["mcp", "mcp.toml"] => read && text,
        ["scripts" | "hooks", _, ..] | ["mcp", "servers", _, ..] => scripts(),
        ["knowledge", "index.toml"] => read && text,
        ["knowledge" | "assets", _, ..] => read && read_only_data(path, bytes, text),
        ["tools", id, _, ..] if identifier(id) => {
            text && (read
                && (matches!(
                    ext,
                    "c" | "h"
                        | "cc"
                        | "cpp"
                        | "hpp"
                        | "rs"
                        | "toml"
                        | "json"
                        | "mk"
                        | "txt"
                        | "md"
                        | "lock"
                ) || matches!(parts.last().copied(), Some("Makefile" | "CMakeLists.txt")))
                || script())
        }
        _ => false,
    };
    if !allowed {
        return Err(invalid(format!(
            "file outside an allowed Agent section or mode: {path}"
        )));
    }
    Ok(())
}

/// Reads a bounded regular file without following symlinks (on Unix).
#[cfg(unix)]
pub fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>, PackageError> {
    use std::os::unix::fs::OpenOptionsExt;

    read_file(
        File::options()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(path)?,
        limit,
    )
}

/// Reads a bounded regular file without following symlinks.
#[cfg(not(unix))]
pub fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>, PackageError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid("not a bounded regular file"));
    }
    read_file(File::open(path)?, limit)
}

fn read_file(file: File, limit: usize) -> Result<Vec<u8>, PackageError> {
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > limit as u64 {
            return Err(invalid("not a bounded regular file with one link"));
        }
    }
    #[cfg(not(unix))]
    {
        if !metadata.is_file() || metadata.len() > limit as u64 {
            return Err(invalid("not a bounded regular file"));
        }
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("file size limit exceeded"));
    }
    Ok(bytes)
}

const ALLOWED_TOP_DIRS: &[&str] = &[
    "rules",
    "hooks",
    "knowledge",
    "memory",
    "skills",
    "mcp",
    "scripts",
    "tools",
    "assets",
];

/// Walks an `.agt` source directory safely, enforcing path, symlink, permission,
/// and content policies.
#[cfg(unix)]
pub fn read_tree(root: &Path) -> Result<Files, PackageError> {
    use std::os::unix::fs::MetadataExt;

    use rustix::fs::{CWD, Dir, FileType, Mode as UnixMode, OFlags, openat};

    fn walk(
        root: &File,
        prefix: &str,
        files: &mut Files,
        remaining: &mut usize,
        count: &mut usize,
    ) -> Result<(), PackageError> {
        for item in Dir::read_from(root).map_err(std::io::Error::from)? {
            let item = item.map_err(std::io::Error::from)?;
            let file_name = item.file_name();
            let name = file_name
                .to_str()
                .map_err(|_| invalid("invalid UTF-8 path in Agent tree"))?;
            if matches!(name, "." | "..") {
                continue;
            }
            let relative = format!("{prefix}{name}");
            *count += 1;
            if !valid_path(&relative) || *count > zip::MAX_ENTRIES * 2 {
                return Err(invalid(format!(
                    "invalid source tree path or entry count: {relative}"
                )));
            }
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
            let kind = item.file_type();
            if !matches!(
                kind,
                FileType::Directory | FileType::RegularFile | FileType::Unknown
            ) {
                return Err(invalid(format!(
                    "Agent tree contains a symlink or special file: {relative}"
                )));
            }
            let flags = if kind == FileType::Directory {
                flags | OFlags::DIRECTORY
            } else {
                flags
            };
            let file = File::from(
                openat(root, file_name, flags, UnixMode::empty()).map_err(std::io::Error::from)?,
            );
            let metadata = file.metadata()?;
            if metadata.is_dir() {
                if !relative
                    .split('/')
                    .next()
                    .is_some_and(|top| ALLOWED_TOP_DIRS.contains(&top))
                {
                    return Err(invalid(format!("unknown Agent directory: {relative}")));
                }
                walk(&file, &format!("{relative}/"), files, remaining, count)?;
                continue;
            }
            if !metadata.is_file() || files.len() >= zip::MAX_ENTRIES - 3 {
                return Err(invalid("Agent tree file type or entry count out of bounds"));
            }
            let mode = match metadata.mode() & 0o7777 {
                0o644 => Mode::Read,
                0o755 => Mode::Execute,
                _ => {
                    return Err(invalid(format!(
                        "invalid source file permissions (expected 0644 or 0755): {relative}"
                    )));
                }
            };
            let bytes = read_file(file, *remaining)?;
            check_file(&relative, mode, &bytes)?;
            *remaining -= bytes.len();
            files.insert(relative, (mode, bytes));
        }
        Ok(())
    }

    let root = File::from(
        openat(
            CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            UnixMode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    let mut files = BTreeMap::new();
    let mut remaining = zip::MAX_CONTENT;
    let mut count = 0;
    walk(&root, "", &mut files, &mut remaining, &mut count)?;
    Ok(files)
}

/// Walks an `.agt` source directory on non-Unix platforms.
#[cfg(not(unix))]
pub fn read_tree(root: &Path) -> Result<Files, PackageError> {
    fn walk(
        dir: &Path,
        prefix: &str,
        files: &mut Files,
        remaining: &mut usize,
        count: &mut usize,
    ) -> Result<(), PackageError> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid("invalid UTF-8 path in Agent tree"))?;
            let relative = format!("{prefix}{name}");
            *count += 1;
            if !valid_path(&relative) || *count > zip::MAX_ENTRIES * 2 {
                return Err(invalid(format!(
                    "invalid source tree path or entry count: {relative}"
                )));
            }
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err(invalid(format!(
                    "Agent tree contains a symlink: {relative}"
                )));
            }
            if meta.is_dir() {
                if !relative
                    .split('/')
                    .next()
                    .is_some_and(|top| ALLOWED_TOP_DIRS.contains(&top))
                {
                    return Err(invalid(format!("unknown Agent directory: {relative}")));
                }
                walk(&path, &format!("{relative}/"), files, remaining, count)?;
                continue;
            }
            if !meta.is_file() || files.len() >= zip::MAX_ENTRIES - 3 {
                return Err(invalid("Agent tree file type or entry count out of bounds"));
            }
            let mode = Mode::Read;
            let bytes = read_file(File::open(&path)?, *remaining)?;
            check_file(&relative, mode, &bytes)?;
            *remaining -= bytes.len();
            files.insert(relative, (mode, bytes));
        }
        Ok(())
    }

    let meta = std::fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid("source path must be a non-symlink directory"));
    }
    let mut files = BTreeMap::new();
    let mut remaining = zip::MAX_CONTENT;
    let mut count = 0;
    walk(root, "", &mut files, &mut remaining, &mut count)?;
    Ok(files)
}

pub(crate) fn entries(files: &Files) -> Vec<ManifestEntry> {
    files
        .iter()
        .map(|(path, (mode, bytes))| ManifestEntry {
            path: path.clone(),
            mode: *mode,
            section: section(path).into(),
            size: bytes.len() as u64,
            sha256: digest(bytes),
        })
        .collect()
}

pub(crate) fn require(
    read: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>, PackageError>,
    path: &str,
) -> Result<Vec<u8>, PackageError> {
    read(path)?.ok_or_else(|| invalid(format!("missing Agent file: {path}")))
}

fn read_toml<T: serde::de::DeserializeOwned>(
    read: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>, PackageError>,
    path: &str,
) -> Result<T, PackageError> {
    parse_toml(&require(read, path)?)
}

fn read_index<T: serde::de::DeserializeOwned>(
    read: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>, PackageError>,
    path: Option<&str>,
) -> Result<Option<T>, PackageError> {
    path.map(|path| read_toml(read, path)).transpose()
}

fn sorted_unique(mut input: Vec<String>) -> Vec<String> {
    input.sort_unstable();
    input.dedup();
    input
}

pub(crate) fn valid_text(s: &str, limit: usize) -> bool {
    !s.is_empty() && s.len() <= limit && s.trim() == s && !s.chars().any(char::is_control)
}

pub(crate) fn dependency(value: &str) -> bool {
    let name = value
        .split(['=', '<', '>', '!', '~', '[', ';'])
        .next()
        .unwrap_or_default();
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-<>=!~[],*; '\"".contains(&b))
}

pub(crate) fn valid_shared_memory(entry: &SharedMemoryEntry) -> bool {
    entry.sanitized
        && identifier(&entry.id)
        && !entry.content.trim().is_empty()
        && public_text(&entry.content)
}

struct ValidatedBundle {
    descriptor: AgentDescriptor,
    python_minor: String,
    python_dependencies: Vec<String>,
    knowledge: Option<KnowledgeIndex>,
    memory_schema: Option<MemorySchema>,
    shared_memories: Vec<SharedMemoryEntry>,
    mcp: Option<McpConfig>,
    tools: BTreeMap<String, ToolSourceSpec>,
}

fn validate_configs(
    paths: &BTreeSet<&str>,
    read: &mut impl FnMut(&str) -> Result<Option<Vec<u8>>, PackageError>,
) -> Result<ValidatedBundle, PackageError> {
    let desc: AgentDescriptor = read_toml(read, DESCRIPTOR)?;
    let exists = |path: &str| paths.contains(path);
    let valid_list =
        |terms: &[String]| terms.len() <= 48 && terms.iter().all(|s| valid_text(s, 120));
    let skill_ids: BTreeSet<_> = desc.skills.iter().map(String::as_str).collect();
    if desc.schema_version != "aegyce-agent/1"
        || desc.agent_id.as_deref().is_some_and(|id| !agent_id(id))
        || desc
            .version
            .as_deref()
            .is_some_and(|v| parse_version(v).is_err())
        || desc.source.as_ref().is_some_and(|s| s.id().is_err())
        || !valid_text(&desc.display_name, 120)
        || !valid_text(&desc.summary, 512)
        || !desc.icon.starts_with("assets/")
        || !exists(&desc.icon)
        || !matches!(extension(&desc.icon), "svg" | "png" | "webp")
        || desc.rules.entry != "rules/AGENT.md"
        || !exists(&desc.rules.entry)
        || !exists("README.md")
        || !exists("LICENSE")
        || [
            &desc.routing.domains,
            &desc.routing.intents,
            &desc.routing.keywords,
            &desc.routing.scope,
            &desc.routing.excludes,
        ]
        .iter()
        .any(|terms| !valid_list(terms))
        || desc.kind == AgentKind::Domain && desc.skills.is_empty()
        || desc.skills.len() != skill_ids.len()
        || desc.skills.len() > 32
        || desc
            .skills
            .iter()
            .any(|id| !identifier(id) || !exists(&format!("skills/{id}/SKILL.md")))
        || paths
            .iter()
            .filter_map(|p| p.strip_prefix("skills/"))
            .any(|p| {
                p.split_once('/')
                    .is_none_or(|(id, _)| !skill_ids.contains(id))
            })
        || desc
            .permissions
            .capabilities
            .iter()
            .any(|cap| !valid_text(cap, 120))
    {
        return Err(invalid(
            "invalid Agent descriptor or missing required files",
        ));
    }
    for conditional in &desc.rules.conditional {
        if !conditional.path.starts_with("rules/conditional/")
            || !exists(&conditional.path)
            || [
                &conditional.stage,
                &conditional.intent,
                &conditional.skill,
                &conditional.path_glob,
            ]
            .iter()
            .all(|v| v.is_none())
            || [&conditional.stage, &conditional.intent, &conditional.skill]
                .iter()
                .any(|v| v.as_ref().is_some_and(|s| !valid_text(s, 120)))
            || conditional
                .skill
                .as_deref()
                .is_some_and(|id| !skill_ids.contains(id))
            || conditional
                .path_glob
                .as_ref()
                .is_some_and(|p| p.len() > 255 || !valid_path(&p.replace(['*', '?'], "x")))
        {
            return Err(invalid("invalid conditional rule"));
        }
    }
    let python_minor = desc
        .runtime
        .python
        .as_ref()
        .map_or(DEFAULT_PYTHON_MINOR, |python| python.version.as_str())
        .to_owned();
    if !python_version(&python_minor) {
        return Err(invalid("invalid Python minor version"));
    }
    for hook in &desc.hooks {
        if let Some(id) = &hook.id
            && !valid_text(id, 96)
        {
            return Err(invalid("invalid hook id"));
        }
        check_script(
            &hook.script,
            "hooks/",
            hook.interpreter.as_deref(),
            Some(&python_minor),
            paths,
        )?;
    }
    for (section, declared, index) in [
        ("knowledge/", &desc.knowledge, KNOWLEDGE_INDEX),
        ("memory/", &desc.memory, MEMORY_SCHEMA),
        ("mcp/", &desc.mcp, MCP_CONFIG),
    ] {
        if declared
            .as_deref()
            .is_some_and(|p| p != index || !exists(p))
            || (declared.is_none() && paths.iter().any(|p| p.starts_with(section)))
        {
            return Err(invalid(format!("missing or invalid index for {section}")));
        }
    }
    let knowledge: Option<KnowledgeIndex> = read_index(read, desc.knowledge.as_deref())?;
    if let Some(knowledge) = &knowledge {
        let mut seen = BTreeSet::new();
        if knowledge.entries.iter().any(|item| {
            !identifier(&item.id)
                || !seen.insert(&item.id)
                || Some(&item.path) == desc.knowledge.as_ref()
                || !item.path.starts_with("knowledge/")
                || !exists(&item.path)
                || item.title.as_deref().is_some_and(|t| !valid_text(t, 200))
                || item.tags.iter().any(|tag| !valid_text(tag, 64))
        }) {
            return Err(invalid("invalid knowledge index"));
        }
    }
    let mut shared_memories = Vec::new();
    let memory_schema: Option<MemorySchema> = read_index(read, desc.memory.as_deref())?;
    if let Some(schema) = &memory_schema {
        if schema.schema_version != "aegyce-memory/1" {
            return Err(invalid("invalid memory schema"));
        }
        let mut field_names = BTreeSet::new();
        for field in &schema.fields {
            if !valid_text(&field.name, 96)
                || !valid_text(&field.field_type, 64)
                || !field_names.insert(field.name.as_str())
                || field
                    .description
                    .as_deref()
                    .is_some_and(|d| !valid_text(d, 256))
            {
                return Err(invalid("invalid memory schema field"));
            }
        }
        for path in paths.iter().filter(|p| p.starts_with("memory/shared/")) {
            let item: SharedMemoryEntry = read_toml(read, path)?;
            if !schema.shared
                || !valid_shared_memory(&item)
                || !valid_text(&item.category, 64)
                || item.tags.iter().any(|tag| !valid_text(tag, 64))
                || *path != format!("memory/shared/{}.toml", item.id)
            {
                return Err(invalid("invalid or unsanitized shared memory"));
            }
            shared_memories.push(item);
        }
    }
    let mcp: Option<McpConfig> = read_index(read, desc.mcp.as_deref())?;
    if let Some(mcp) = &mcp {
        for (id, server) in &mcp.servers {
            if !identifier(id)
                || !valid_text(&server.transport, 32)
                || server.args.iter().any(|arg| !public_text(arg))
                || server.env_refs.iter().any(|var| !valid_env_ref(var))
                || server
                    .env
                    .iter()
                    .any(|(k, v)| !valid_env_ref(k) || !public_text(v))
            {
                return Err(invalid("invalid MCP server declaration"));
            }
            if let Some(script) = &server.script {
                if extension(script) != "py" {
                    return Err(invalid("MCP server script must be Python"));
                }
                check_script(
                    script,
                    "mcp/servers/",
                    server.command.as_deref(),
                    Some(&python_minor),
                    paths,
                )?;
            } else if server.command.is_none() && server.url.is_none() {
                return Err(invalid("MCP server requires script, command, or url"));
            }
            if let Some(url) = &server.url {
                validate_https_url(url)?;
            }
        }
    }
    let mut python_dependencies = Vec::new();
    if let Some(python) = &desc.runtime.python {
        if python.packages.iter().any(|value| !dependency(value)) {
            return Err(invalid("invalid Python package specifier"));
        }
        python_dependencies.extend(python.packages.iter().cloned());
        for path in &python.requirements {
            if !path.starts_with("scripts/") || extension(path) != "txt" || !exists(path) {
                return Err(invalid("invalid Python requirements file"));
            }
            let bytes = require(read, path)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| invalid("requirements encoding"))?;
            for line in text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
            {
                if !dependency(line) {
                    return Err(invalid("invalid Python requirement"));
                }
                python_dependencies.push(line.to_owned());
            }
        }
        for mirror in python.index_url.iter().chain(&python.extra_index_urls) {
            validate_https_url(mirror)?;
        }
    }
    for path in paths.iter().filter(|p| extension(p) == "py") {
        let bytes = require(read, path)?;
        let body = std::str::from_utf8(&bytes).map_err(|_| invalid("Python script encoding"))?;
        if !valid_python_shebang(body, Some(&python_minor)) {
            return Err(invalid(format!(
                "Python shebang must omit #! or use #!/usr/bin/env python{python_minor}: {path}"
            )));
        }
    }
    if desc.runtime.required_binaries.iter().any(|id| {
        !valid_path(id)
            || id.contains('/')
            || ["python", "pip", "pypy", "conda", "pyenv", "virtualenv"]
                .iter()
                .any(|name| id.to_ascii_lowercase().starts_with(name))
    }) {
        return Err(invalid("invalid required binary name"));
    }
    let tool_ids: BTreeSet<_> = paths
        .iter()
        .filter_map(|p| p.strip_prefix("tools/"))
        .filter_map(|p| p.split_once('/').map(|(id, _)| id))
        .collect();
    let mut tools = BTreeMap::new();
    for tool in tool_ids {
        let prefix = format!("tools/{tool}/");
        let recipe: ToolSourceSpec = read_toml(read, &format!("{prefix}tool.toml"))?;
        if recipe.name.as_deref().is_some_and(|n| !valid_text(n, 120))
            || recipe.permissions.iter().any(|perm| !valid_text(perm, 120))
            || recipe.sources.is_empty()
            || recipe.sources.iter().any(|src| {
                !valid_path(src)
                    || !exists(&format!("{prefix}{src}"))
                    || !match recipe.builder {
                        ToolBuilder::Cc => matches!(extension(src), "c" | "cc" | "cpp"),
                        ToolBuilder::Cargo => extension(src) == "rs",
                        ToolBuilder::Python => extension(src) == "py",
                    }
            })
            || recipe.builder == ToolBuilder::Cargo
                && (!exists(&format!("{prefix}Cargo.toml"))
                    || !exists(&format!("{prefix}Cargo.lock")))
        {
            return Err(invalid("invalid tool recipe"));
        }
        tools.insert(tool.to_owned(), recipe);
    }
    Ok(ValidatedBundle {
        descriptor: desc,
        python_minor,
        python_dependencies: sorted_unique(python_dependencies),
        knowledge,
        memory_schema,
        shared_memories,
        mcp,
        tools,
    })
}

pub(crate) fn compile_descriptor_pb_with(
    source: &Source,
    version_str: &str,
    paths: &BTreeSet<&str>,
    mut read: impl FnMut(&str) -> Result<Option<Vec<u8>>, PackageError>,
) -> Result<Vec<u8>, PackageError> {
    source.id()?;
    parse_version(version_str)?;
    let bundle = validate_configs(paths, &mut read)?;
    if bundle
        .descriptor
        .source
        .as_ref()
        .is_some_and(|declared| declared != source)
    {
        return Err(invalid("agent.toml source differs from manifest source"));
    }

    let mut toml_hasher = Sha256::new();
    for path in paths.iter().filter(|p| p.ends_with(".toml")) {
        let bytes = require(&mut read, path)?;
        toml_hasher.update(format!("{path}\0{}\0", bytes.len()));
        toml_hasher.update(&bytes);
        toml_hasher.update(b"\0");
    }
    let toml_sources_sha256 = format!("{:x}", toml_hasher.finalize());

    let desc = bundle.descriptor;
    let resolved_agent_id = desc.agent_id.unwrap_or_else(|| source.name.clone());

    let mut tools = Vec::with_capacity(bundle.tools.len());
    for (tool_id, spec) in bundle.tools {
        let input_schema_json = match spec.input_schema {
            Some(schema) => serde_json::to_vec(&schema).map_err(|e| invalid(e.to_string()))?,
            None => Vec::new(),
        };
        let runtime = spec.runtime.unwrap_or_else(|| match spec.builder {
            ToolBuilder::Cc => "cc".into(),
            ToolBuilder::Cargo => "cargo".into(),
            ToolBuilder::Python => format!("python{}", bundle.python_minor),
        });
        let entrypoint = spec
            .entrypoint
            .unwrap_or_else(|| format!("tools/{tool_id}/{}", spec.sources[0]));
        tools.push(AgentToolDescriptor {
            tool_id: tool_id.clone(),
            name: spec.name.unwrap_or(tool_id),
            description: spec.description,
            entrypoint,
            runtime,
            permissions: sorted_unique(spec.permissions),
            input_schema_json,
        });
    }

    let mut mcp_servers = Vec::new();
    if let Some(mcp) = bundle.mcp {
        for (server_id, server) in mcp.servers {
            let env = server
                .env
                .into_iter()
                .map(|(key, value)| AgentKeyValue { key, value })
                .collect();
            mcp_servers.push(AgentMcpDescriptor {
                server_id,
                transport: server.transport,
                command: server.command,
                args: server.args,
                url: server.url,
                env,
            });
        }
    }

    let mut hooks: Vec<AgentHookDescriptor> = desc
        .hooks
        .into_iter()
        .map(|hook| AgentHookDescriptor {
            hook_id: hook
                .id
                .unwrap_or_else(|| format!("{}:{}", hook.phase.as_str(), hook.script)),
            event: hook.phase.as_str().to_owned(),
            handler: hook.script,
        })
        .collect();
    hooks.sort_by(|a, b| {
        a.hook_id
            .cmp(&b.hook_id)
            .then_with(|| a.event.cmp(&b.event))
            .then_with(|| a.handler.cmp(&b.handler))
    });

    let mut knowledge_entries = Vec::new();
    if let Some(knowledge) = bundle.knowledge {
        for entry in knowledge.entries {
            knowledge_entries.push(AgentKnowledgeIndexEntry {
                entry_id: entry.id,
                path: entry.path,
                title: entry.title.unwrap_or(entry.summary),
                tags: sorted_unique(entry.tags),
            });
        }
    }
    knowledge_entries.sort_by(|a, b| {
        a.entry_id
            .cmp(&b.entry_id)
            .then_with(|| a.path.cmp(&b.path))
    });

    let memory_schema = bundle.memory_schema.map(|schema| {
        let mut fields: Vec<AgentMemoryFieldDescriptor> = schema
            .fields
            .into_iter()
            .map(|field| AgentMemoryFieldDescriptor {
                name: field.name,
                field_type: field.field_type,
                is_required: field.is_required,
                description: field.description,
            })
            .collect();
        fields.sort_by(|a, b| a.name.cmp(&b.name));
        AgentMemorySchemaDescriptor {
            schema_version: 1,
            fields,
        }
    });

    let mut shared_memories: Vec<AgentSharedMemoryEntry> = bundle
        .shared_memories
        .into_iter()
        .map(|entry| AgentSharedMemoryEntry {
            memory_id: entry.id,
            category: entry.category,
            content: entry.content,
            tags: sorted_unique(entry.tags),
        })
        .collect();
    shared_memories.sort_by(|a, b| a.memory_id.cmp(&b.memory_id));

    let pb = AgentDescriptorPb {
        schema_version: 1,
        agent_id: resolved_agent_id,
        name: desc.display_name,
        kind: desc.kind.as_str().to_owned(),
        agent_version: version_str.to_owned(),
        summary: desc.summary,
        source_namespace: source.namespace.clone(),
        source_name: source.name.clone(),
        python_minor: bundle.python_minor,
        python_dependencies: bundle.python_dependencies,
        pypi_index_url: desc.runtime.python.and_then(|p| p.index_url),
        routing_domains: desc.routing.domains,
        routing_scope: desc.routing.scope,
        routing_excludes: desc.routing.excludes,
        permissions: sorted_unique(desc.permissions.capabilities),
        tools,
        mcp_servers,
        hooks,
        knowledge_entries,
        memory_schema,
        shared_memories,
        toml_sources_sha256,
    };
    Ok(pb.encode_to_vec())
}

/// Validates and deterministically compiles `META-INF/descriptor.pb` from a payload tree.
pub fn compile_descriptor_pb(
    source: &Source,
    version_str: &str,
    files: &Files,
) -> Result<Vec<u8>, PackageError> {
    let paths = files.keys().map(String::as_str).collect();
    compile_descriptor_pb_with(source, version_str, &paths, |path| {
        Ok(files.get(path).map(|(_, bytes)| bytes.clone()))
    })
}

/// Validates whether an MCP server may declare or reference `value` as an environment variable.
pub fn valid_env_ref(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(|c: char| c.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !value.starts_with("AEGYCE_")
        && !value.starts_with("PYTHON")
        && !value.starts_with("LD_")
        && !matches!(
            value,
            "PATH" | "HOME" | "ENV" | "BASH_ENV" | "SHELLOPTS" | "IFS" | "GCONV_PATH"
        )
}

fn check_script(
    path: &str,
    prefix: &str,
    interpreter: Option<&str>,
    version: Option<&str>,
    paths: &BTreeSet<&str>,
) -> Result<(), PackageError> {
    let python_script = extension(path) == "py";
    let valid_command = interpreter.is_none_or(|cmd| {
        if python_script {
            matches!(cmd, "python" | "${AEGYCE_AGENT_PYTHON}")
                || version.is_some_and(|v| cmd.strip_prefix("python") == Some(v))
        } else {
            cmd == "sh"
        }
    });
    if !path.starts_with(prefix) || !paths.contains(path) || !is_script(path) || !valid_command {
        return Err(invalid(format!(
            "invalid packaged script or interpreter: {path}"
        )));
    }
    Ok(())
}
