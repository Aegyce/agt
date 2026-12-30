//! Standalone `agt` CLI for creating, packing, signing, verifying, inspecting,
//! unpacking, searching, and installing Aegyce `.agt` agent packages.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use agt::{
    AGT_VERSION,
    archive::{Archive, InspectedArchive, VerifiedArchiveFile},
    crypto::{
        TrustStore, TrustVerification, sign_archive_file, verify_and_unpack_file,
        verify_archive_file,
    },
    format_byte_size,
    guard::bounded_read,
    init::{InitOptions, scaffold_package},
    install::{
        InstallOptions, InstallOutcome, InstallReport, InstallTarget, ListReport, RemoveReport,
        SearchReport, install_agent, list_agents, remove_agent, search_repositories,
    },
    repo::{
        AddRepoOptions, ConfigPaths, RepoListReport, RepoMutationReport, add_repo, list_repos,
        remove_repo, set_repo_enabled,
    },
    spec::AgentKind,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "agt",
    version = AGT_VERSION,
    about = "Standalone CLI for creating, packing, signing, verifying, inspecting, unpacking, searching, and installing Aegyce .agt agent packages"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KindArg {
    General,
    Collaboration,
    Domain,
}

impl From<KindArg> for AgentKind {
    fn from(value: KindArg) -> Self {
        match value {
            KindArg::General => Self::General,
            KindArg::Collaboration => Self::Collaboration,
            KindArg::Domain => Self::Domain,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum TargetArg {
    #[default]
    Auto,
    Aegyce,
    Local,
}

impl From<TargetArg> for InstallTarget {
    fn from(value: TargetArg) -> Self {
        match value {
            TargetArg::Auto => Self::Auto,
            TargetArg::Aegyce => Self::Aegyce,
            TargetArg::Local => Self::Local,
        }
    }
}

#[derive(Subcommand)]
enum RepoCommand {
    /// List all configured repositories ordered by priority.
    List {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Add a repository configuration to repos.d/<id>.toml.
    Add {
        /// Repository identifier ([a-z0-9][a-z0-9._-]{0,63}).
        id: String,
        /// Primary catalog HTTPS URL or local catalog.json path.
        url: String,
        /// Human-readable repository display name (defaults to <id>).
        #[arg(long)]
        name: Option<String>,
        /// Repository priority (lower numbers take precedence; default 100).
        #[arg(long)]
        priority: Option<u32>,
        /// Optional per-repository trust directory (publishers.pem, revocations.pem, policy.json).
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        /// Optional fallback catalog HTTPS URL or local path (repeatable).
        #[arg(long = "fallback-url")]
        fallback_urls: Vec<String>,
        /// Write into system /etc/agt/repos.d instead of user config.
        #[arg(long)]
        system: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove a repository definition from repos.d.
    Remove {
        /// Repository identifier to remove.
        id: String,
        /// Remove from system /etc/agt/repos.d instead of user config.
        #[arg(long)]
        system: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Enable a configured repository.
    Enable {
        /// Repository identifier to enable.
        id: String,
        /// Modify system /etc/agt/repos.d instead of user config.
        #[arg(long)]
        system: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable a configured repository (user scope cleanly overrides system repos).
    Disable {
        /// Repository identifier to disable.
        id: String,
        /// Modify system /etc/agt/repos.d instead of user config.
        #[arg(long)]
        system: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Manage DNF-style repository configurations (/etc/agt/repos.d and ~/.config/agt/repos.d).
    Repo {
        #[command(subcommand)]
        action: RepoCommand,
    },
    /// Install an agent from configured repositories or a local .agt archive.
    Install {
        /// Agent identifier (<agent_id>, <agent_id>@<X.Y>) or path to a local .agt file.
        spec: String,
        /// Marketplace catalog HTTPS URL or local catalog.json file path (overrides configured repos).
        #[arg(long)]
        catalog: Option<String>,
        /// Query only the named configured repository ID.
        #[arg(long)]
        repo: Option<String>,
        /// Explicit publisher trust directory (publishers.pem, revocations.pem, policy.json).
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        /// Installation target: auto (detect Aegyce runtime), aegyce, or local (defaults to config default_target).
        #[arg(long, value_enum)]
        target: Option<TargetArg>,
        /// Local managed directory override (defaults to ~/.local/share/agt).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Allow trial-installing unsigned or uncertified local .agt archives (Aegyce OS requires local admin confirmation; never allowed for remote repos).
        #[arg(long)]
        allow_unsigned: bool,
        /// Verify and resolve installation plan without modifying disk or invoking runtime.
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Search agents across enabled repositories or an explicit catalog.
    Search {
        /// Optional query tokens (free text, kind:<kind>, or @<namespace>).
        query: Vec<String>,
        /// Marketplace catalog HTTPS URL or local catalog.json file path (overrides configured repos).
        #[arg(long)]
        catalog: Option<String>,
        /// Query only the named configured repository ID.
        #[arg(long)]
        repo: Option<String>,
        /// Filter by agent kind.
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List installed agents (delegates to Aegyce runtime when active, else local registry).
    List {
        /// Listing target: auto (detect Aegyce runtime), aegyce, or local (defaults to config default_target).
        #[arg(long, value_enum)]
        target: Option<TargetArg>,
        /// Local managed directory override (defaults to ~/.local/share/agt).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove a locally installed agent from the standalone managed directory.
    Remove {
        /// Agent identifier slug to remove.
        agent_id: String,
        /// Removal target: auto (detect Aegyce runtime), aegyce, or local (defaults to config default_target).
        #[arg(long, value_enum)]
        target: Option<TargetArg>,
        /// Local managed directory override (defaults to ~/.local/share/agt).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a clean, spec-compliant .agt agent source directory.
    Init {
        /// Target directory to initialize (created if absent; must be empty).
        dir: PathBuf,
        /// Lowercase kebab-case package name / agent slug.
        #[arg(long)]
        name: String,
        /// Lowercase kebab-case publisher namespace.
        #[arg(long)]
        namespace: String,
        /// Human-readable display name (defaults to title-cased --name).
        #[arg(long)]
        display_name: Option<String>,
        /// Agent kind classification.
        #[arg(long, value_enum, default_value_t = KindArg::Domain)]
        kind: KindArg,
        /// Managed Python minor version (3.11, 3.12, 3.13, or 3.14).
        #[arg(long, default_value = "3.12")]
        python: String,
    },
    /// Validate an Agent source directory and pack it into a deterministic .agt archive.
    Pack {
        /// Source directory containing agent.toml and package sections.
        source_dir: PathBuf,
        /// Output path for the packed .agt file.
        #[arg(long)]
        output: PathBuf,
        /// Optional two-part X.Y version override (defaults to agent.toml version).
        #[arg(long)]
        version: Option<String>,
    },
    /// Sign an existing .agt archive with a detached RFC 5652 CMS Ed25519 signature.
    Sign {
        /// Input .agt archive path.
        input: PathBuf,
        /// Publisher end-entity X.509 certificate (PEM or DER).
        #[arg(long)]
        cert: PathBuf,
        /// Publisher Ed25519 PKCS#8 private key (PEM or DER).
        #[arg(long)]
        key: PathBuf,
        /// Optional intermediate CA certificate chain (PEM or DER).
        #[arg(long)]
        chain: Option<PathBuf>,
        /// Output path for the signed .agt archive (overwrites input if omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify .agt integrity, compiled descriptor equivalence, and optional CMS/trust chain.
    Verify {
        /// One or more .agt archive files to verify.
        #[arg(required = true)]
        input: Vec<PathBuf>,
        /// Trust directory containing publishers.pem and optional revocations.pem / policy.json.
        #[arg(long)]
        trust_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect manifest, compiled descriptor, skills, tools, hooks, MCP, Python, and signature status without unpacking.
    Inspect {
        /// One or more .agt archive files to inspect.
        #[arg(required = true)]
        input: Vec<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Safely unpack a validated .agt archive into a clean output directory.
    Unpack {
        /// Input .agt archive path.
        input: PathBuf,
        /// Clean target directory to unpack payload files into.
        #[arg(long)]
        output: PathBuf,
        /// Optional trust directory to verify publisher signature before unpacking.
        #[arg(long)]
        verify_trust_dir: Option<PathBuf>,
    },
}

#[derive(Serialize)]
struct VerifySummary {
    valid: bool,
    agent_id: String,
    agent_version: String,
    source_namespace: String,
    source_name: String,
    archive_size: u64,
    large_package_risk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    large_package_reason: Option<String>,
    descriptor_sha256: String,
    tree_sha256: String,
    signed: bool,
    trust_verified: bool,
    certified_namespace: bool,
}

#[derive(Serialize)]
struct InspectSummary {
    agent_id: String,
    name: String,
    kind: String,
    agent_version: String,
    summary: String,
    source_namespace: String,
    source_name: String,
    python_minor: String,
    python_dependencies: Vec<String>,
    skills: Vec<String>,
    tools: Vec<String>,
    mcp_servers: Vec<String>,
    hooks: Vec<String>,
    knowledge: Vec<String>,
    permissions: Vec<String>,
    memory_schema: Option<MemorySchemaSummary>,
    archive_size: u64,
    uncompressed_size: u64,
    large_package_risk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    large_package_reason: Option<String>,
    descriptor_sha256: String,
    tree_sha256: String,
    entry_count: usize,
    signature_status: String,
}

#[derive(Serialize)]
struct MemorySchemaSummary {
    schema_version: u32,
    fields: usize,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            return if error.print().is_ok() {
                ExitCode::from(error.exit_code() as u8)
            } else {
                ExitCode::FAILURE
            };
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "agt: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Repo { action } => cmd_repo(action),
        Command::Install {
            spec,
            catalog,
            repo,
            trust_dir,
            target,
            dir,
            allow_unsigned,
            dry_run,
            json,
        } => cmd_install(InstallOptions {
            json,
            spec,
            catalog,
            repo,
            trust_dir,
            target: target.map(Into::into),
            dir,
            allow_unsigned,
            dry_run,
        }),
        Command::Search {
            query,
            catalog,
            repo,
            kind,
            json,
        } => cmd_search(
            &query,
            catalog.as_deref(),
            repo.as_deref(),
            kind.map(|v| AgentKind::from(v).as_str()),
            json,
        ),
        Command::List { target, dir, json } => {
            cmd_list(target.map(Into::into), dir.as_deref(), json)
        }
        Command::Remove {
            agent_id,
            target,
            dir,
            json,
        } => cmd_remove(&agent_id, target.map(Into::into), dir.as_deref(), json),
        Command::Init {
            dir,
            name,
            namespace,
            display_name,
            kind,
            python,
        } => cmd_init(&dir, name, namespace, display_name, kind.into(), python),
        Command::Pack {
            source_dir,
            output,
            version,
        } => cmd_pack(&source_dir, &output, version.as_deref()),
        Command::Sign {
            input,
            cert,
            key,
            chain,
            output,
        } => cmd_sign(&input, &cert, &key, chain.as_deref(), output.as_deref()),
        Command::Verify {
            input,
            trust_dir,
            json,
        } => batch(&input, json, |path| {
            let summary = verify_file(path, trust_dir.as_deref())?;
            if !json {
                print_verify(path, &summary)?;
            }
            Ok(summary)
        }),
        Command::Inspect { input, json } => batch(&input, json, |path| {
            let summary = inspect_file(path)?;
            if !json {
                print_inspect(&summary)?;
            }
            Ok(summary)
        }),
        Command::Unpack {
            input,
            output,
            verify_trust_dir,
        } => cmd_unpack(&input, &output, verify_trust_dir.as_deref()),
    }
}

fn cmd_init(
    dir: &Path,
    name: String,
    namespace: String,
    display_name: Option<String>,
    kind: AgentKind,
    python_minor: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let options = InitOptions {
        name,
        namespace,
        display_name,
        kind,
        python_minor,
    };
    let created = scaffold_package(dir, &options)?;
    writeln!(
        io::stdout().lock(),
        "initialized {} ({}/{}, {} files)",
        dir.display(),
        options.namespace,
        options.name,
        created.len()
    )?;
    Ok(())
}

fn cmd_pack(
    source_dir: &Path,
    output: &Path,
    version_override: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let verified = Archive::pack_to_file(source_dir, output, version_override)?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "packed {} (version={}, size={}, descriptor_sha256={})",
        output.display(),
        verified.manifest.version,
        format_byte_size(verified.archive_size),
        verified.manifest.descriptor_sha256
    )?;
    if verified.is_large_package() {
        writeln!(
            out,
            "⚠ Large package risk (>0.5 GiB): {}",
            format_byte_size(verified.archive_size)
        )?;
        match verified.large_package_reason.as_deref() {
            Some(reason) => writeln!(out, "  large_package_reason: {reason}")?,
            None => writeln!(
                out,
                "  note: declare large_package_reason in agent.toml / catalog.json before publishing"
            )?,
        }
    }
    Ok(())
}

fn cmd_sign(
    input: &Path,
    cert_path: &Path,
    key_path: &Path,
    chain_path: Option<&Path>,
    output: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cert_bytes = bounded_read(cert_path, 256 * 1024)?;
    let key_bytes = Zeroizing::new(bounded_read(key_path, 256 * 1024)?);
    let chain_bytes = chain_path
        .map(|path| bounded_read(path, 512 * 1024))
        .transpose()?;
    let target = output.unwrap_or(input);
    let signed = sign_archive_file(
        input,
        target,
        &cert_bytes,
        &key_bytes,
        chain_bytes.as_deref(),
    )?;
    writeln!(
        io::stdout().lock(),
        "signed {} (manifest_digest={})",
        target.display(),
        signed.manifest_digest()
    )?;
    Ok(())
}

fn cmd_unpack(
    input: &Path,
    output: &Path,
    verify_trust_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = verify_trust_dir.map(TrustStore::from_dir).transpose()?;
    let (verified, _) = verify_and_unpack_file(input, output, store.as_ref())?;
    writeln!(
        io::stdout().lock(),
        "unpacked {} ({} {} -> {}, {} files)",
        input.display(),
        verified.descriptor.agent_id,
        verified.descriptor.agent_version,
        output.display(),
        verified.manifest.entries.len()
    )?;
    Ok(())
}

fn verified_archive(
    input: &Path,
    trust_dir: Option<&Path>,
) -> Result<(VerifiedArchiveFile, Option<TrustVerification>), Box<dyn std::error::Error>> {
    let store = trust_dir.map(TrustStore::from_dir).transpose()?;
    Ok(verify_archive_file(input, store.as_ref())?)
}

fn verify_file(
    input: &Path,
    trust_dir: Option<&Path>,
) -> Result<VerifySummary, Box<dyn std::error::Error>> {
    let (verified, verification) = verified_archive(input, trust_dir)?;
    let pb = &verified.descriptor;
    let large_package_risk = verified.is_large_package();
    Ok(VerifySummary {
        valid: true,
        agent_id: pb.agent_id.clone(),
        agent_version: pb.agent_version.clone(),
        source_namespace: pb.source_namespace.clone(),
        source_name: pb.source_name.clone(),
        archive_size: verified.archive_size,
        large_package_risk,
        large_package_reason: verified.large_package_reason,
        descriptor_sha256: verified.manifest.descriptor_sha256,
        tree_sha256: verified.manifest.tree_sha256,
        signed: verification.is_some(),
        trust_verified: verification.is_some_and(|v| v.trust_verified),
        certified_namespace: verification.is_some_and(|v| v.certified_namespace),
    })
}

fn inspect_file(input: &Path) -> Result<InspectSummary, Box<dyn std::error::Error>> {
    let inspected = Archive::inspect_file(input)?;
    Ok(build_inspect_summary(&inspected))
}

fn build_inspect_summary(inspected: &InspectedArchive) -> InspectSummary {
    let manifest = &inspected.manifest;
    let pb = &inspected.descriptor;
    let skills: Vec<String> = manifest
        .entries
        .iter()
        .filter_map(|e| {
            e.path
                .strip_prefix("skills/")
                .and_then(|rest| rest.strip_suffix("/SKILL.md"))
                .filter(|id| !id.contains('/'))
                .map(str::to_owned)
        })
        .collect();
    InspectSummary {
        agent_id: pb.agent_id.clone(),
        name: pb.name.clone(),
        kind: pb.kind.clone(),
        agent_version: pb.agent_version.clone(),
        summary: pb.summary.clone(),
        source_namespace: pb.source_namespace.clone(),
        source_name: pb.source_name.clone(),
        python_minor: pb.python_minor.clone(),
        python_dependencies: pb.python_dependencies.clone(),
        skills,
        tools: pb.tools.iter().map(|t| t.tool_id.clone()).collect(),
        mcp_servers: pb.mcp_servers.iter().map(|m| m.server_id.clone()).collect(),
        hooks: pb
            .hooks
            .iter()
            .map(|h| format!("{} ({})", h.hook_id, h.event))
            .collect(),
        knowledge: pb
            .knowledge_entries
            .iter()
            .map(|k| k.entry_id.clone())
            .collect(),
        permissions: pb.permissions.clone(),
        memory_schema: pb.memory_schema.as_ref().map(|m| MemorySchemaSummary {
            schema_version: m.schema_version,
            fields: m.fields.len(),
        }),
        archive_size: inspected.archive_size,
        uncompressed_size: inspected.uncompressed_size,
        large_package_risk: inspected.is_large_package(),
        large_package_reason: inspected.large_package_reason.clone(),
        descriptor_sha256: manifest.descriptor_sha256.clone(),
        tree_sha256: manifest.tree_sha256.clone(),
        entry_count: manifest.entries.len(),
        signature_status: if inspected.signed {
            "signed".into()
        } else {
            "unsigned".into()
        },
    }
}

fn print_json(value: &impl Serialize) -> io::Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)
}

fn batch<T: Serialize>(
    paths: &[PathBuf],
    json: bool,
    mut check: impl FnMut(&Path) -> Result<T, Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        let reports = paths
            .iter()
            .map(|path| check(path))
            .collect::<Result<Vec<_>, _>>()?;
        if let [report] = reports.as_slice() {
            print_json(report)?;
        } else {
            print_json(&reports)?;
        }
    } else {
        for path in paths {
            check(path)?;
        }
    }
    Ok(())
}

fn print_verify(path: &Path, summary: &VerifySummary) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "verified {} ({} {}, size={}, signed={}, trust_verified={}, certified_namespace={}, descriptor_sha256={})",
        path.display(),
        summary.agent_id,
        summary.agent_version,
        format_byte_size(summary.archive_size),
        summary.signed,
        summary.trust_verified,
        summary.certified_namespace,
        summary.descriptor_sha256
    )?;
    if summary.large_package_risk {
        writeln!(
            out,
            "⚠ Large package risk (>0.5 GiB): {}",
            format_byte_size(summary.archive_size)
        )?;
        match summary.large_package_reason.as_deref() {
            Some(reason) => writeln!(out, "  large_package_reason: {reason}")?,
            None => writeln!(out, "  large_package_reason: (not provided)")?,
        }
    }
    Ok(())
}

fn print_inspect(summary: &InspectSummary) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "agent_id: {}", summary.agent_id)?;
    writeln!(out, "name: {}", summary.name)?;
    writeln!(out, "kind: {}", summary.kind)?;
    writeln!(out, "agent_version: {}", summary.agent_version)?;
    writeln!(
        out,
        "source: {}/{}",
        summary.source_namespace, summary.source_name
    )?;
    writeln!(out, "python_minor: {}", summary.python_minor)?;
    writeln!(out, "skills: {:?}", summary.skills)?;
    writeln!(out, "tools: {:?}", summary.tools)?;
    writeln!(out, "mcp_servers: {:?}", summary.mcp_servers)?;
    writeln!(out, "hooks: {:?}", summary.hooks)?;
    writeln!(out, "knowledge: {:?}", summary.knowledge)?;
    writeln!(out, "permissions: {:?}", summary.permissions)?;
    match &summary.memory_schema {
        Some(schema) => writeln!(
            out,
            "memory_schema: v{} ({} fields)",
            schema.schema_version, schema.fields
        )?,
        None => writeln!(out, "memory_schema: none")?,
    }
    writeln!(
        out,
        "archive_size: {}",
        format_byte_size(summary.archive_size)
    )?;
    writeln!(
        out,
        "uncompressed_size: {}",
        format_byte_size(summary.uncompressed_size)
    )?;
    writeln!(out, "entry_count: {}", summary.entry_count)?;
    writeln!(out, "descriptor_sha256: {}", summary.descriptor_sha256)?;
    writeln!(out, "tree_sha256: {}", summary.tree_sha256)?;
    writeln!(out, "signature_status: {}", summary.signature_status)?;
    if summary.large_package_risk {
        writeln!(
            out,
            "⚠ Large package risk (>0.5 GiB): {}",
            format_byte_size(summary.archive_size)
        )?;
        match summary.large_package_reason.as_deref() {
            Some(reason) => writeln!(out, "large_package_reason: {reason}")?,
            None => writeln!(out, "large_package_reason: (not provided)")?,
        }
    } else if let Some(reason) = summary.large_package_reason.as_deref() {
        writeln!(out, "large_package_reason: {reason}")?;
    }
    Ok(())
}

fn emit<T: Serialize>(report: &T, json: bool, text: fn(&T) -> io::Result<()>) -> io::Result<()> {
    if json {
        print_json(report)
    } else {
        text(report)
    }
}

fn cmd_repo(action: RepoCommand) -> Result<(), Box<dyn std::error::Error>> {
    let paths = ConfigPaths::from_env();
    match action {
        RepoCommand::List { json } => {
            let report = list_repos(&paths)?;
            emit(&report, json, print_repo_list)?;
        }
        RepoCommand::Add {
            id,
            url,
            name,
            priority,
            trust_dir,
            fallback_urls,
            system,
            json,
        } => {
            let report = add_repo(
                &paths,
                AddRepoOptions {
                    id,
                    url,
                    fallback_urls,
                    name,
                    priority,
                    trust_dir,
                    system,
                },
            )?;
            emit(&report, json, print_repo_mutation)?;
        }
        RepoCommand::Remove { id, system, json } => {
            let report = remove_repo(&paths, &id, system)?;
            emit(&report, json, print_repo_mutation)?;
        }
        RepoCommand::Enable { id, system, json } => {
            let report = set_repo_enabled(&paths, &id, true, system)?;
            emit(&report, json, print_repo_mutation)?;
        }
        RepoCommand::Disable { id, system, json } => {
            let report = set_repo_enabled(&paths, &id, false, system)?;
            emit(&report, json, print_repo_mutation)?;
        }
    }
    Ok(())
}

fn print_repo_list(report: &RepoListReport) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if report.repos.is_empty() {
        writeln!(out, "No repositories configured.")?;
        return Ok(());
    }
    let id_w = report
        .repos
        .iter()
        .map(|r| r.id.len())
        .max()
        .unwrap_or(2)
        .max(2);
    let name_w = report
        .repos
        .iter()
        .map(|r| r.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    writeln!(
        out,
        "{:<id_w$}  {:<name_w$}  {:<8}  {:<8}  {:<7}  URLS / TRUST",
        "ID", "NAME", "STATUS", "PRIORITY", "SCOPE"
    )?;
    for repo in &report.repos {
        let status = if repo.enabled { "enabled" } else { "disabled" };
        let urls = repo.urls.join(", ");
        let trust = repo
            .trust_dir
            .as_ref()
            .map(|t| format!(" (trust_dir={t})"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:<id_w$}  {:<name_w$}  {:<8}  {:<8}  {:<7}  {urls}{trust}",
            repo.id,
            repo.name,
            status,
            repo.priority,
            repo.scope.as_str()
        )?;
    }
    Ok(())
}

fn print_repo_mutation(report: &RepoMutationReport) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let status = if report.repo.enabled {
        "enabled"
    } else {
        "disabled"
    };
    writeln!(
        out,
        "{} repo '{}' (scope={}, status={}, priority={}, file={})",
        report.action,
        report.repo.id,
        report.scope.as_str(),
        status,
        report.repo.priority,
        report.path
    )?;
    Ok(())
}

fn cmd_install(options: InstallOptions) -> Result<(), Box<dyn std::error::Error>> {
    match install_agent(&options)? {
        InstallOutcome::DelegatedToAegyce(_) if !options.json => Ok(()),
        InstallOutcome::DelegatedToAegyce(report) | InstallOutcome::Report(report) => {
            emit(&report, options.json, print_install)?;
            Ok(())
        }
    }
}

fn cmd_search(
    query_parts: &[String],
    catalog: Option<&str>,
    repo: Option<&str>,
    kind: Option<&str>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let joined = query_parts.join(" ");
    let query = (!joined.trim().is_empty()).then_some(joined.as_str());
    let report = search_repositories(&ConfigPaths::from_env(), query, kind, catalog, repo)?;
    emit(&report, json, print_search)?;
    Ok(())
}

fn cmd_list(
    target: Option<InstallTarget>,
    dir: Option<&Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(report) = list_agents(target, dir, json)? {
        emit(&report, json, print_list)?;
    }
    Ok(())
}

fn cmd_remove(
    agent_id: &str,
    target: Option<InstallTarget>,
    dir: Option<&Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = remove_agent(agent_id, target, dir)?;
    emit(&report, json, print_remove)?;
    Ok(())
}

fn print_install(report: &InstallReport) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let action = if report.dry_run {
        "dry-run"
    } else {
        "installed"
    };
    let dest = report
        .install_path
        .as_deref()
        .or(report.aegyce_bin.as_deref())
        .unwrap_or("-");
    writeln!(
        out,
        "{action} {} {} (target={}, source={}, namespace={}, size={}, trust_verified={}, certified={}, dest={})",
        report.agent_id,
        report.version,
        report.target,
        report.source,
        report.publisher_namespace,
        format_byte_size(report.archive_size),
        report.trust_verified,
        report.certified_namespace,
        dest
    )?;
    if report.large_package_risk {
        writeln!(
            out,
            "⚠ Large package risk (>0.5 GiB): {}",
            format_byte_size(report.archive_size)
        )?;
        match report.large_package_reason.as_deref() {
            Some(reason) => writeln!(out, "  large_package_reason: {reason}")?,
            None => writeln!(out, "  large_package_reason: (not provided)")?,
        }
    }
    Ok(())
}

fn print_search(report: &SearchReport) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if report.agents.is_empty() {
        writeln!(out, "No matching agents found.")?;
        return Ok(());
    }
    let id_w = report
        .agents
        .iter()
        .map(|a| a.agent_id.len())
        .max()
        .unwrap_or(5)
        .max(5);
    let ver_w = report
        .agents
        .iter()
        .map(|a| a.version.len())
        .max()
        .unwrap_or(7)
        .max(7);
    let kind_w = report
        .agents
        .iter()
        .map(|a| a.kind.len())
        .max()
        .unwrap_or(4)
        .max(4);
    let ns_w = report
        .agents
        .iter()
        .map(|a| a.publisher_namespace.len())
        .max()
        .unwrap_or(9)
        .max(9);
    let has_repo = report.agents.iter().any(|a| a.repo.is_some());
    if has_repo {
        let repo_w = report
            .agents
            .iter()
            .filter_map(|a| a.repo.as_deref())
            .map(str::len)
            .max()
            .unwrap_or(4)
            .max(4);
        writeln!(
            out,
            "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:<ns_w$}  {:<repo_w$}  SUMMARY",
            "AGENT", "VERSION", "KIND", "NAMESPACE", "REPO"
        )?;
        for agent in &report.agents {
            let prefix = if agent.is_large_package() {
                "[⚠ >0.5 GiB] "
            } else {
                ""
            };
            let summary = truncate_summary(&format!("{prefix}{}", agent.primary_summary()), 72);
            let repo = agent.repo.as_deref().unwrap_or("-");
            writeln!(
                out,
                "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:<ns_w$}  {:<repo_w$}  {}",
                agent.agent_id, agent.version, agent.kind, agent.publisher_namespace, repo, summary
            )?;
        }
    } else {
        writeln!(
            out,
            "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:<ns_w$}  SUMMARY",
            "AGENT", "VERSION", "KIND", "NAMESPACE"
        )?;
        for agent in &report.agents {
            let prefix = if agent.is_large_package() {
                "[⚠ >0.5 GiB] "
            } else {
                ""
            };
            let summary = truncate_summary(&format!("{prefix}{}", agent.primary_summary()), 72);
            writeln!(
                out,
                "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:<ns_w$}  {}",
                agent.agent_id, agent.version, agent.kind, agent.publisher_namespace, summary
            )?;
        }
    }
    Ok(())
}

fn print_list(report: &ListReport) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if report.agents.is_empty() {
        writeln!(out, "No locally installed agents.")?;
        return Ok(());
    }
    let id_w = report
        .agents
        .iter()
        .map(|a| a.agent_id.len())
        .max()
        .unwrap_or(5)
        .max(5);
    let ver_w = report
        .agents
        .iter()
        .map(|a| a.version.len())
        .max()
        .unwrap_or(7)
        .max(7);
    let kind_w = report
        .agents
        .iter()
        .map(|a| a.kind.len())
        .max()
        .unwrap_or(4)
        .max(4);
    let ns_w = report
        .agents
        .iter()
        .map(|a| a.publisher_namespace.len())
        .max()
        .unwrap_or(9)
        .max(9);
    writeln!(
        out,
        "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:<ns_w$}  {:<20}  PATH",
        "AGENT", "VERSION", "KIND", "NAMESPACE", "TRUST"
    )?;
    for agent in &report.agents {
        let trust_label = if agent.trust_verified && agent.certified_namespace {
            "certified"
        } else if agent.trust_verified {
            "trusted"
        } else if agent.signed {
            "uncertified"
        } else {
            "local-dev (unsigned)"
        };
        writeln!(
            out,
            "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:<ns_w$}  {:<20}  {}",
            agent.agent_id,
            agent.version,
            agent.kind,
            agent.publisher_namespace,
            trust_label,
            agent.install_path
        )?;
    }
    Ok(())
}

fn print_remove(report: &RemoveReport) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match &report.version {
        Some(ver) => writeln!(
            out,
            "removed {} {} from {}",
            report.agent_id, ver, report.dir
        )?,
        None => writeln!(out, "removed {} from {}", report.agent_id, report.dir)?,
    }
    Ok(())
}

fn truncate_summary(text: &str, max_chars: usize) -> String {
    let single_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = single_line.chars().count();
    if count <= max_chars {
        return single_line;
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = single_line.chars().take(keep).collect();
    format!("{prefix}...")
}
