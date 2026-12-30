# agt

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](README.md) [![简体中文 (available)](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](README.zh-CN.md)

**`agt`** (`1.0`) is the standalone, zero-daemon Rust CLI and library for searching, installing, managing, creating, packing, signing, verifying, inspecting, and unpacking **Aegyce `.agt`** agent packages (`format_version = "agt/1"`, `schema_version = "aegyce-agent/1"`).

Built in pure Rust with `#![forbid(unsafe_code)]` and pure-Rust HTTPS (`rustls` + `webpki-roots`), `agt` runs across Linux and macOS with no external daemon or runtime OpenSSL dependency. It ships with the compiled-in official publisher root certificate and stays byte-for-byte compatible with [Aegyce OS](https://github.com/Aegyce/Aegyce) `1.0`.

## Key Capabilities

- **DNF-Style Multi-Repository Configuration (`agt repo`)**: Manage system (`/etc/agt/agt.toml`, `/etc/agt/repos.d/*.toml`) and user (`~/.config/agt/config.toml`, `~/.config/agt/repos.d/*.toml`) repositories with `agt repo list|add|remove|enable|disable`. Repositories resolve in ascending `priority` order (then `id`), support per-repo fallback URLs and `trust_dir`, and allow user overrides (including `enabled = false` to disable a system repository).
- **Marketplace Search (`agt search`)**: Query enabled repositories (or an explicit `--repo <id>` / `--catalog <url|path>`) by UID, keyword, or `@<namespace>`.
- **Verified Installation (`agt install`)**: Use `agt search` to check the source repository and its UID. Install agents by `<agent_uid>`, `<agent_uid>@<X.Y>`, or local `.agt` file. Remote/repository installs ALWAYS enforce byte-exact SHA-256 digests plus full offline X.509 certificate chains, CRLs, `revoked_keys`, and `certified` namespace policy (unsigned remote packages are strictly forbidden). Automatically hands off to `aegyce agent install` when an Aegyce OS runtime is present, or installs cleanly into a local managed directory (`~/.local/share/agt`). Local developer unsigned `.agt` archives can be trial-installed via `--allow-unsigned` after full structural and security guard checks (and local console administrator confirmation on Aegyce OS).
- **Installed Inventory (`agt list`, `agt remove`)**: List installed agents (delegating to `aegyce agent list` on Aegyce OS or reading the local `registry.json` elsewhere) and remove locally managed standalone agents.
- **Scaffold (`agt init`)**: Generate a spec-compliant `.agt` source directory ready to pack immediately.
- **Deterministic Packaging (`agt pack`)**: Compile `META-INF/descriptor.pb` (stored uncompressed), compute `META-INF/manifest.json` (`tree_sha256` and `descriptor_sha256`), and enforce strict path, permission, binary, secret, and Python shebang guards.
- **Cryptographic Signing (`agt sign`)**: Attach a detached RFC 5652 CMS Ed25519 signature (`META-INF/signature.cms`), publisher certificate (`META-INF/signer.der`), and optional intermediate CA chain (`META-INF/chain/*.der`).
- **Full Verification (`agt verify`)**: Recompute file digests and `META-INF/descriptor.pb` byte-for-byte, verify detached Ed25519 CMS signatures, and validate RFC 5280 certificate chains, CRLs, and publisher policies against a trust directory.
- **Zero-Unpack Inspection (`agt inspect`)**: Read `META-INF/manifest.json` and `META-INF/descriptor.pb` directly to inspect skills, tools, hooks, MCP servers, Python runtime, permissions, and signature status.
- **Safe Unpacking (`agt unpack`)**: Extract validated payload trees into a clean directory—rejecting path traversal, symlinks, prebuilt binaries, and ZIP bombs—for direct inspection or reuse outside Aegyce OS.

## Installation

### Prebuilt Binaries

Download the archive for your platform and its matching `.sha256` file from [GitHub Releases](https://github.com/Aegyce/agt/releases/latest). Run the commands for your platform, then place the extracted `agt` on your `PATH`.

**Linux (`x86_64`)**

```bash
sha256sum -c agt-linux-x86_64-1.0.tar.gz.sha256
tar -xzf agt-linux-x86_64-1.0.tar.gz
./agt-linux-x86_64-1.0/agt --version
# agt 1.0
```

**macOS (`aarch64`)**

```bash
shasum -a 256 -c agt-macos-aarch64-1.0.tar.gz.sha256
tar -xzf agt-macos-aarch64-1.0.tar.gz
./agt-macos-aarch64-1.0/agt --version
# agt 1.0
```

### Build from Source

Requires Rust (`edition = "2024"`, Rust 1.85 or newer):

```bash
git clone https://github.com/Aegyce/agt.git
cd agt
cargo build --release --locked
./target/release/agt --version
# agt 1.0
```

## Quick Start

### Manage Repositories (`agt repo`) & Install from Marketplace

```bash
# 1. Inspect configured repositories (/etc/agt/repos.d/*.toml and ~/.config/agt/repos.d/*.toml)
agt repo list

# 2. Add a custom repository with higher priority and a fallback mirror
agt repo add corp https://agents.example.com/catalog.json \
  --name "Corp Internal Agents" \
  --priority 5 \
  --fallback-url https://mirror.example.com/catalog.json \
  --trust-dir /etc/agt/trust/corp

# 3. Disable or re-enable a repository (user scope cleanly overrides system repos)
agt repo disable official
agt repo enable official

# 4. List available agents across enabled repositories (or filter with --repo)
agt search
agt search codecraft @aegyce --repo official

# 5. Verify and install an official agent (auto-detects Aegyce OS runtime or installs to ~/.local/share/agt)
agt install 7c3067675264786c

# 6. Trial-install a local unsigned developer .agt package
#    (runs full ZIP, agent.toml, descriptor.pb, and security guardrails;
#     on Aegyce OS, forwards --allow-unsigned and requires local console admin confirmation)
agt install ./my-agent-1.0.agt --allow-unsigned

# 7. List installed agents and remove a locally managed standalone agent
agt list
agt remove 7c3067675264786c --target local
```

### Author, Sign & Verify `.agt` Packages

```bash
# 1. Scaffold a new .agt agent package
agt init ./my-agent --name my-agent --namespace acme --python 3.12

# 2. Pack into a deterministic unsigned .agt archive
agt pack ./my-agent --output my-agent-1.0.agt

# 3. Inspect metadata without unpacking
agt inspect my-agent-1.0.agt

# 4. Verify archive integrity and compiled descriptor equivalence
agt verify my-agent-1.0.agt

# 5. Sign with an Ed25519 publisher certificate and PKCS#8 private key
agt sign my-agent-1.0.agt \
  --cert publisher.pem \
  --key publisher.key \
  --output my-agent-1.0-signed.agt

# 6. Verify against a publisher trust directory (publishers.pem, revocations.pem, policy.json)
agt verify --trust-dir ./trust my-agent-1.0-signed.agt --json

# 7. Safely unpack a validated package for external inspection or reuse
agt unpack my-agent-1.0-signed.agt --output ./unpacked-agent --verify-trust-dir ./trust
```

## Using `agt` as a Rust Library

Add `agt` as a dependency to parse, validate, compile, sign, verify, unpack, or install `.agt` archives directly in Rust:

```rust
use agt::archive::Archive;
use agt::crypto::{TrustStore, verify_archive_signature};

let bytes = std::fs::read("aesy-1.0.agt")?;
let archive = Archive::parse(&bytes)?;
let trust = TrustStore::from_dir(std::path::Path::new("trust"))?;
let outcome = verify_archive_signature(&archive, Some(&trust))?;
assert!(outcome.trust_verified);
```

## Documentation

- [`.agt` Package Format Specification](docs/spec.md) — Directory layout, `agent.toml` schema, `META-INF/*` metadata, security guards, and signing profile.
- [`agt` CLI Reference](docs/cli-reference.md) — Complete subcommands, flags, exit codes, and JSON output schemas.

## Ecosystem & Related Repositories

- **Official Website**: [aegyce.com](https://aegyce.com)
- **Aegyce Project**: [Aegyce/Aegyce](https://github.com/Aegyce/Aegyce)
- **Official `.agt` Marketplace**: [Aegyce/aegyce-marketplace](https://github.com/Aegyce/aegyce-marketplace) — Official `.agt` catalog, checksum locks, public publisher trust roots (`trust/`), and cross-AI reuse guide.
- **Built-in General-Purpose Agent**: [Aegyce/agent-aesy](https://github.com/Aegyce/agent-aesy) — Signed `aesy-1.0.agt` package releases.

## License

Original materials are licensed under [CC BY-NC 4.0](LICENSE). Commercial use requires [separate written permission](COMMERCIAL-LICENSE.md).
