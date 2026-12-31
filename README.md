# agt

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](README.md) [![简体中文 (available)](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](README.zh-CN.md)

**agt** is a command-line tool and Rust library for working with Aegyce agent packages. Use it to install an agent or turn your own tools and skills into a signed `.agt` file.

- **Before you install**, use `agt inspect` to see the tools and permissions a package declares without unpacking it. Use `agt verify` to check the contents and validate the publisher’s signature against a trust directory.
- **To install an agent**, find its repository UID with `agt search` and pass it to `agt install`. The installer checks the download against the catalog and verifies the publisher before installing it.
- **To share your own agent**, create a project with `agt init`, build a reproducible archive with `agt pack`, and sign it with `agt sign`.

The CLI runs on Linux and macOS without a background service. On [Aegyce OS](https://github.com/Aegyce/Aegyce), it can hand installation over to the system.

[Download agt](https://github.com/Aegyce/agt/releases/latest) · [Command reference](docs/cli-reference.md) · [Package format](docs/spec.md)

## Installation

### Prebuilt Binaries

Download the archive for your platform and its matching `.sha256` file from [GitHub Releases](https://github.com/Aegyce/agt/releases/latest). Run the commands for your platform, then place the extracted `agt` on your `PATH`.

**Linux (`x86_64`)**

```bash
sha256sum -c agt-linux-x86_64-1.0.tar.gz.sha256
tar -xzf agt-linux-x86_64-1.0.tar.gz
./agt-linux-x86_64-1.0/agt --version
```

**Linux (`aarch64`)**

```bash
sha256sum -c agt-linux-aarch64-1.0.tar.gz.sha256
tar -xzf agt-linux-aarch64-1.0.tar.gz
./agt-linux-aarch64-1.0/agt --version
```

**macOS (`aarch64`)**

```bash
shasum -a 256 -c agt-macos-aarch64-1.0.tar.gz.sha256
tar -xzf agt-macos-aarch64-1.0.tar.gz
./agt-macos-aarch64-1.0/agt --version
```

### Build from Source

Requires Rust (`edition = "2024"`, Rust 1.85 or newer):

```bash
git clone https://github.com/Aegyce/agt.git
cd agt
cargo build --release --locked
./target/release/agt --version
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

# 6. Install a signed release you downloaded from a certified repository
agt install ./app-compat-1.0.agt

# 7. Trial-install a local unsigned developer .agt package
#    (runs full ZIP, agent.toml, descriptor.pb, and security guardrails;
#     on Aegyce OS, forwards --allow-unsigned and requires local console admin confirmation)
agt install ./my-agent.agt --allow-unsigned

# 8. List installed agents and remove a locally managed standalone agent
agt list
agt remove 7c3067675264786c --target local
```

### Author, Sign & Verify `.agt` Packages

For a local project, omit `--namespace acme` to use this computer’s short hostname. `agt init` records it in `agent.toml`. Set your publisher namespace before publishing. Copying the project or installing its archive preserves the recorded publisher.

```bash
# 1. Scaffold a new .agt agent package
agt init ./my-agent --name my-agent --namespace acme --python 3.12

# 2. Pack into a deterministic unsigned .agt archive
agt pack ./my-agent --output my-agent.agt

# 3. Inspect metadata without unpacking
agt inspect my-agent.agt

# 4. Verify archive integrity and compiled descriptor equivalence
agt verify my-agent.agt

# 5. Sign with an Ed25519 publisher certificate and PKCS#8 private key
agt sign my-agent.agt \
  --cert publisher.pem \
  --key publisher.key \
  --output my-agent-signed.agt

# 6. Verify against a publisher trust directory (publishers.pem, revocations.pem, policy.json)
agt verify --trust-dir ./trust my-agent-signed.agt --json

# 7. Safely unpack a validated package for external inspection or reuse
agt unpack my-agent-signed.agt --output ./unpacked-agent --verify-trust-dir ./trust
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
