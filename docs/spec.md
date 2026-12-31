# `.agt` Package Format Specification (`agt/1`)

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](spec.md) [![简体中文 (available)](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](spec.zh-CN.md)

This document defines the public **`.agt`** agent package format (`format_version = "agt/1"`, descriptor `schema_version = "aegyce-agent/1"`) produced and verified by `agt` `1.0`.

## 1. Archive Format & Determinism

An `.agt` file is a strict, deterministic subset of ZIP 2.0 (automatically upgrading to canonical ZIP64 when any entry or archive offset reaches `4 GiB`):

- **Entry ordering**: All payload paths sorted in lexicographical UTF-8 byte order, followed by `META-INF/*` paths sorted in lexicographical UTF-8 byte order.
- **Normalized headers**: UNIX creator version `(3 << 8) | 20` (or `(3 << 8) | 45` for ZIP64 entries), UTF-8 filename flag (`1 << 11`), zeroed DOS timestamp (`0x0000`) and fixed DOS date (`0x0021` / `1980-01-01`), zero extra fields (except canonical `0x0001` ZIP64 extra fields when required), and no archive comments.
- **Permissions**: Regular files only, restricted to POSIX mode `0644` (read-only) or `0755` (executable scripts). Symlinks, hard links, device nodes, and directory entries are rejected.
- **Compression**:
  - `META-INF/descriptor.pb`, `*.png`, and `*.webp` MUST use ZIP Store (method `0`).
  - All other entries use Deflate (method `8`, compression level `6`).
- **Bounds & Large-Package Risk Disclosure**:
  - **No hard archive or uncompressed content size cap**: `.agt` archives are not artificially capped at `32 MiB` / `128 MiB`; streaming inspection, verification, packing, signing, and unpacking operate in bounded memory, and the in-memory parsed archive cache remains capped at `64 MiB` (larger archives bypass the cache cleanly).
  - **Large-package risk threshold (`> 0.5 GiB` / `512 MiB` / `536,870,912` bytes)**: Archives exceeding `512 MiB` trigger a prominent risk warning in `agt inspect`, `agt verify`, `agt install`, and marketplace listings, and should declare `large_package_reason` in `agent.toml` (mandatory in Aegyce Marketplace `catalog.json` when `size_bytes > 536,870,912`).
  - Maximum entries: `2,048`.
  - Maximum per-entry expansion ratio: `100:1` for entries exceeding `1 MiB` uncompressed (blocks ZIP bombs while permitting legitimate large incompressible payloads).
  - Maximum path length: `255` bytes; allowed characters `[A-Za-z0-9._-/]` with no leading dots, empty segments, or forbidden path components.

## 2. Package Directory Layout

Every `.agt` source tree is organized into explicit, whitelisted sections:

| Path | Required | Allowed Mode | Purpose |
| --- | --- | --- | --- |
| `agent.toml` | Yes | `0644` | Primary package descriptor (`aegyce-agent/1`). |
| `rules/AGENT.md` | Yes | `0644` | Base operating instructions for the agent. |
| `rules/conditional/*` | No | `0644` | Conditional rules bound to a stage, intent, skill, or path glob (`.md`, `.yaml`, `.yml`, `.toml`, `.json`). |
| `skills/<id>/SKILL.md` | Yes for `domain` | `0644` | Modular skill definition (`<id>` lowercase `[a-z0-9-]`). Optional `references/`, `scripts/`, and `assets/` subdirectories. |
| `knowledge/index.toml` | If `knowledge/` used | `0644` | Structured index of bundled reference documents (`knowledge/*`: Markdown, JSON, YAML, TOML, CSV, TSV, TXT, SVG, PNG, WebP, SQLite). |
| `memory/schema.toml` | If `memory/` used | `0644` | Structured memory field definitions (`schema_version = "aegyce-memory/1"`). Optional sanitized records at `memory/shared/<id>.toml` when `shared = true`. |
| `mcp/mcp.toml` | If `mcp/` used | `0644` | Optional MCP server declarations; bundled Python server scripts live under `mcp/servers/`. |
| `hooks/*` | No | `0644` / `0755` | Optional lifecycle hook scripts (`pre_task`, `post_tool`, `pre_finish`). |
| `tools/<id>/tool.toml` | No | `0644` | Bundled tool recipes (`builder = "python" \| "cc" \| "cargo"`) with source files only (never prebuilt binaries). |
| `scripts/*` | No | `0644` / `0755` | Shared helper scripts and optional Python `requirements.txt` files. |
| `assets/*` | Yes (icon) | `0644` | Read-only static assets, including the declared `icon` (`.svg`, `.png`, or `.webp`). |
| `README.md` | Yes | `0644` | Package overview and usage instructions. |
| `LICENSE` | Yes | `0644` | Complete license text. |
| `COMMERCIAL-LICENSE.md` | No | `0644` | Optional commercial licensing notice. |

## 3. Versioning & Identifiers

- **Two-part version (`X.Y`)**: Agent package versions MUST follow `<major>.<minor>` with optional `-<prerelease>` and `+<build>` suffixes (for example, `1.0`, `1.1`, `1.0-rc.1`). Three-part versions such as `1.0.0` are strictly rejected.
- **Identifiers (`source.namespace`, `source.name`, skill IDs, tool IDs, knowledge IDs, MCP server IDs)**: Lowercase ASCII letters, digits, and hyphens (`[a-z0-9-]`, `1..=96` bytes). The namespace `system` is reserved.
- **`agent_id`**: Lowercase ASCII letters, digits, `-`, `.`, `_` (`1..=96` bytes, no leading/trailing `.` or `..`). Defaults to `source.name` if omitted.

`agt init` records the publisher at creation time. Without `--namespace`, `Desk-07.lab.example` becomes `desk-07`. Reserved hostnames `aegyce` and `system` receive a `local-` prefix. If the short hostname cannot form a valid identifier, supply a namespace explicitly. `agt pack` reads the stored `[source]`. The source ID binds the namespace, package name and architecture. Enter the display name alone. The interface adds the publisher suffix.

## 4. `agent.toml` Schema

Marketplace submissions from developers must set `kind = "domain"`. Only Aesy and Aeco have reserved roles, `general` and `collaboration` respectively. AppCompat is a built-in native domain expert.

```toml
schema_version = "aegyce-agent/1"
agent_id = "my-agent"
version = "1.0"
display_name = "My Agent"
summary = "Concise one-line description of what this agent does."
# large_package_reason = "Optional explanation required for >0.5 GiB releases."
icon = "assets/icon.svg"
kind = "domain"
knowledge = "knowledge/index.toml"
memory = "memory/schema.toml"
skills = ["starter"]

[source]
namespace = "acme"
name = "my-agent"
architecture = "aegyce-agent-v1"

[routing]
domains = ["my-domain"]
intents = ["my-workflow"]
keywords = ["keyword"]
scope = ["my-scope"]
excludes = []

[rules]
entry = "rules/AGENT.md"

[[rules.conditional]]
path = "rules/conditional/extra.md"
skill = "starter"

[[hooks]]
id = "pre-check"
phase = "pre_task" # "pre_task" | "post_tool" | "pre_finish"
script = "hooks/check.py"
interpreter = "python3.12"
on_failure = "warn" # "block" | "warn"

[runtime]
required_binaries = []

[runtime.python]
version = "3.12" # "3.11" | "3.12" | "3.13" | "3.14"
packages = []
requirements = []

[permissions]
capabilities = ["knowledge.read", "memory.read"]
```

## 5. `META-INF/` Metadata & Binary Descriptor

Packing generates two canonical metadata entries inside `META-INF/`:

- **`META-INF/descriptor.pb`** (ZIP Store, uncompressed): Deterministic Protobuf 3 encoding of all validated TOML declarations (`agent.toml`, `tools/*/tool.toml`, `mcp/mcp.toml`, `knowledge/index.toml`, `memory/schema.toml`, `memory/shared/*.toml`) plus `toml_sources_sha256`. Verification recompiles this protobuf from the archive's TOML files and requires byte-for-byte equality.
- **`META-INF/manifest.json`** (compact canonical JSON):
  - `format_version`: `"agt/1"`
  - `source`: `{ "namespace", "name", "architecture": "aegyce-agent-v1" }`
  - `agent_source_id`: SHA-256 hex digest of compact JSON `source`
  - `version`: Two-part `X.Y` string
  - `tree_sha256`: SHA-256 hex digest over sorted records `"<path>\0<mode:04o>\0<size>\0<sha256>\0"`
  - `entries`: Lexicographically sorted list of `{ path, section, sha256, size, mode }`
  - `descriptor_sha256`: SHA-256 hex digest of `META-INF/descriptor.pb`

## 6. Security Guards

`agt pack`, `agt verify`, and `agt unpack` enforce the following rules:

- **No prebuilt native binaries or bytecode**: Files with ELF (`\x7fELF`), PE (`MZ`), Mach-O, or `ar` (`!<arch>\n`) magic headers, or suffixes `.so`, `.dll`, `.dylib`, `.exe`, `.o`, `.a`, `.pyc`, are rejected.
- **No private keys or credentials**: Key file extensions (`.key`, `.pk8`, `.p8`, `.p12`, `.pfx`) and text containing `PRIVATE KEY-----` or `OPENSSH PRIVATE KEY` are rejected.
- **No environment or runtime artifacts**: Path segments `venv`, `site-packages`, `__pycache__`, `node_modules`, `session`, `sessions`, `private`, `user-memory`, and hidden dot-prefixed segments (such as `.venv` or `.git`) are rejected.
- **Explicit Python minor shebangs**: Every `.py` file MUST either omit `#!` or start with `#!/usr/bin/env python3.<minor>` matching `[runtime.python].version`. Bare `python` and `python3` shebangs are rejected.
- **Restricted MCP environment variables**: MCP `env` and `env_refs` keys must match `[A-Z_][A-Z0-9_]*` and cannot override `AEGYCE_*`, `PYTHON*`, `LD_*`, `PATH`, `HOME`, `ENV`, `BASH_ENV`, `SHELLOPTS`, `IFS`, or `GCONV_PATH`.
- **HTTPS-only URLs**: Python index mirrors and MCP server URLs must use `https://` without embedded credentials.

## 7. Cryptographic Signing & Trust Verification

Signed `.agt` archives contain:

- **`META-INF/signature.cms`**: Detached RFC 5652 CMS `SignedData` (DER) over `SHA-256(canonical_manifest.json)` using SHA-512 `messageDigest` and an Ed25519 signature over the canonical DER `SET OF signedAttrs`.
- **`META-INF/signer.der`**: End-entity X.509 v3 publisher certificate (DER) satisfying:
  - `CA:FALSE` (`BasicConstraints`)
  - Ed25519 public key (`1.3.101.112`)
  - `KeyUsage`: `digitalSignature`
  - `ExtendedKeyUsage`: `codeSigning`
  - `SubjectAlternativeName`: URI `urn:aegyce:publisher:<source.namespace>`
  - Valid at verification time
- **`META-INF/chain/01.der` .. `08.der`** *(optional)*: Contiguous intermediate CA certificates (DER, `CA:TRUE`).

A `--trust-dir` directory contains:

- **`publishers.pem`** *(required)*: One or more trusted publisher root CA certificates (PEM).
- **`revocations.pem`** *(optional)*: One or more X.509 v2 CRLs (PEM). When present, every CA in the verified chain must have a valid, cryptographically verified, current CRL covering its issued certificates.
- **`policy.json`** *(optional)*: JSON object declaring `certified` publisher namespaces and `revoked_keys` (SHA-256 hex digests of revoked SubjectPublicKeyInfo DER bytes).

## Related Documentation

- [Back to README](../README.md)
- [`agt` CLI Reference](cli-reference.md)
