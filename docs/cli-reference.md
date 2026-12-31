# `agt` CLI Reference

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](cli-reference.md) [![简体中文 (available)](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](cli-reference.zh-CN.md)

Complete command-line reference for **`agt`** `1.0`.

## Global Options

| Flag | Description |
| --- | --- |
| `-h`, `--help` | Print command help. |
| `-V`, `--version` | Print two-part version (`agt 1.0`). |

Exit status is `0` on success and non-zero (`1`) on validation, cryptographic, or I/O errors (diagnostics are written to `stderr`).

---

## Repository Configuration Files

`agt` uses a DNF-style configuration hierarchy (lowest to highest precedence):

1. **Built-in default (`official`)**: Used only when no repository file defines `id = "official"`. Primary URL `https://marketplace.aegyce.com/catalog.json`, fallback `https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/catalog.json`, `priority = 10`.
2. **System configuration**: `/etc/agt/agt.toml` and `/etc/agt/repos.d/*.toml` (sorted lexicographically; Aegyce OS ships default `/etc/agt/agt.toml` and `/etc/agt/repos.d/official.toml`).
3. **User configuration**: `${XDG_CONFIG_HOME:-~/.config}/agt/config.toml` and `${XDG_CONFIG_HOME:-~/.config}/agt/repos.d/*.toml`. A user repository with the same `id` overrides the system definition (`enabled = false` disables a system repository cleanly).
4. **CLI overrides**: `--catalog <URL_OR_PATH>`, `--repo <ID>`, `--trust-dir <DIR>`, and `--target <TARGET>`.

### Global Config (`agt.toml` / `config.toml`)

```toml
default_target = "auto" # auto | aegyce | local
timeout_secs = 60       # 1..=600
strict_official_only = false
trust_dir = "/etc/aegyce-runtime/publishers" # optional
```

### Repository Definition (`repos.d/<id>.toml`)

```toml
id = "official" # [a-z0-9][a-z0-9._-]{0,63}
name = "Aegyce Official Marketplace"
enabled = true
priority = 10   # 0..=9999; lower numbers take precedence
urls = [
  "https://marketplace.aegyce.com/catalog.json",
  "https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/catalog.json",
]
trust_dir = "/etc/aegyce-runtime/publishers" # optional per-repo trust dir
```

Remote URLs must be credential-free HTTPS (`https://...`); local paths are permitted for local development catalogs.

---

## `agt repo`

Manage DNF-style repository configurations in user (`~/.config/agt/repos.d/`) or system (`--system`, `/etc/agt/repos.d/`) scope.

```bash
agt repo list [--json]
agt repo add <ID> <URL_OR_PATH> [--name <NAME>] [--priority <N>] [--trust-dir <DIR>] [--fallback-url <URL>]... [--system] [--json]
agt repo remove <ID> [--system] [--json]
agt repo enable <ID> [--system] [--json]
agt repo disable <ID> [--system] [--json]
```

| Subcommand | Description |
| --- | --- |
| `list` | List all resolved repositories ordered by `(priority, id)`, showing status, priority, scope (`builtin`/`system`/`user`), URLs, and optional `trust_dir`. |
| `add` | Validate and atomically write `repos.d/<id>.toml` (supports repeatable `--fallback-url`). |
| `remove` | Remove a repository file from user (or `--system`) `repos.d/`. |
| `enable` / `disable` | Toggle `enabled` in user or `--system` scope; disabling a system repo in user scope writes a clean user override without modifying `/etc/agt`. |

---

## `agt install`

Use `agt install aegyce@app-compat` to install AppCompat from Aegyce. By default, agt chooses the latest version in the first matching repository by priority. To request version 1.0, run `agt install aegyce@app-compat -v 1.0`. The long form is `--pkg-version 1.0`. Use `agt --version` to check the tool itself.

```bash
agt install <SPEC> \
  [--pkg-version <X.Y>] \
  [--catalog <URL_OR_PATH>] \
  [--repo <ID>] \
  [--trust-dir <DIR>] \
  [--target auto|aegyce|local] \
  [--dir <DIR>] \
  [--allow-unsigned] \
  [--dry-run] \
  [--json]
```

| Argument / Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `<SPEC>` | Yes | — | `<publisher_namespace>@<package_slug>`, a unique package slug, a repository UID, or a local `.agt` path. |
| `-v`, `--pkg-version <X.Y>` | No | Latest in the first matching repository | Select an exact version. Omit this option for local files and when using `<agent_uid>@<X.Y>` or `<package_slug>@<X.Y>`. |
| `--catalog <URL_OR_PATH>` | No | Configured repos | Explicit credential-free HTTPS catalog URL or local `catalog.json` path (cannot be combined with `--repo`). |
| `--repo <ID>` | No | All enabled repos | Query only the named enabled repository ID instead of all enabled repositories in `(priority, id)` order. |
| `--trust-dir <DIR>` | No | Auto-resolved | Explicit trust directory (`publishers.pem`, optional `revocations.pem` and `policy.json`). Overrides per-repo `trust_dir`, global `trust_dir`, `/etc/aegyce-runtime/publishers/`, and the compiled-in official root CA. |
| `--target <TARGET>` | No | Config `default_target` (`auto`) | `auto` detects an active Aegyce OS runtime (`AEGYCE_CLI_BIN` or `/run/aegyce-runtime-access-portal/login.sock` + `/usr/bin/aegyce`) and delegates to `aegyce agent install <abs.agt>`, otherwise installs into the local managed directory. `aegyce` forces runtime handoff; `local` forces standalone local installation. |
| `--dir <DIR>` | No | `~/.local/share/agt` | Standalone root. `registry.json` records the active version and content path. |
| `--allow-unsigned` | No | `false` | Permit trial-installing unsigned or uncertified **local** `.agt` files after full archive integrity and security guardrail checks. In `aegyce` target mode, forwards `--allow-unsigned` to `aegyce agent install` where a local console administrator must confirm via password (SSH sessions are rejected). Remote/repository installs and revoked certificates are NEVER bypassed. |
| `--dry-run` | No | `false` | Resolve, download, and verify integrity and trust without modifying disk or invoking `aegyce`. |
| `--json` | No | `false` | Emit structured JSON output (in local mode or `--dry-run`). |

Remote/repository installs ALWAYS enforce credential-free HTTPS, bounded metadata transfer sizes (`<= 2 MiB` for catalog/trust files), streaming archive downloads with no artificial hard `.agt` size cap, exact SHA-256 verification against `catalog.json`, and full offline RFC 5280 certificate chain, CRL, `revoked_keys`, and `certified` namespace verification. Network fetches never replace the compiled-in root CA certificate, and unsigned remote packages are strictly forbidden. When an archive exceeds `0.5 GiB` (`512 MiB` / `536,870,912` bytes), `agt install`, `agt verify`, and `agt inspect` display a `Large package risk (>0.5 GiB)` warning along with the exact size and any declared `large_package_reason`.

### Install a downloaded file

Download the signed archive from the certified repository's release page. To check the publisher before installation, run `agt verify` first.

```bash
agt verify ./app-compat-1.0.agt --json
agt install ./app-compat-1.0.agt
```

Installation checks the signature again. Renaming the file or copying it to a different machine preserves the manifest's publisher and source ID. Registered sources retain the source repository's UID and directory. No extraction or `--allow-unsigned` flag is needed.

`agt verify` works offline. File installation uses the local trust policy and revocation list, falling back to the public snapshot shipped with the tool when no cache is present. If that snapshot lacks the publisher of a valid signature, the installer attempts a policy refresh. Online catalog installation refreshes the public trust data. Offline checks can only reflect locally known certifications and revocations. Use `--trust-dir` for newer materials obtained through a trusted channel. Aegyce OS uses the system trust directory.

### Publishers and updates

The suffix in `AppCompat @aegyce` identifies the publisher declared in the archive. Native agents come from Aegyce and pass official verification and certification. Other certified publishers receive the certified third-party label. All remaining packages are uncertified. A custom root can verify private packages without conferring official status.

Standalone installs use separate source directories. For example, AppCompat uses `agents/github/aegyce/agent-app-compat/1-0/<archive-digest>/`. A local package with no registered repository uses `agents/local/<source-id>/1-0/<archive-digest>/`. Different publishers can use the same name. A publisher may only use a given slug or display name in one repository.

When you explicitly install a newer version or a reissue of the same version, the installer checks the publisher, signature and source. Same-version replacements require a trusted signature. New tasks use the new content. Running tasks keep their original content. A failed update leaves the current installation usable.

---

## `agt search`

Use `agt search aegyce@app-compat` to find an exact publisher and package slug. If several publishers share a slug, include the publisher in the install command even when specifying a version. The catalog's `package_slug` corresponds to the archive's `agent_id`.

The repository UID (`agent_uid`) is the first 16 lowercase hex digits of the SHA-256 digest of the normalized source repository URL. A bare value in this format selects a repository by UID.

For a mirrored release, `source_repository` determines identity and `repository` locates the release asset. Installation also checks the archive's publisher namespace, `agent_source_id`, version and declared package slug.

Query enabled repositories in ascending `(priority, id)` order (or an explicit `--repo` / `--catalog`) and match all search terms.

```bash
agt search [QUERY...] [--catalog <URL_OR_PATH>] [--repo <ID>] [--json]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `[QUERY...]` | No | Space-separated terms matching `<publisher_namespace>@<package_slug>`, `@<namespace>`, UIDs, or keywords. |
| `--catalog <URL_OR_PATH>` | No | Explicit credential-free HTTPS catalog URL or local `catalog.json` path. |
| `--repo <ID>` | No | Restrict search to a single enabled repository ID. |
| `--json` | No | Emit structured JSON output (`{"catalog": "...", "repos": [...], "count": N, "agents": [...]}`). |

---

## `agt list`

List installed agents. Delegates to `<aegyce_bin> agent list [--json]` when Aegyce runtime is active, or reads local `registry.json` in standalone mode.

```bash
agt list [--target auto|aegyce|local] [--dir <DIR>] [--json]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--target <TARGET>` | `auto` | `auto`, `aegyce`, or `local`. |
| `--dir <DIR>` | `~/.local/share/agt` | Local managed directory override. |
| `--json` | `false` | Emit structured JSON output. |

---

## `agt remove`

Use `agt list` to check the UID or source ID, then remove the installation directory and its entry in `registry.json`. When targeting an active Aegyce OS runtime, `agt remove` refuses to mutate system-managed agents and directs users to manage them via `aegyce` (`/agents`).

```bash
agt remove <AGENT_ID> [--target auto|aegyce|local] [--dir <DIR>] [--json]
```

| Argument / Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `<AGENT_ID>` | Yes | — | Repository UID, full local source ID or unambiguous package slug. |
| `--target <TARGET>` | No | `auto` | `auto`, `aegyce`, or `local`. |
| `--dir <DIR>` | No | `~/.local/share/agt` | Local managed directory override. |
| `--json` | No | `false` | Emit structured JSON output. |

---

## `agt init`

Scaffold a clean, spec-compliant `.agt` source directory ready to pack immediately.

```bash
agt init <DIR> --name <SLUG> [--namespace <NS>] \
  [--display-name <NAME>] \
  [--kind general|collaboration|domain] \
  [--python 3.11|3.12|3.13|3.14]
```

| Argument / Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `<DIR>` | Yes | — | Target directory to create or populate (must be empty; must not be a symlink). |
| `--name <SLUG>` | Yes | — | Lowercase kebab-case package name (`[a-z0-9-]`). |
| `--namespace <NS>` | No | Short hostname | Lowercase letters, digits and hyphens. An explicit value takes precedence. `system` is reserved. |
| `--display-name <NAME>` | No | Title-cased `--name` | Human-readable display name written to `agent.toml` and starter files. |
| `--kind <KIND>` | No | `domain` | Keep the default `domain` for Marketplace submissions. The built-in Aesy and Aeco agents use `general` and `collaboration`, respectively. |
| `--python <MINOR>` | No | `3.12` | Managed Python minor version (`3.11`, `3.12`, `3.13`, or `3.14`). |

Generated files: `agent.toml`, `rules/AGENT.md`, `skills/starter/SKILL.md`, `knowledge/index.toml`, `knowledge/overview.md`, `memory/schema.toml`, `assets/icon.svg`, `README.md`, `LICENSE`, and `COMMERCIAL-LICENSE.md`.

---

## `agt pack`

Validate an agent source tree, compile `META-INF/descriptor.pb`, compute `META-INF/manifest.json`, and emit a deterministic unsigned `.agt` archive.

```bash
agt pack <SOURCE_DIR> --output <FILE.agt> [--version <X.Y>]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `<SOURCE_DIR>` | Yes | Agent source directory containing `agent.toml`. |
| `--output <FILE.agt>` | Yes | Output path for the packed `.agt` archive (written atomically). |
| `--version <X.Y>` | No | Optional two-part `X.Y` version override (defaults to `version` in `agent.toml`). |

Example:

```bash
agt pack ./my-agent --output my-agent-1.0.agt
```

---

## `agt sign`

Attach a detached RFC 5652 CMS Ed25519 signature (`META-INF/signature.cms`), publisher certificate (`META-INF/signer.der`), and optional intermediate CA chain (`META-INF/chain/01.der..`) to an existing `.agt` archive.

```bash
agt sign <FILE.agt> --cert <SIGNER.pem> --key <SIGNER.key> \
  [--chain <CHAIN.pem>] \
  [--output <SIGNED.agt>]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `<FILE.agt>` | Yes | Input `.agt` archive path. |
| `--cert <SIGNER.pem>` | Yes | Publisher end-entity X.509 certificate (PEM or DER; Ed25519 with `digitalSignature`, `codeSigning`, and SAN URI `urn:aegyce:publisher:<namespace>`). |
| `--key <SIGNER.key>` | Yes | Matching Ed25519 PKCS#8 private key (PEM or DER). |
| `--chain <CHAIN.pem>` | No | Optional intermediate CA chain (1–8 `CA:TRUE` certificates in PEM or a single DER certificate). |
| `--output <SIGNED.agt>` | No | Output path for the signed archive (overwrites `<FILE.agt>` atomically if omitted). |

---

## `agt verify`

Verify archive format, payload SHA-256 digests, security guards, byte-for-byte `META-INF/descriptor.pb` equivalence, detached CMS Ed25519 signature (when signed), and optional trust-directory validation.

```bash
agt verify <FILE.agt>... [--trust-dir <DIR>] [--json]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `<FILE.agt>...` | Yes | One or more `.agt` archives to verify. |
| `--trust-dir <DIR>` | No | Trust directory containing `publishers.pem` and optional `revocations.pem` and `policy.json`. Unsigned packages fail when `--trust-dir` is given. |
| `--json` | No | Emit structured JSON output (single object for one file; JSON array for multiple files). |

### JSON Output Schema

```json
{
  "valid": true,
  "agent_id": "aesy",
  "agent_version": "1.0",
  "source_namespace": "aegyce",
  "source_name": "aesy",
  "archive_size": 48120,
  "large_package_risk": false,
  "descriptor_sha256": "64-hex-sha256",
  "tree_sha256": "64-hex-sha256",
  "signed": true,
  "trust_verified": true,
  "certified_namespace": true
}
```

---

## `agt inspect`

Read `META-INF/manifest.json` and `META-INF/descriptor.pb` directly without unpacking or executing any package files.

```bash
agt inspect <FILE.agt>... [--json]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `<FILE.agt>...` | Yes | One or more `.agt` archives to inspect. |
| `--json` | No | Emit structured JSON output. |

### JSON Output Schema

```json
{
  "agent_id": "aesy",
  "name": "Aesy",
  "kind": "general",
  "agent_version": "1.0",
  "summary": "Built-in general-purpose Aegyce agent...",
  "source_namespace": "aegyce",
  "source_name": "aesy",
  "python_minor": "3.12",
  "python_dependencies": [],
  "skills": ["general-analysis", "gongwen-drafting"],
  "tools": ["py-exec"],
  "mcp_servers": [],
  "hooks": [],
  "knowledge": ["overview"],
  "permissions": ["knowledge.read", "memory.read"],
  "memory_schema": {
    "schema_version": 1,
    "fields": 4
  },
  "archive_size": 48120,
  "uncompressed_size": 124900,
  "large_package_risk": false,
  "descriptor_sha256": "64-hex-sha256",
  "tree_sha256": "64-hex-sha256",
  "entry_count": 28,
  "signature_status": "signed"
}
```

---

## `agt unpack`

Validate an `.agt` archive (and optionally verify its signature against a trust directory) and safely extract its payload files (excluding `META-INF/`) into a clean output directory.

```bash
agt unpack <FILE.agt> --output <DIR> [--verify-trust-dir <DIR>]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `<FILE.agt>` | Yes | Input `.agt` archive path. |
| `--output <DIR>` | Yes | Clean target directory to unpack payload files into (created if absent; fails if non-empty or a symlink). |
| `--verify-trust-dir <DIR>` | No | Verify publisher certificate chain, CRLs, and policy against `<DIR>` before writing any output files. |

Example:

```bash
agt unpack aesy-1.0.agt --output ./aesy-1.0 --verify-trust-dir ./trust
```

## Related Documentation

- [Back to README](../README.md)
- [`.agt` Package Format Specification](spec.md)
