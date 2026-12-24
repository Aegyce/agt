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

## `agt install`

Install an agent from the official marketplace catalog (`<agent_id>` or `<agent_id>@<X.Y>`) or from a local `.agt` archive path.

```bash
agt install <SPEC> \
  [--catalog <URL_OR_PATH>] \
  [--trust-dir <DIR>] \
  [--target auto|aegyce|local] \
  [--dir <DIR>] \
  [--allow-uncertified] \
  [--dry-run] \
  [--json]
```

| Argument / Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `<SPEC>` | Yes | — | `<agent_id>`, `<agent_id>@<X.Y>`, or path to a local `.agt` file. |
| `--catalog <URL_OR_PATH>` | No | `https://aegyce.com/marketplace/catalog.json` | Credential-free HTTPS catalog URL or local `catalog.json` path (falls back to `https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/catalog.json` when omitted). |
| `--trust-dir <DIR>` | No | Auto-resolved | Explicit trust directory (`publishers.pem`, optional `revocations.pem` and `policy.json`). Overrides system `/etc/aegyce-runtime/publishers/` and the compiled-in official root CA. |
| `--target <TARGET>` | No | `auto` | `auto` detects an active Aegyce OS runtime (`AEGYCE_CLI_BIN` or `/run/aegyce-runtime-access-portal/login.sock` + `/usr/bin/aegyce`) and delegates to `aegyce agent install <abs.agt>`, otherwise installs into the local managed directory. `aegyce` forces runtime handoff; `local` forces standalone local installation. |
| `--dir <DIR>` | No | `~/.local/share/agt` | Local managed directory override (`agents/<agent_id>/<version>/` + `registry.json`). |
| `--allow-uncertified` | No | `false` | Permit installing unsigned or self-signed local `.agt` files in `local` mode (marketplace installs and revoked certificates are never bypassed). |
| `--dry-run` | No | `false` | Resolve, download, and verify integrity and trust without modifying disk or invoking `aegyce`. |
| `--json` | No | `false` | Emit structured JSON output (in local mode or `--dry-run`). |

Marketplace installs enforce credential-free HTTPS, bounded transfer sizes (`<= 2 MiB` catalog/trust, `<= 35 MiB` archive), exact SHA-256 verification against `catalog.json`, and full offline RFC 5280 certificate chain, CRL, `revoked_keys`, and `certified` namespace verification. Network fetches never replace the compiled-in root CA certificate.

---

## `agt search`

Query the marketplace catalog and filter entries by free text, `kind:<kind>`, or `@<namespace>`.

```bash
agt search [QUERY...] [--catalog <URL_OR_PATH>] [--kind general|collaboration|domain] [--json]
```

| Argument / Flag | Required | Description |
| --- | --- | --- |
| `[QUERY...]` | No | Optional whitespace-separated filter tokens (`text`, `kind:<kind>`, or `@<namespace>`). |
| `--catalog <URL_OR_PATH>` | No | Credential-free HTTPS catalog URL or local `catalog.json` path. |
| `--kind <KIND>` | No | Filter by agent kind (`general`, `collaboration`, or `domain`). |
| `--json` | No | Emit structured JSON output (`{"catalog": "...", "count": N, "agents": [...]}`). |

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

Remove a locally installed agent (`agents/<agent_id>` and its entry in `registry.json`). When targeting an active Aegyce OS runtime, `agt remove` refuses to mutate system-managed agents and directs users to manage them via `aegyce` (`/agents`).

```bash
agt remove <AGENT_ID> [--target auto|aegyce|local] [--dir <DIR>] [--json]
```

| Argument / Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `<AGENT_ID>` | Yes | — | Agent identifier slug to remove. |
| `--target <TARGET>` | No | `auto` | `auto`, `aegyce`, or `local`. |
| `--dir <DIR>` | No | `~/.local/share/agt` | Local managed directory override. |
| `--json` | No | `false` | Emit structured JSON output. |

---

## `agt init`

Scaffold a clean, spec-compliant `.agt` source directory ready to pack immediately.

```bash
agt init <DIR> --name <SLUG> --namespace <NS> \
  [--display-name <NAME>] \
  [--kind general|collaboration|domain] \
  [--python 3.11|3.12|3.13|3.14]
```

| Argument / Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `<DIR>` | Yes | — | Target directory to create or populate (must be empty; must not be a symlink). |
| `--name <SLUG>` | Yes | — | Lowercase kebab-case package name (`[a-z0-9-]`). |
| `--namespace <NS>` | Yes | — | Lowercase kebab-case publisher namespace (`system` is reserved). |
| `--display-name <NAME>` | No | Title-cased `--name` | Human-readable display name written to `agent.toml` and starter files. |
| `--kind <KIND>` | No | `domain` | Agent classification: `general`, `collaboration`, or `domain`. |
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
