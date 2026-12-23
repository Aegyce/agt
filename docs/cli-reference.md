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
