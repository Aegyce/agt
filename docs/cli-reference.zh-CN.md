# `agt` 命令行参考手册

[![简体中文（当前）](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-8C2F39?style=flat-square)](cli-reference.zh-CN.md) [![English (available)](https://img.shields.io/badge/English-555555?style=flat-square)](cli-reference.md)

**`agt`** `1.0` 的完整命令行参数、行为与 JSON 输出说明。

## 全局选项

| 选项 | 说明 |
| --- | --- |
| `-h`, `--help` | 显示命令行帮助信息。 |
| `-V`, `--version` | 输出两位版本号（`agt 1.0`）。 |

执行成功返回退出码 `0`；发生格式校验、密码学验签或 I/O 错误时返回非零退出码（`1`），并在标准错误输出（`stderr`）打印诊断信息。

---

## `agt init`

初始化一个符合 `.agt` 规范、可直接执行 `agt pack` 的干净源码目录。

```bash
agt init <DIR> --name <SLUG> --namespace <NS> \
  [--display-name <NAME>] \
  [--kind general|collaboration|domain] \
  [--python 3.11|3.12|3.13|3.14]
```

| 参数 / 选项 | 必需 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<DIR>` | 是 | — | 目标目录（不存在时自动创建；若已存在则必须为空目录且不能是符号链接）。 |
| `--name <SLUG>` | 是 | — | 小写连字符格式的能力包名称（`[a-z0-9-]`）。 |
| `--namespace <NS>` | 是 | — | 小写连字符格式的发布者命名空间（`system` 保留禁用）。 |
| `--display-name <NAME>` | 否 | `--name` 转标题格式 | 写入 `agent.toml` 与模板文件的可读显示名称。 |
| `--kind <KIND>` | 否 | `domain` | Agent 类型：`general`、`collaboration` 或 `domain`。 |
| `--python <MINOR>` | 否 | `3.12` | 受控 Python 次版本号（`3.11`、`3.12`、`3.13` 或 `3.14`）。 |

默认生成：`agent.toml`、`rules/AGENT.md`、`skills/starter/SKILL.md`、`knowledge/index.toml`、`knowledge/overview.md`、`memory/schema.toml`、`assets/icon.svg`、`README.md`、`LICENSE` 与 `COMMERCIAL-LICENSE.md`。

---

## `agt pack`

校验 Agent 源码目录，编译 `META-INF/descriptor.pb`，计算 `META-INF/manifest.json`，并输出确定性未签名 `.agt` 归档。

```bash
agt pack <SOURCE_DIR> --output <FILE.agt> [--version <X.Y>]
```

| 参数 / 选项 | 必需 | 说明 |
| --- | --- | --- |
| `<SOURCE_DIR>` | 是 | 包含 `agent.toml` 的 Agent 源码目录。 |
| `--output <FILE.agt>` | 是 | 输出 `.agt` 归档路径（原子写入）。 |
| `--version <X.Y>` | 否 | 可选两位 `X.Y` 版本覆盖值（默认读取 `agent.toml` 中的 `version`）。 |

示例：

```bash
agt pack ./my-agent --output my-agent-1.0.agt
```

---

## `agt sign`

为已有 `.agt` 归档附加分离式 RFC 5652 CMS Ed25519 签名（`META-INF/signature.cms`）、发布者证书（`META-INF/signer.der`）以及可选中间 CA 证书链（`META-INF/chain/01.der..`）。

```bash
agt sign <FILE.agt> --cert <SIGNER.pem> --key <SIGNER.key> \
  [--chain <CHAIN.pem>] \
  [--output <SIGNED.agt>]
```

| 参数 / 选项 | 必需 | 说明 |
| --- | --- | --- |
| `<FILE.agt>` | 是 | 输入 `.agt` 归档路径。 |
| `--cert <SIGNER.pem>` | 是 | 发布者叶子 X.509 证书（PEM 或 DER；Ed25519 公钥，具备 `digitalSignature`、`codeSigning` 与 SAN URI `urn:aegyce:publisher:<namespace>`）。 |
| `--key <SIGNER.key>` | 是 | 与证书匹配的 Ed25519 PKCS#8 私钥（PEM 或 DER）。 |
| `--chain <CHAIN.pem>` | 否 | 可选中间 CA 证书链（1 至 8 张 `CA:TRUE` 证书，支持 PEM 或单张 DER）。 |
| `--output <SIGNED.agt>` | 否 | 已签名归档输出路径（省略时原子覆盖输入文件）。 |

---

## `agt verify`

校验 `.agt` 归档格式、逐文件 SHA-256 摘要、安全守卫、`META-INF/descriptor.pb` 字节级一致性、分离式 CMS Ed25519 签名（如已签名）以及可选信任目录校验。

```bash
agt verify <FILE.agt>... [--trust-dir <DIR>] [--json]
```

| 参数 / 选项 | 必需 | 说明 |
| --- | --- | --- |
| `<FILE.agt>...` | 是 | 一个或多个待校验 `.agt` 归档。 |
| `--trust-dir <DIR>` | 否 | 信任目录（包含 `publishers.pem` 及可选 `revocations.pem`、`policy.json`）；指定该参数时未签名包将直接失败。 |
| `--json` | 否 | 输出结构化 JSON（单文件输出单个对象，多文件输出 JSON 数组）。 |

### JSON 输出结构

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

免解包直接读取 `META-INF/manifest.json` 与 `META-INF/descriptor.pb`，不执行任何包内脚本。

```bash
agt inspect <FILE.agt>... [--json]
```

| 参数 / 选项 | 必需 | 说明 |
| --- | --- | --- |
| `<FILE.agt>...` | 是 | 一个或多个待查看 `.agt` 归档。 |
| `--json` | 否 | 输出结构化 JSON。 |

### JSON 输出结构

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

先完整校验 `.agt` 归档（以及可选信任目录验签），再将正文文件（不含 `META-INF/`）安全解包至干净目录。

```bash
agt unpack <FILE.agt> --output <DIR> [--verify-trust-dir <DIR>]
```

| 参数 / 选项 | 必需 | 说明 |
| --- | --- | --- |
| `<FILE.agt>` | 是 | 输入 `.agt` 归档路径。 |
| `--output <DIR>` | 是 | 解包输出目录（不存在时创建；若非空或为符号链接则拒绝写入）。 |
| `--verify-trust-dir <DIR>` | 否 | 写入任何文件前先对照 `<DIR>` 验证发布者证书链、CRL 与策略。 |

示例：

```bash
agt unpack aesy-1.0.agt --output ./aesy-1.0 --verify-trust-dir ./trust
```

## 相关文档

- [返回 README 首页](../README.zh-CN.md)
- [`.agt` 能力包格式规范](spec.zh-CN.md)
