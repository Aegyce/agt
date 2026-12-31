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

## 软件源配置文件

`agt` 采用类DNF的分层配置体系（优先级由低到高）：

1. **内置默认源（`official`）**：仅当系统与用户目录均未定义 `id = "official"` 时启用。主地址为 `https://marketplace.aegyce.com/catalog.json`，备选地址为 `https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/catalog.json`，`priority = 10`。
2. **系统级配置**：`/etc/agt/agt.toml` 与 `/etc/agt/repos.d/*.toml`（按文件名字典序加载；Aegyce OS出厂预置 `/etc/agt/agt.toml` 与 `/etc/agt/repos.d/official.toml`）。
3. **用户级配置**：`${XDG_CONFIG_HOME:-~/.config}/agt/config.toml` 与 `${XDG_CONFIG_HOME:-~/.config}/agt/repos.d/*.toml`。同 `id` 的用户源会干净覆盖系统源，设置 `enabled = false` 可禁用对应系统源。
4. **命令行覆盖**：`--catalog <URL_OR_PATH>`、`--repo <ID>`、`--trust-dir <DIR>` 与 `--target <TARGET>`。

### 全局配置（`agt.toml` / `config.toml`）

```toml
default_target = "auto" # auto | aegyce | local
timeout_secs = 60       # 1..=600
strict_official_only = false
trust_dir = "/etc/aegyce-runtime/publishers" # 可选
```

### 软件源定义（`repos.d/<id>.toml`）

```toml
id = "official" # [a-z0-9][a-z0-9._-]{0,63}
name = "Aegyce Official Marketplace"
enabled = true
priority = 10   # 0..=9999，数值越小优先级越高
urls = [
  "https://marketplace.aegyce.com/catalog.json",
  "https://raw.githubusercontent.com/Aegyce/aegyce-marketplace/main/catalog.json",
]
trust_dir = "/etc/aegyce-runtime/publishers" # 可选，单源独立信任目录
```

远程地址仅允许无凭据HTTPS（`https://...`）；本地开发调试可使用本地 `catalog.json` 文件路径。

---

## `agt repo`

管理用户级（`~/.config/agt/repos.d/`）或系统级（`--system`，`/etc/agt/repos.d/`）软件源配置。

```bash
agt repo list [--json]
agt repo add <ID> <URL_OR_PATH> [--name <NAME>] [--priority <N>] [--trust-dir <DIR>] [--fallback-url <URL>]... [--system] [--json]
agt repo remove <ID> [--system] [--json]
agt repo enable <ID> [--system] [--json]
agt repo disable <ID> [--system] [--json]
```

| 子命令 | 说明 |
| --- | --- |
| `list` | 按 `(priority, id)` 升序列出全部已解析软件源，展示启用状态、优先级、来源层级（`builtin`/`system`/`user`）、地址列表及可选 `trust_dir`。 |
| `add` | 校验并原子写入 `repos.d/<id>.toml`（支持重复传入 `--fallback-url`）。 |
| `remove` | 移除用户级（或 `--system` 系统级）`repos.d/` 中的软件源配置。 |
| `enable` / `disable` | 启用或禁用软件源；用户级禁用系统源时自动写入用户覆盖配置，不改动 `/etc/agt`。 |

---

## `agt install`

运行`agt install aegyce@app-compat`安装Aegyce发布的AppCompat。agt默认按优先级查找软件源，安装首个匹配源中的最新版本。要安装1.0版，运行`agt install aegyce@app-compat -v 1.0`。`-v 1.0`也可写作`--pkg-version 1.0`。查看工具自身版本用`agt --version`。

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

| 参数 / 选项 | 必需 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<SPEC>` | 是 | — | `<发布者命名空间>@<包名>`、可唯一定位的包名、仓库UID或本地`.agt`文件路径。 |
| `-v`、`--pkg-version <X.Y>` | 否 | 首个匹配源中的最新版 | 指定确切版本。安装本地文件或使用`<agent_uid>@<X.Y>`、`<package_slug>@<X.Y>`时不能再加此选项。 |
| `--catalog <URL_OR_PATH>` | 否 | 已配置软件源 | 显式无凭据HTTPS目录地址或本地 `catalog.json` 路径（不可与 `--repo` 同时使用）。 |
| `--repo <ID>` | 否 | 全部启用源 | 仅查询指定的已启用软件源ID，否则按 `(priority, id)` 升序依次查询与回退。 |
| `--trust-dir <DIR>` | 否 | 自动解析 | 显式信任目录（包含 `publishers.pem` 及可选 `revocations.pem`、`policy.json`），优先级高于单源 `trust_dir`、全局 `trust_dir`、`/etc/aegyce-runtime/publishers/` 与编译内置官方根证书。 |
| `--target <TARGET>` | 否 | 配置文件 `default_target`（默认 `auto`） | `auto` 自动检测本机Aegyce OS运行时（`AEGYCE_CLI_BIN` 或 `/run/aegyce-runtime-access-portal/login.sock` 与 `/usr/bin/aegyce`），检测到则移交 `aegyce agent install <abs.agt>`，否则安装至本地托管目录；`aegyce` 强制移交运行时；`local` 强制本地独立安装。 |
| `--dir <DIR>` | 否 | `~/.local/share/agt` | 独立安装根目录。`registry.json`记录当前版本和内容路径。 |
| `--allow-unsigned` | 否 | `false` | 允许在通过全部归档完整性与安全守卫校验后试装未签名或未认证的**本地** `.agt` 开发包。在 `aegyce` 模式下会自动向 `aegyce agent install` 透传 `--allow-unsigned`，并须由本机控制台管理员输入密码确认（严禁SSH远程批准）。远程源安装与已吊销证书永不放行。 |
| `--dry-run` | 否 | `false` | 执行解析、下载、SHA-256核验与信任链校验，但不写入磁盘也不调用 `aegyce`。 |
| `--json` | 否 | `false` | 输出结构化JSON（适用于本地模式或 `--dry-run`）。 |

远程软件源安装始终强制仅允许无凭据HTTPS、严格限制元数据下载大小（目录与信任文件`<= 2 MiB`），归档采用流式下载且不设人为硬体积上限，同时核对精确SHA-256，并离线验证完整RFC 5280证书链、CRL吊销列表、`revoked_keys`与`certified`命名空间策略；网络拉取永远不会替换编译内置根证书，且严格禁止任何远程未签名包。当归档体积大于`0.5 GiB`（`512 MiB` / `536,870,912`字节）时，`agt install`、`agt verify`与`agt inspect`会显式提示超大型包风险、精确体积及声明的`large_package_reason`说明。

### 安装已下载的文件

从认证仓库的Release页面下载签名包。可以先用`agt verify`查看发布者和认证结果，再直接安装。

```bash
agt verify ./app-compat-1.0.agt --json
agt install ./app-compat-1.0.agt
```

安装会重新验签。文件改名或复制到另一台机器后，发布者和来源ID仍取自包内清单。已登记的来源沿用源码仓库的UID和目录。无需解包，也无需加`--allow-unsigned`。

`agt verify`可离线工作。直接安装文件时优先使用本机已有的认证策略和吊销列表，缺少缓存时使用随工具发布的公开资料。签名有效但随附策略尚未收录发布者时，独立版会尝试联网刷新。从在线目录安装时也会刷新验签资料。离线结果只反映本机已知的认证和吊销状态。可通过`--trust-dir`指定从可信渠道取得的新资料。Aegyce OS使用系统管理的信任目录。

### 发布者与更新

`AppCompat @aegyce`中的后缀表示包内发布者。原生表示通过官方验签和认证的Aegyce智能体，第三方认证表示完成认证的其他发布者。其余包标为未认证。自定义信任根可以验证私有包，不能授予官方身份。

独立安装按来源隔离。AppCompat的路径形如`agents/github/aegyce/agent-app-compat/1-0/<归档摘要>/`。无仓库记录的本地包使用`agents/local/<来源ID>/1-0/<归档摘要>/`。不同发布者可以使用相同名称。同一发布者不能在多个仓库重复使用包标识或显示名。

明确安装同一来源的更高版本或同一版本的新内容时，系统先核验发布者、签名和来源。同版更新必须通过信任校验。新任务使用新内容，在途任务沿用原内容。更新失败时原安装保持可用。

---

## `agt search`

运行`agt search aegyce@app-compat`按发布者和包名精确查找。多个发布者使用相同包名时，即使指定了版本，安装命令也要写明发布者。目录中的`package_slug`对应包内的`agent_id`。

仓库UID（`agent_uid`）取规范化源码仓库地址的SHA-256摘要前16位小写十六进制字符。单独输入这种格式的值时，agt按仓库UID查找。

使用发布镜像时，`source_repository`决定仓库身份，`repository`指向发布资产。安装时还会核对归档的发布者命名空间、`agent_source_id`、版本和包名。

按`(priority, id)`升序查询已启用的软件源。可用`--repo`或`--catalog`指定单个源。

```bash
agt search [QUERY...] [--catalog <URL_OR_PATH>] [--repo <ID>] [--json]
```

| 参数 / 选项 | 必需 | 说明 |
| --- | --- | --- |
| `[QUERY...]` | 否 | 按空格分隔`<发布者命名空间>@<包名>`、`@<命名空间>`、UID或关键词，结果须匹配所有查询词。 |
| `--catalog <URL_OR_PATH>` | 否 | 显式无凭据HTTPS目录地址或本地 `catalog.json` 路径。 |
| `--repo <ID>` | 否 | 仅检索指定已启用软件源ID。 |
| `--json` | 否 | 输出结构化JSON（`{"catalog": "...", "repos": [...], "count": N, "agents": [...]}`）。 |

---

## `agt list`

列出已安装的 Agent。检测到 Aegyce 运行时则自动委托 `<aegyce_bin> agent list [--json]`，否则读取本地托管目录的 `registry.json`。

```bash
agt list [--target auto|aegyce|local] [--dir <DIR>] [--json]
```

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `--target <TARGET>` | `auto` | `auto`、`aegyce` 或 `local`。 |
| `--dir <DIR>` | `~/.local/share/agt` | 本地独立托管目录覆盖路径。 |
| `--json` | `false` | 输出结构化 JSON。 |

---

## `agt remove`

用`agt list`确认UID或来源ID，再移除对应的独立安装目录和`registry.json`中的记录。在 Aegyce OS 运行时模式下会拒绝直接修改系统托管的 Agent，并提示通过 `aegyce`（`/agents`）管理以维护系统不可变与审计边界。

```bash
agt remove <AGENT_ID> [--target auto|aegyce|local] [--dir <DIR>] [--json]
```

| 参数 / 选项 | 必需 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<AGENT_ID>` | 是 | — | 仓库UID、本地包的完整来源ID或可唯一定位的包名。 |
| `--target <TARGET>` | 否 | `auto` | `auto`、`aegyce` 或 `local`。 |
| `--dir <DIR>` | 否 | `~/.local/share/agt` | 本地独立托管目录覆盖路径。 |
| `--json` | 否 | `false` | 输出结构化 JSON。 |

---

## `agt init`

初始化一个符合 `.agt` 规范、可直接执行 `agt pack` 的干净源码目录。

```bash
agt init <DIR> --name <SLUG> [--namespace <NS>] \
  [--display-name <NAME>] \
  [--kind general|collaboration|domain] \
  [--python 3.11|3.12|3.13|3.14]
```

| 参数 / 选项 | 必需 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `<DIR>` | 是 | — | 目标目录（不存在时自动创建；若已存在则必须为空目录且不能是符号链接）。 |
| `--name <SLUG>` | 是 | — | 小写连字符格式的能力包名称（`[a-z0-9-]`）。 |
| `--namespace <NS>` | 否 | 当前短主机名 | 小写字母、数字和连字符。显式指定时使用该值，`system`为保留名。 |
| `--display-name <NAME>` | 否 | `--name` 转标题格式 | 写入 `agent.toml` 与模板文件的可读显示名称。 |
| `--kind <KIND>` | 否 | `domain` | 开发者上架时保留默认的`domain`。官方内置的Aesy和Aeco分别使用`general`和`collaboration`。 |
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

先完整校验 `.agt` 归档（以及可选信任目录验签），再将包内文件（不含 `META-INF/`）安全解包至干净目录。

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
