# `.agt` 能力包格式规范（`agt/1`）

[![简体中文（当前）](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-8C2F39?style=flat-square)](spec.zh-CN.md) [![English (available)](https://img.shields.io/badge/English-555555?style=flat-square)](spec.md)

本文档定义 `agt` `1.0` 生成并校验的公开 **`.agt`** Agent 能力包格式（`format_version = "agt/1"`、描述清单 `schema_version = "aegyce-agent/1"`）。

## 1. 归档格式与确定性规则

`.agt`采用严格且确定性的ZIP 2.0子集（单个条目或归档偏移达到`4 GiB`时自动按规范切换为ZIP64）：

- **条目顺序**：全部正文负载路径按UTF-8字节字典序升序排列，随后`META-INF/*`元数据路径按UTF-8字节字典序升序排列。
- **规范化头字段**：统一使用UNIX版本标识`(3 << 8) | 20`（ZIP64条目为`(3 << 8) | 45`）、UTF-8文件名标志位（`1 << 11`）、清零DOS时间（`0x0000`）与固定DOS日期（`0x0021` / `1980-01-01`），除必需的规范`0x0001` ZIP64扩展字段外无其他扩展字段，且无归档注释。
- **权限位**：仅允许普通文件，且权限位限定为`0644`（只读）或`0755`（可执行脚本）；拒绝符号链接、硬链接、设备文件与空目录条目。
- **压缩方式**：
  - `META-INF/descriptor.pb`、`*.png`与`*.webp`必须使用ZIP Store无压缩（方法`0`）。
  - 其余条目使用Deflate压缩（方法`8`，压缩级别`6`）。
- **容量策略、超大型包风险提示与路径边界**：
  - **不设归档与解压内容硬体积上限**：`.agt`取消人为硬上限，打包、签名、查看、校验与解包均支持流式处理；内存解析缓存仍严格限制在`64 MiB`以内（超出时自动旁路缓存）。
  - **超大型包风险阈值（`> 0.5 GiB` / `512 MiB` / `536,870,912`字节）**：归档体积超过`512 MiB`时，`agt inspect`、`agt verify`、`agt install`及市场目录会展示显式风险标识与实际体积，并应在`agent.toml`中填写`large_package_reason`（市场`catalog.json`中当`size_bytes > 536,870,912`时强制要求提供非空说明）。
  - 最大条目数：`2,048`。
  - 单文件最大膨胀比：对解压后大于`1 MiB`的条目强制`100:1`上限，防范ZIP炸弹且不影响合法大体积不可压缩资产。
  - 单条路径最长`255`字节，仅允许`[A-Za-z0-9._-/]`，禁止以`.`开头的隐藏段、空段与禁用目录名。

## 2. 源码目录结构

`.agt` 源码目录按白名单分区组织：

| 路径 | 是否必需 | 允许权限 | 职责说明 |
| --- | --- | --- | --- |
| `agent.toml` | 是 | `0644` | 核心能力包描述清单（`aegyce-agent/1`）。 |
| `rules/AGENT.md` | 是 | `0644` | Agent 基础运行规则。 |
| `rules/conditional/*` | 否 | `0644` | 绑定阶段、意图、Skill 或路径通配符的条件规则（`.md`、`.yaml`、`.yml`、`.toml`、`.json`）。 |
| `skills/<id>/SKILL.md` | `domain` 类型必需 | `0644` | 模块化 Skill 说明（`<id>` 为小写 `[a-z0-9-]`）；可选同级 `references/`、`scripts/` 与 `assets/`。 |
| `knowledge/index.toml` | 使用 `knowledge/` 时必需 | `0644` | 内置知识文档索引（`knowledge/*` 支持 Markdown、JSON、YAML、TOML、CSV、TSV、TXT、SVG、PNG、WebP、SQLite）。 |
| `memory/schema.toml` | 使用 `memory/` 时必需 | `0644` | 结构化记忆字段定义（`schema_version = "aegyce-memory/1"`）；`shared = true` 时可在 `memory/shared/<id>.toml` 存放已脱敏共享记忆。 |
| `mcp/mcp.toml` | 使用 `mcp/` 时必需 | `0644` | 可选 MCP 服务端声明；随包附带的 Python 服务端脚本存放于 `mcp/servers/`。 |
| `hooks/*` | 否 | `0644` / `0755` | 可选生命周期钩子脚本（`pre_task`、`post_tool`、`pre_finish`）。 |
| `tools/<id>/tool.toml` | 否 | `0644` | 随包工具配方（`builder = "python" \| "cc" \| "cargo"`），仅允许源码文件，禁止预编译二进制。 |
| `scripts/*` | 否 | `0644` / `0755` | 公共辅助脚本及可选 Python `requirements.txt`。 |
| `assets/*` | 是（图标） | `0644` | 只读静态资源，包含 `agent.toml` 声明的 `icon`（`.svg`、`.png` 或 `.webp`）。 |
| `README.md` | 是 | `0644` | 能力包简介与使用说明。 |
| `LICENSE` | 是 | `0644` | 完整许可协议文本。 |
| `COMMERCIAL-LICENSE.md` | 否 | `0644` | 可选商业授权说明。 |

## 3. 版本号与标识约束

- **两位版本号（`X.Y`）**：Agent 版本号严格采用 `<major>.<minor>`（允许可选 `-<prerelease>` 与 `+<build>` 后缀，例如 `1.0`、`1.1`、`1.0-rc.1`）；直接拒绝 `1.0.0` 等三位格式。
- **短标识符（`source.namespace`、`source.name`、Skill ID、Tool ID、知识条目 ID、MCP 服务 ID）**：仅允许小写 ASCII 字母、数字与连字符（`[a-z0-9-]`，长度 `1..=96` 字节）；命名空间 `system` 保留禁用。
- **`agent_id`**：允许小写 ASCII 字母、数字及 `-`、`.`、`_`（长度 `1..=96` 字节，不能以 `.` 开头/结尾或含 `..`）；省略时默认取 `source.name`。

`agt init`在创建时记录发布者。省略`--namespace`时，`Desk-07.lab.example`生成`desk-07`。主机名为`aegyce`或`system`时添加`local-`前缀。主机名无法生成合法标识时，请显式指定命名空间。`agt pack`按源码中的`[source]`生成清单。来源ID绑定命名空间、包名和架构。显示名请直接填写名称，界面自动追加发布者后缀。

## 4. `agent.toml` 结构示例

开发者向智能体市场提交的包必须使用`kind = "domain"`。内置智能体中只有Aesy和Aeco分别使用`general`和`collaboration`。AppCompat是系统内置的原生领域专家。

```toml
schema_version = "aegyce-agent/1"
agent_id = "my-agent"
version = "1.0"
display_name = "My Agent"
summary = "简明描述该Agent的核心职责。"
# large_package_reason = "可选；归档超过0.5 GiB时的体积原因说明。"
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

## 5. `META-INF/` 元数据与编译态描述文件

打包阶段会在 `META-INF/` 下生成两份规范化元数据：

- **`META-INF/descriptor.pb`**（ZIP Store 无压缩存储）：将包内全部 TOML 配置（`agent.toml`、`tools/*/tool.toml`、`mcp/mcp.toml`、`knowledge/index.toml`、`memory/schema.toml`、`memory/shared/*.toml`）及 `toml_sources_sha256` 确定性编译为 Protobuf 3 二进制文件。验签时会根据包内 TOML 重新编译并要求字节级完全一致。
- **`META-INF/manifest.json`**（紧凑规范化 JSON）：
  - `format_version`：固定为 `"agt/1"`
  - `source`：`{ "namespace", "name", "architecture": "aegyce-agent-v1" }`
  - `agent_source_id`：紧凑 JSON `source` 的 SHA-256 十六进制摘要
  - `version`：两位 `X.Y` 版本字符串
  - `tree_sha256`：按路径升序拼接 `"<path>\0<mode:04o>\0<size>\0<sha256>\0"` 后计算的 SHA-256 摘要
  - `entries`：按路径升序排列的文件清单 `{ path, section, sha256, size, mode }`
  - `descriptor_sha256`：`META-INF/descriptor.pb` 的 SHA-256 十六进制摘要

## 6. 安全守卫规则

`agt pack`、`agt verify` 与 `agt unpack` 强制执行以下安全校验：

- **禁止预编译原生二进制与字节码**：拒绝 ELF（`\x7fELF`）、PE（`MZ`）、Mach-O、`ar` 静态库（`!<arch>\n`）魔数文件以及 `.so`、`.dll`、`.dylib`、`.exe`、`.o`、`.a`、`.pyc` 后缀文件。
- **禁止私钥与凭据**：拒绝 `.key`、`.pk8`、`.p8`、`.p12`、`.pfx` 文件以及正文含 `PRIVATE KEY-----` 或 `OPENSSH PRIVATE KEY` 的文件。
- **禁止运行环境残留目录**：拒绝 `venv`、`site-packages`、`__pycache__`、`node_modules`、`session`、`sessions`、`private`、`user-memory` 以及以 `.` 开头的隐藏目录或文件（如 `.venv`、`.git`）。
- **显式 Python 次版本 Shebang**：所有 `.py` 文件要么省略 `#!`，要么使用与 `[runtime.python].version` 一致的 `#!/usr/bin/env python3.<minor>`；禁止裸用 `python` 或 `python3`。
- **受限 MCP 环境变量**：MCP 的 `env` 与 `env_refs` 键名须符合 `[A-Z_][A-Z0-9_]*`，且不得覆盖 `AEGYCE_*`、`PYTHON*`、`LD_*`、`PATH`、`HOME`、`ENV`、`BASH_ENV`、`SHELLOPTS`、`IFS` 与 `GCONV_PATH`。
- **强制 HTTPS URL**：Python 源地址与 MCP 远程 URL 必须采用无内嵌凭据的 `https://`。

## 7. 密码学签名与信任链校验

已签名的 `.agt` 归档包含以下签名元数据：

- **`META-INF/signature.cms`**：分离式 RFC 5652 CMS `SignedData`（DER），对 `SHA-256(canonical_manifest.json)` 计算 SHA-512 `messageDigest`，并对规范化 DER `SET OF signedAttrs` 执行 Ed25519 签名。
- **`META-INF/signer.der`**：发布者叶子 X.509 v3 证书（DER），须同时满足：
  - `BasicConstraints` 为 `CA:FALSE`
  - 公钥算法为 Ed25519（`1.3.101.112`）
  - `KeyUsage` 包含 `digitalSignature`
  - `ExtendedKeyUsage` 包含 `codeSigning`
  - `SubjectAlternativeName` 包含 URI `urn:aegyce:publisher:<source.namespace>`
  - 处于有效期内
- **`META-INF/chain/01.der` .. `08.der`**（可选）：连续编号的中间 CA 证书（DER，`CA:TRUE`）。

`--trust-dir` 信任目录结构：

- **`publishers.pem`**（必需）：一个或多个受信任的发布者根 CA 证书（PEM）。
- **`revocations.pem`**（可选）：一个或多个 X.509 v2 CRL 吊销列表（PEM）；存在时要求验证链上每一级 CA 均具备有效、验签通过且在有效期内的 CRL，且各级证书未被吊销。
- **`policy.json`**（可选）：JSON 策略文件，声明 `certified` 认证命名空间列表及 `revoked_keys`（被吊销公钥 SubjectPublicKeyInfo DER 的 SHA-256 十六进制摘要）。

## 相关文档

- [返回 README 首页](../README.zh-CN.md)
- [`agt` 命令行参考手册](cli-reference.zh-CN.md)
