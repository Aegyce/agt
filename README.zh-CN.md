# agt

[![简体中文（当前）](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-8C2F39?style=flat-square)](README.zh-CN.md) [![English (available)](https://img.shields.io/badge/English-555555?style=flat-square)](README.md)

**`agt`**（`1.0`）是独立、零守护进程的纯 Rust 命令行工具与库，用于检索、安装、管理、创建、打包、签名、验证、查看与安全解包 **Aegyce `.agt`** Agent 能力包（`format_version = "agt/1"`、`schema_version = "aegyce-agent/1"`）。

`agt` 强制禁用 `unsafe` 代码（`unsafe_code = "forbid"`），采用纯 Rust HTTPS 栈（`rustls` + `webpki-roots`），无需守护进程或外部 OpenSSL 运行时依赖即可在 Linux 与 macOS 运行；内置官方发布者根证书，并与 [Aegyce OS](https://github.com/Aegyce/Aegyce) `1.0` 保持字节级格式兼容。

## 核心能力

- **类DNF多源配置（`agt repo`）**：支持系统级（`/etc/agt/agt.toml`、`/etc/agt/repos.d/*.toml`）与用户级（`~/.config/agt/config.toml`、`~/.config/agt/repos.d/*.toml`）多源配置与 `agt repo list|add|remove|enable|disable` 管理。按 `priority` 升序（其次 `id`）依次查询与回退，支持单源多备选URL、每源独立 `trust_dir` 以及用户级覆盖与禁用（`enabled = false`）。
- **市场检索（`agt search`）**：用UID、关键词或`@<命名空间>`查找智能体。默认查询全部启用源，也可用`--repo <id>`或`--catalog <url|path>`指定单个源。
- **验签安装（`agt install`）**：用`agt search`确认来源仓库和UID。支持按`<agent_uid>`、`<agent_uid>@<X.Y>`或本地`.agt`文件安装。远程源安装始终强制校验精确SHA-256摘要与完整离线X.509证书链、CRL吊销列表、`revoked_keys` 及 `certified` 命名空间策略（严禁远程未签名包）；检测到Aegyce OS运行时后自动安全移交 `aegyce agent install`，否则解包至本地托管目录（`~/.local/share/agt`）。本地开发未签名 `.agt` 包在通过全部完整性与安全守卫校验后，可显式使用 `--allow-unsigned` 试装（在Aegyce OS上同时须经本机控制台管理员密码确认）。
- **已装清单与移除（`agt list`、`agt remove`）**：查看已安装的 Agent（在 Aegyce OS 上自动委托 `aegyce agent list`，独立环境读取本地 `registry.json`），并支持移除本地独立安装的 Agent。
- **初始化脚手架（`agt init`）**：一键生成符合规范、可直接打包的 `.agt` 源码目录。
- **确定性打包（`agt pack`）**：编译无压缩存储的 `META-INF/descriptor.pb`，生成规范化 `META-INF/manifest.json`（含 `tree_sha256` 与 `descriptor_sha256`），并强制执行路径、权限、预编译二进制、私钥与 Python shebang 安全守卫。
- **密码学签名（`agt sign`）**：附加分离式 RFC 5652 CMS Ed25519 签名（`META-INF/signature.cms`）、发布者证书（`META-INF/signer.der`）以及可选中间证书链（`META-INF/chain/*.der`）。
- **完整性与信任链校验（`agt verify`）**：逐文件复算哈希与 `META-INF/descriptor.pb` 字节一致性，校验 Ed25519 CMS 签名，并按信任目录验证 RFC 5280 证书链、CRL 吊销列表与发布者策略。
- **免解包检查（`agt inspect`）**：直接读取 `META-INF/manifest.json` 与 `META-INF/descriptor.pb`，快速查看 Skill、工具、钩子、MCP 服务、Python 版本、权限与签名状态。
- **安全解包（`agt unpack`）**：先完成完整性与可选签名验证，再安全解压至干净目录（拒绝路径穿越、符号链接、预编译二进制与 ZIP 炸弹），方便在 Aegyce OS 之外审查或复用能力包内容。

## 安装方式

### 预编译二进制包

从[GitHub Releases](https://github.com/Aegyce/agt/releases/latest)下载对应平台的压缩包和同名`.sha256`文件。按平台校验并解压后，将`agt`放入`PATH`中的目录。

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

### 从源码编译

需要 Rust 工具链（`edition = "2024"`，Rust 1.85 及以上版本）：

```bash
git clone https://github.com/Aegyce/agt.git
cd agt
cargo build --release --locked
./target/release/agt --version
# agt 1.0
```

## 快速上手

### 管理多源配置（`agt repo`）与安装市场Agent

```bash
# 1. 查看全部已配置的软件源（/etc/agt/repos.d/*.toml与~/.config/agt/repos.d/*.toml）
agt repo list

# 2. 添加自定义高优先级源与备选镜像
agt repo add corp https://agents.example.com/catalog.json \
  --name "企业内部源" \
  --priority 5 \
  --fallback-url https://mirror.example.com/catalog.json \
  --trust-dir /etc/agt/trust/corp

# 3. 用户级禁用或重新启用系统源（以enabled=false覆盖，不改动/etc/agt）
agt repo disable official
agt repo enable official

# 4. 检索全部启用源（或通过--repo指定单源）
agt search
agt search codecraft @aegyce --repo official

# 5. 验签并安装官方Agent（自动识别Aegyce OS运行时，或在无运行时环境安装至~/.local/share/agt）
agt install 7c3067675264786c

# 6. 试装本地开发未签名.agt包
#    （始终执行完整ZIP、agent.toml、descriptor.pb与安全守卫校验；
#     在Aegyce OS上会自动透传--allow-unsigned，并须由本机控制台管理员密码确认）
agt install ./my-agent-1.0.agt --allow-unsigned

# 7. 查看已安装清单与移除本地独立安装的Agent
agt list
agt remove 7c3067675264786c --target local
```

### 构建、签名与验证 `.agt` 能力包

```bash
# 1. 初始化一个新的 .agt Agent 源码目录
agt init ./my-agent --name my-agent --namespace acme --python 3.12

# 2. 打包为确定性未签名 .agt 归档
agt pack ./my-agent --output my-agent-1.0.agt

# 3. 免解包查看元数据
agt inspect my-agent-1.0.agt

# 4. 校验归档完整性与编译态描述文件一致性
agt verify my-agent-1.0.agt

# 5. 使用 Ed25519 发布者证书与 PKCS#8 私钥签名
agt sign my-agent-1.0.agt \
  --cert publisher.pem \
  --key publisher.key \
  --output my-agent-1.0-signed.agt

# 6. 对照发布者信任目录（publishers.pem、revocations.pem、policy.json）验签
agt verify --trust-dir ./trust my-agent-1.0-signed.agt --json

# 7. 先验签后安全解包至干净目录，便于外部审查或复用
agt unpack my-agent-1.0-signed.agt --output ./unpacked-agent --verify-trust-dir ./trust
```

## 作为 Rust 库集成

在 Rust 项目中引入 `agt` 库即可直接完成 `.agt` 解析、打包、签名、验签、解包与市场安装：

```rust
use agt::archive::Archive;
use agt::crypto::{TrustStore, verify_archive_signature};

let bytes = std::fs::read("aesy-1.0.agt")?;
let archive = Archive::parse(&bytes)?;
let trust = TrustStore::from_dir(std::path::Path::new("trust"))?;
let outcome = verify_archive_signature(&archive, Some(&trust))?;
assert!(outcome.trust_verified);
```

## 文档

- [`.agt` 能力包格式规范](docs/spec.zh-CN.md) — 目录结构、`agent.toml` 字段、`META-INF/*` 元数据、安全守卫与签名规范。
- [`agt` 命令行参考手册](docs/cli-reference.zh-CN.md) — 全部子命令、选项参数、退出码与 JSON 输出字段说明。

## 生态与相关仓库

- **官方网站**：[aegyce.com](https://aegyce.com)
- **Aegyce 主项目**：[Aegyce/Aegyce](https://github.com/Aegyce/Aegyce)
- **官方 `.agt` 市场**：[Aegyce/aegyce-marketplace](https://github.com/Aegyce/aegyce-marketplace) — 官方 `.agt` 目录、校验锁定索引、公开验签根（`trust/`）与跨 AI 工具使用指南。
- **内置通用 Agent**：[Aegyce/agent-aesy](https://github.com/Aegyce/agent-aesy) — 已签名的 `aesy-1.0.agt` 能力包发布仓库。

## 许可协议

本仓库原创内容采用 [CC BY-NC 4.0](LICENSE) 许可协议。商业用途须另行取得[书面授权](COMMERCIAL-LICENSE.md)。
