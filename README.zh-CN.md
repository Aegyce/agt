# agt

[![简体中文（当前）](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-8C2F39?style=flat-square)](README.zh-CN.md) [![English (available)](https://img.shields.io/badge/English-555555?style=flat-square)](README.md)

**agt**是管理Aegyce智能体包的命令行工具和Rust库。你可以用它安装智能体，也可以把自己的工具和技能打包成带签名的`.agt`文件。

- **安装前查看内容**。用`agt inspect`直接查看包中声明的工具和权限，无需解包。用`agt verify`校验文件完整性，并根据指定的信任目录验证发布者签名。
- **安装智能体**。用`agt search`找到来源仓库的UID，再把UID交给`agt install`。安装前，agt会对照目录校验下载的文件并核验发布者身份。
- **分享自己的智能体**。用`agt init`创建项目，用`agt pack`生成可复现的归档，再用`agt sign`签名。

命令行工具可在Linux和macOS上独立运行，无需常驻服务。在[Aegyce OS](https://github.com/Aegyce/Aegyce)上，agt可将安装交给系统处理。

[下载agt](https://github.com/Aegyce/agt/releases/latest) · [命令参考](docs/cli-reference.zh-CN.md) · [能力包格式](docs/spec.zh-CN.md)

## 安装方式

### 预编译二进制包

从[GitHub Releases](https://github.com/Aegyce/agt/releases/latest)下载对应平台的压缩包和同名`.sha256`文件。按平台校验并解压后，将`agt`放入`PATH`中的目录。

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

### 从源码编译

需要 Rust 工具链（`edition = "2024"`，Rust 1.85 及以上版本）：

```bash
git clone https://github.com/Aegyce/agt.git
cd agt
cargo build --release --locked
./target/release/agt --version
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

# 6. 直接安装从认证仓库下载的签名包
agt install ./app-compat-1.0.agt

# 7. 试装本地开发未签名.agt包
#    （始终执行完整ZIP、agent.toml、descriptor.pb与安全守卫校验；
#     在Aegyce OS上会自动透传--allow-unsigned，并须由本机控制台管理员密码确认）
agt install ./my-agent.agt --allow-unsigned

# 8. 查看已安装清单与移除本地独立安装的Agent
agt list
agt remove 7c3067675264786c --target local
```

### 构建、签名与验证 `.agt` 能力包

本地试用可省略`--namespace acme`。`agt init`会把当前计算机的短主机名写入`agent.toml`。公开发布前请填写自己的发布者命名空间。复制源码和安装归档不会改变发布者。

```bash
# 1. 初始化一个新的 .agt Agent 源码目录
agt init ./my-agent --name my-agent --namespace acme --python 3.12

# 2. 打包为确定性未签名 .agt 归档
agt pack ./my-agent --output my-agent.agt

# 3. 免解包查看元数据
agt inspect my-agent.agt

# 4. 校验归档完整性与编译态描述文件一致性
agt verify my-agent.agt

# 5. 使用 Ed25519 发布者证书与 PKCS#8 私钥签名
agt sign my-agent.agt \
  --cert publisher.pem \
  --key publisher.key \
  --output my-agent-signed.agt

# 6. 对照发布者信任目录（publishers.pem、revocations.pem、policy.json）验签
agt verify --trust-dir ./trust my-agent-signed.agt --json

# 7. 先验签后安全解包至干净目录，便于外部审查或复用
agt unpack my-agent-signed.agt --output ./unpacked-agent --verify-trust-dir ./trust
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
