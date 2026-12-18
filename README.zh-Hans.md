# lers

[![CI](https://github.com/NozdormuCDN/lers/actions/workflows/ci.yml/badge.svg)](https://github.com/NozdormuCDN/lers/actions/workflows/ci.yml)
[![Rust 1.99.0](https://img.shields.io/badge/rust-1.99.0-orange)](rust-toolchain.toml)
[![许可证：MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![standard-readme compliant](https://img.shields.io/badge/readme%20style-standard-brightgreen)](https://github.com/RichardLitt/standard-readme)
[![English](https://img.shields.io/badge/README-English-blue)](README.md)

> 用 Rust 编写的 ACME（RFC 8555）客户端与证书生命周期引擎，附带续期守护进程和 DNS-01 提供方

lers 从任何支持 ACME 的证书颁发机构（CA，例如 Let's Encrypt）申请、续期并部署 TLS 证书。它受 [lego](https://github.com/go-acme/lego) 启发，但并不是 lego 的移植：协议状态用类型状态（typestate）表示，输入先解析为经过校验的新类型（newtype），机密信息用完即清零，每个租户都要显式配置，因此一个进程就能服务多个账户和多个 CA。它可以完成 HTTP-01、TLS-ALPN-01 和 DNS-01 质询，在 CA 的续期信息（ARI）建议的时间续期；既能作为一次性命令运行，也能作为守护进程运行，守护进程还会部署续期得到的证书。

本仓库是一个 Cargo 工作区：`lers` 命令来自其中的 `lers-cli` crate，其背后的库 crate 都以 `lers-<部分>` 命名（见 [API](#api)），目前都还没有发布到 crates.io。

**状态：早期开发阶段。**

## 内容列表

- [安全](#安全)
- [背景](#背景)
- [安装](#安装)
  - [依赖](#依赖)
  - [更新](#更新)
- [用法](#用法)
  - [CLI](#cli)
  - [守护进程](#守护进程)
- [DNS 提供方](#dns-提供方)
- [默认密钥算法](#默认密钥算法)
- [Merkle 树证书](#merkle-树证书)
- [路线图](#路线图)
- [API](#api)
- [主要维护人员](#主要维护人员)
- [参与贡献方式](#参与贡献方式)
  - [开发门禁](#开发门禁)
  - [端到端测试](#端到端测试)
  - [添加 DNS 提供方](#添加-dns-提供方)
- [许可证](#许可证)

## 安全

lers 持有私钥和 API 凭据，并从设计上保证它们不会外泄：

- aws-lc-rs 是唯一的密码学后端。`cargo deny` 禁止引入 `openssl`、`openssl-sys`、`native-tls`、`rsa`（RUSTSEC-2023-0071）、`ring` 和 `rustls-pemfile`。
- 私钥、PEM 缓冲区、HMAC 密钥和各类凭据都保存在 `zeroize` / `secrecy` 类型中，它们的 `Debug` 输出会被脱敏。
- DNS 提供方的设置会被解析成一棵树，树中的字符串在释放时清零；每个提供方直接从这棵树反序列化自己的配置。错误信息会指出出错的设置项，但绝不重复它的值。凭据可以放在单独的文件中（`<key>_file`）；`ProviderRegistry` 从不读取这些文件，因此只有信任该配置的调用方才会解析它们。
- 库 crate 从不读取环境变量，所有配置都显式传入。Clippy 的 `disallowed-methods` 强制执行这一点；`ReqwestTransport` 也关闭了 reqwest 自动使用 `HTTPS_PROXY` 等代理设置的行为，只有 `TransportOptions::proxy` 指定了代理时才会经由代理。代理密码是 `SecretString`，CLI 只从文件中读取它。
- 整个工作区禁止 `unsafe_code`。`FsStore` 从一开始就以 `0o600` 权限创建私钥文件，因此不存在其他用户可读的时间窗口。

## 背景

ACME 让证书颁发机构能够确认客户端控制着某个域名，并在没有人工步骤的情况下为其签发证书。lers 的库 crate 覆盖了完整的签发流程：账户注册、订单、DNS-01 / HTTP-01 / TLS-ALPN-01 质询、最终确认（finalize）、下载、ARI、吊销和账户停用。`lers-core` 中的 `Issuer` 引擎沿着这条流程推进一个订单：复用仍然有效的授权，并发验证其余授权，遵从 `Retry-After`，并处理证书 profile、ARI 的 `replaces` 和备用证书链。`Renewer` 负责让证书保持有效：按 CA 的 `Retry-After` 指示获取 ARI，在建议的时间窗口内随机选一个时间续期，失败后退避，并把这些状态保存在存储中，重启后依然保留。

lers 构建在以下组件之上：[aws-lc-rs](https://github.com/aws/aws-lc-rs) 负责密码学，[rustls](https://github.com/rustls/rustls) 和 [reqwest](https://github.com/seanmonstar/reqwest) 负责 HTTPS，[hickory-resolver](https://github.com/hickory-dns/hickory-dns) 负责 DNS 查询，[tokio](https://tokio.rs) 负责 I/O。它的端到端测试针对 Let's Encrypt 的测试 CA [Pebble](https://github.com/letsencrypt/pebble) 运行：签发并续期证书，并验证全部三种质询类型，其中 DNS-01 通过 Pebble 的测试 DNS 服务器验证，HTTP-01 和 TLS-ALPN-01 则针对 `lers-solver` 中的独立服务器验证。

另请参阅 lers 实现的标准：

- [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555)：自动证书管理环境（ACME）
- [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737)：TLS-ALPN-01 质询
- [RFC 8738](https://www.rfc-editor.org/rfc/rfc8738)：IP 地址标识符
- [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773)：ACME 续期信息（ARI）
- [RFC 7807](https://www.rfc-editor.org/rfc/rfc7807)：HTTP API 的问题详情（problem details）
- [draft-ietf-acme-profiles](https://datatracker.ietf.org/doc/draft-ietf-acme-profiles/)：证书 profile
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)、[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) 和 [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)：证书和 JWS 中的 ML-DSA 密钥
- [draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) 和 [draft-ietf-tls-trust-anchor-ids](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/)：Merkle 树证书

## 安装

lers 用 Cargo 从源码构建：

```sh
git clone https://github.com/NozdormuCDN/lers.git
cd lers
cargo install --path crates/lers-cli --locked
```

这会把包含全部 DNS 提供方的 `lers` 二进制文件安装到 `~/.cargo/bin`。另有两个 cargo 特性可以启用更多功能：`ml-dsa` 支持 ML-DSA 证书密钥和账户密钥，`mtc` 支持 Merkle 树证书，例如 `cargo install --path crates/lers-cli --locked --features ml-dsa,mtc`。

### 依赖

- Linux 或 macOS。CLI 和 `FsStore` 只支持 Unix，因为它们依赖 POSIX 权限位、原子重命名和 Unix 信号。
- Rust 1.99.0，由 `rust-toolchain.toml` 为 rustup 选定；可以用 `rustup toolchain install 1.99.0` 安装。
- C 编译器，aws-lc-rs 用它构建 AWS-LC。不需要 CMake 和 Go。

### 更新

```sh
cd lers
git pull
cargo install --path crates/lers-cli --locked --force
```

## 用法

所有设置都来自命令行参数和显式指定的文件；lers 不读取任何环境变量。账户和证书保存在存储目录中：默认是当前目录下的 `.lers`，可以用 `--storage` 指定其他目录。

```sh
# 在 Let's Encrypt 的测试（staging）CA 注册账户。
lers account register --server letsencrypt-staging --email ops@example.com --accept-tos

# 通过内置的 HTTP-01 服务器（80 端口）签发证书。
lers cert issue -d example.com -d www.example.com

# 通过 DNS-01 和 Cloudflare API 签发通配符证书。
lers cert issue -d '*.example.com' --challenge dns --dns-provider cloudflare --dns-config cloudflare.toml

# 查看已保存的证书，然后续期到期的证书。
lers cert inspect
lers cert renew
```

`--webroot <DIR>` 改为把 HTTP-01 质询文件写到正在运行的 Web 服务器的文档根目录下，`--challenge alpn` 则在 443 端口完成 TLS-ALPN-01 质询。`cloudflare.toml` 保存 DNS 提供方的设置，这里是保存在单独文件中的 API 令牌：

```toml
api_token_file = "/etc/lers/cloudflare.token"
```

### CLI

```text
$ lers -h
Certificate lifecycle engine based on ACME (RFC 8555)

Usage: lers [OPTIONS] <COMMAND>

Commands:
  cert     Issue, renew, revoke and inspect certificates
  account  Register, query and deactivate ACME accounts
  dns      Inspect DNS providers
  daemon   Run as a daemon from a configuration file: issue, renew and deploy its certificates
  help     Print this message or the help of the given subcommand(s)

Options:
      --log-level <LEVEL>  Log level; logs are written to standard error [default: info] [possible values: error, warn, info, debug, trace]
  -h, --help               Print help (see more with '--help')
  -V, --version            Print version
```

| 命令 | 作用 |
|---|---|
| `lers account register`、`info`、`update`、`key-rollover`、`deactivate` | 管理 ACME 账户。`update` 替换联系邮箱。`key-rollover` 先保存新密钥，再请求 CA 切换；之后使用该账户的下一条命令会保留 CA 接受的那把密钥，因此即使丢失了 CA 的应答，账户也不会被锁死 |
| `lers cert issue` | 通过内置的 HTTP-01 服务器、webroot、内置的 TLS-ALPN-01 监听器或 DNS 提供方获取证书，并保存到存储目录 |
| `lers cert renew` | 续期已保存且到期的证书；`--dry-run` 只列出哪些证书到期 |
| `lers cert inspect` | 显示已保存的证书，以及续期时保存的 ARI 时间窗口、下次获取时间和上次失败，并据此做出续期决定。`--remote` 显示 TLS 服务器出示的证书，`--server` 显示 CA 为该证书或某个 PEM 文件给出的 ARI 时间窗口 |
| `lers cert revoke` | 吊销已保存的证书 |
| `lers dns list`、`lers dns info <KIND>` | 列出本次构建包含的 DNS 提供方类型，并显示某个类型的设置 |
| `lers daemon` | 按配置文件运行；见[守护进程](#守护进程) |

修改存储目录的命令以及守护进程的每一轮运行都会对该目录加锁，因此命令不会在某一轮运行期间修改目录，而是直接失败，之后重新运行即可。位于 HTTP 代理之后时，`--proxy`（配合 `--proxy-user` 和 `--proxy-password-file`）或 `[daemon.proxy]` 会让发往 CA 和 DNS 提供方 API 的请求经由该代理。每条命令都可以用 `--help` 查看其选项说明。

### 守护进程

`lers daemon` 为配置文件中的每张证书运行 `Renewer`；配置文件默认为 `/etc/lers/lers.toml`，可以用 `-c` 指定其他文件。它会恢复或注册每个租户的账户，把配置中的联系方式同步给恢复出的账户，在 `account key-rollover` 之后切换到新密钥，让使用同一 CA 的租户共享一条连接，签发缺失的证书，通过共享的质询服务器续期到期的证书，把证书发布到 `CertWatch` 并运行其部署钩子。SIGHUP 会重新加载配置；SIGINT 和 SIGTERM 会先清理，再停止守护进程。

```toml
[daemon]
storage = "/var/lib/lers"

[[dns_provider]]
name = "public-dns"
kind = "cloudflare"

[dns_provider.config]
api_token_file = "/etc/lers/cloudflare.token"

[[tenant]]
name = "example"
directory = "letsencrypt"
contact = ["mailto:ops@example.com"]
terms_of_service = "agreed"

[[tenant.certificate]]
name = "www.example.com"
subjects = ["www.example.com", "example.com"]
challenge = "http-01"

[[tenant.certificate]]
name = "_.example.com"
subjects = ["*.example.com"]
challenge = "dns-01"
dns_provider = "public-dns"
```

`lers daemon --check -c lers.toml` 在不访问网络的情况下校验配置：语法、交叉引用、DNS 提供方的设置以及配置中引用的文件。配置格式及全部设置项见 [`examples/lers.example.toml`](examples/lers.example.toml)。

## DNS 提供方

每个 DNS 提供方都是 `lers-dns` 的一个 cargo 特性。它的 `all-providers` 特性会启用全部提供方，`lers` 二进制文件就是用它构建的。`lers dns list` 显示本次构建包含的提供方及其类型（kind）的别名，`lers dns info <KIND>` 显示某个类型的设置：哪些必填，哪些保存凭据，其余各项的默认值是什么。

| `kind` | 特性 | DNS 服务 | 凭据 |
|---|---|---|---|
| `memory` | `provider-memory`（默认） | 无：记录只保存在进程内存中，用于测试和演练 | 无 |
| `exec` | `provider-exec`（默认） | 任意服务，通过外部程序完成 | 该程序需要的任何凭据，通过它的环境变量传入 |
| `cloudflare` | `provider-cloudflare` | Cloudflare，API v4 | API 令牌 |
| `alidns` | `provider-alidns` | 阿里云 DNS | AccessKey ID 和 AccessKey Secret，以及使用临时凭据时的 STS 令牌 |
| `dnspod` | `provider-dnspod` | DNSPod（腾讯云），API 3.0 | SecretId 和 SecretKey，以及使用临时凭据时的令牌 |
| `route53` | `provider-route53` | Amazon Route 53 | 访问密钥 ID 和秘密访问密钥，以及使用临时凭据时的会话令牌 |

云提供方会保留同一记录名下的其他 TXT 值，因此一个域名及其通配符的质询可以同时存在。除非配置中指定了区域（Cloudflare 和 Route 53 提供方支持指定），它们会在凭据可以管理的区域中查找记录所属的区域。遇到限流和临时性故障时，它们会重试。阿里云（ACS3）、腾讯云（TC3）和 AWS（Signature Version 4）的请求签名基于 aws-lc-rs 实现，并用公开的测试向量做了验证。示例配置文件描述了每种类型的设置。

在请求 CA 验证 DNS-01 质询之前，lers 会跟随 `_acme-challenge` 名称的 CNAME 记录，让委派出去的名称在 CNAME 链的末端获得 TXT 记录。随后它会等待，直到该区域的每台权威域名服务器都返回这条记录：它不经递归、直接向这些服务器查询，每 2 秒一次，最长等待提供方的 `propagation_timeout_secs`（默认 120 秒）。`--dns-resolver`（或守护进程配置中的 `dns_resolvers`）指定用来查询 CNAME 记录、区域及其域名服务器的递归解析器，以取代系统的解析器。如果无法通过 53 端口访问这些域名服务器，`--dns-skip-propagation-check`（或 `dns_propagation_check = false`）会让 CA 在提供方发布记录后立即验证。

## 默认密钥算法

| 密钥 | 默认值 | 原因 |
|---|---|---|
| 账户密钥 | ECDSA P-256（`ec-p256`，ES256） | RFC 8555 §6.2 要求每个 ACME 服务器都实现 ES256 |
| 证书密钥 | ECDSA P-384（`ec-p384`） | [Let's Encrypt 建议](https://letsencrypt.org/2026/12/03/crypto-algorithms)默认使用 384 位 ECDSA；需要 RSA 时使用 3072 位 RSA（`rsa3072`） |

还可以选择 `ec-p256`、`ed25519`、`rsa2048` 和 `rsa4096`。各家 CA 对 Ed25519 证书密钥的支持程度不一。

启用 `ml-dsa` cargo 特性（`lers-cli` 会把它传递给 `lers-crypto`）后，证书密钥和账户密钥还可以是 ML-DSA（FIPS 204）：`ml-dsa-44`、`ml-dsa-65` 和 `ml-dsa-87`。新密钥以 RFC 9881 推荐的种子（seed）格式保存，该 RFC 定义的三种私钥格式都可以加载。ML-DSA 账户密钥用同名的 JWS 算法为 ACME 请求签名，并以 `AKP` JWK（RFC 9964）的形式发送，因此 CA 必须接受 ML-DSA 账户密钥，Pebble 就是如此。该特性默认关闭。它的测试用 RFC 9881 中的示例检查密钥、CSR 和证书，用 RFC 9964 中的示例检查账户密钥的指纹。一个 Pebble 端到端测试会注册 ML-DSA 账户，为 ML-DSA 密钥获取证书，并把账户轮换到另一把 ML-DSA 密钥。

## Merkle 树证书

启用 `lers-core` 的 `mtc` cargo 特性（它也会启用 `lers-proto` 和 `lers-storage` 中的 `mtc`）后，下载证书时会请求 draft-ietf-tls-trust-anchor-ids-08 定义的 `application/pem-certificate-chain-with-properties` 格式，CA 正是以这种格式交付 Merkle 树证书（draft-ietf-plants-merkle-tree-certs-09）的；对于不提供该格式的 CA，仍然接受普通的 PEM 证书链。此时 `IssuedCertificate` 会保存随证书链一起到来的证书属性，例如 TLS 服务器用来与客户端所请求的信任锚相匹配的信任锚 ID，以及 CA 通过 `rel="acme-optional-alternate"` 链接的 URL，例如基于地标的证书（landmark-relative certificate）的 URL。

签发不会等待可选备用链。`AcmeClient::download_optional_alternate` 在被调用时获取一条可选备用链：在 CA 返回 HTTP 202 期间，它返回 `OptionalAlternate::Pending`，其中带有 CA 给出的 `Retry-After`；只有当链中证书的公钥、主体和主体备用名称都与该订单的证书相同时，它才接受这条链。这里的失败不影响该订单的证书。

启用 `lers-storage` 的 `mtc` 后，`CertificateBundle` 会保存证书属性以及可选备用链（无论是否已下载），`FsStore` 把它们保存在 `fullchain.pem` 旁边，而 `fullchain.pem` 仍然是独立证书：`credentials.pem` 是一个 PEM 凭据列表（draft-ietf-tls-trust-anchor-ids-08 §7.5），列出每条证书路径及其属性，独立证书排在最前，供能够按客户端请求选择路径的 TLS 服务器使用；`alternates.json` 列出各条可选备用链的 URL，以及其中哪些已经下载。`Renewer` 的每次检查也会下载该证书到期的可选备用链，例如在 CA 的下一个地标使其可用后下载基于地标的证书，直到证书过期为止。在 CA 返回 HTTP 202 期间，它会在 CA 的 `Retry-After` 指示的时间再次请求（限定在一分钟到一天之间），没有该字段时则在 15 分钟后再次请求；出错后会退避。每次下载都会保存证书的一个新版本并运行其部署钩子；`CertWatch` 继续提供独立证书，因为要为每个客户端在两种形式之间做出选择需要信任锚 ID，而 rustls 目前还不支持。

`lers-cli` 的 `mtc` 特性会为 `cert issue`、`cert renew`（它会为未续期的证书下载到期的可选备用链）和守护进程启用以上全部功能。此时部署钩子还会收到 `LERS_CREDENTIALS_PATH`；`cert inspect` 会显示 Merkle 树证书的 CA、日志条目、子树和联署方（cosigner），以及从存储中读出的信任锚 ID、可选备用链和凭据列表。这些特性默认关闭。它们的测试针对模拟 CA 和草案中的示例运行。

## 路线图

- 完成 Merkle 树证书支持的其余部分：针对真实的 CA 进行验证；可选地在部署续期证书之前等待它基于地标的证书，同时让上一张证书保持有效（draft-ietf-plants-merkle-tree-certs-09 §9.1）；在 rustls 支持信任锚 ID 之后，为每个客户端提供它所信任的形式。Let's Encrypt 计划在 2027 年 2 月初让 MTC 全面可用。

## API

库 crate 可以脱离 CLI 单独使用。它们目前还没有发布到 crates.io；`cargo doc --workspace --no-deps --all-features --open` 可以生成它们的文档。

| Crate | 用途 |
|---|---|
| `lers-proto` | ACME 线上格式的类型和经过校验的新类型（标识符、nonce、JWS、问题详情、ARI）；启用 `mtc` 特性时还包括证书属性和信任锚 ID |
| `lers-http` | `HttpTransport` trait 和默认的 `ReqwestTransport`（基于 aws-lc-rs 的 reqwest + rustls），由 ACME 客户端和 DNS 提供方共用 |
| `lers-crypto` | aws-lc-rs 密钥、JWS 签名、EAB、CSR 构建器、TLS-ALPN-01 证书；启用 `ml-dsa` 特性时支持 ML-DSA 证书密钥和账户密钥 |
| `lers-dns` | `DnsProvider` trait、提供方注册表、区域发现，以及向区域的权威域名服务器查询 TXT 记录的检查；`memory` 和 `exec` 提供方，以及 Cloudflare、阿里云 DNS、DNSPod 和 Amazon Route 53 的提供方 |
| `lers-solver` | 带 RAII 租约和清理回收器的质询求解器，即使任务被取消，清理也会执行；等待权威域名服务器返回每条记录的 DNS-01 求解器；独立的 HTTP-01 和 TLS-ALPN-01 服务器，以及 webroot 求解器 |
| `lers-storage` | `AccountStore` / `CertStore` / `RenewalStateStore` trait、`MemoryStore`，以及带目录锁的原子化 `FsStore`；启用 `mtc` 特性时还包括证书属性、可选备用链和 PEM 凭据列表 |
| `lers-core` | 类型状态的 `AcmeClient` 和 `OrderFlow`、`Issuer` 引擎、nonce 处理与重试、续期策略、`Renewer`、`CertWatch` 热重载；启用 `mtc` 特性时还包括 Merkle 树证书的下载，含基于地标的证书 |
| `lers-cli` | `lers` 二进制文件：`account`、`cert`、`dns` 和 `daemon` 命令；启用 `mtc` 特性时支持 Merkle 树证书 |

## 主要维护人员

[@JamCh01](https://github.com/JamCh01)

## 参与贡献方式

欢迎在 [GitHub issues](https://github.com/NozdormuCDN/lers/issues) 中提问和报告缺陷，也欢迎提交 pull request：每个 pull request 都必须通过下文的开发门禁，CI 通过后以 squash 方式合并。项目遵循以下约定：

- 提交信息遵循 Angular 规范，即 `type(scope): subject`，以 crate 作为 scope。
- 代码遵循 [Google 的 Rust 风格指南](https://google.github.io/styleguide/rustguide.html)，并通过 Clippy 的 pedantic 检查。测试之外禁止使用 `unwrap` 和 `expect`，也禁止 `unsafe` 代码。
- 库 crate 用 `thiserror` 报告错误；只有 CLI 使用 `miette`。
- `README.md` 和它的简体中文版 `README.zh-Hans.md` 内容保持一致，并遵循 [standard-readme](https://github.com/RichardLitt/standard-readme) 规范。

### 开发门禁

CI（`.github/workflows/ci.yml`）使用 1.99.0 工具链（固定在 `rust-toolchain.toml` 中）和 `RUSTFLAGS="-D warnings"` 运行的正是以下命令。每条命令都必须零警告通过：

```sh
cargo xtask fmt --check
cargo xtask lint
cargo xtask check-features
cargo xtask test --profile ci     # 在 Linux 和 macOS 上
cargo xtask doc
cargo xtask deny                  # cargo-deny 0.20.2
cargo xtask pebble --profile ci   # 需要 Docker，见下文
```

`cargo xtask` 是 `xtask` crate 的 cargo 别名（`.cargo/config.toml`）；它在工作区根目录下运行每个任务，并在运行每条命令之前把它打印出来。`cargo xtask ci` 按上述顺序运行除 `pebble` 外的全部任务，遇到第一个失败即停止。测试使用 [cargo-nextest](https://nexte.st) 0.9.152 运行（`cargo install cargo-nextest --locked`），配置见 `.config/nextest.toml`：它的 `default` profile 在第一个失败处停止，`ci` profile 则运行全部测试，并在最后重复输出每个失败的结果。

| 任务 | 运行内容 |
|---|---|
| `fmt [--check]` | `cargo fmt --all`，指定 `--check` 时加上 `-- --check` |
| `lint` | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| `check-features` | 检查 `lers-dns` 的 `all-providers` 特性是否启用了它的每个 `provider-*` 特性；对 `lers-dns` 分别在不启用任何提供方、单独启用其 `Cargo.toml` 中的每个 `provider-*` 特性以及启用全部特性时运行 `cargo clippy --all-targets -- -D warnings` 和 `cargo nextest run`；对其余每个包分别在不启用特性和启用全部特性时运行 `cargo clippy --all-targets -- -D warnings`，对 `lers-cli` 还会单独启用每个特性各运行一次；运行 `cargo clippy -p lers-solver --lib -- -D warnings`，它会在不启用任何提供方的情况下构建 `lers-dns` |
| `test [ARGS]` | `cargo nextest run --workspace --all-features [ARGS]`；`cargo test --workspace --doc --all-features`，因为 cargo-nextest 不运行文档测试；冒烟测试 `cargo run --bin lers -- --help`、`cargo run --bin lers -- daemon --help` 和 `cargo run --bin lers -- daemon --check -c examples/lers.example.toml` |
| `doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` |
| `deny` | `cargo deny check` |
| `pebble [ARGS]` | 针对 Pebble 的端到端测试，见下文 |

### 端到端测试

库和 `lers` 二进制文件的端到端测试针对 [Pebble](https://github.com/letsencrypt/pebble) 运行。Pebble 会拒绝 15% 的 nonce，因此测试也会覆盖 `badNonce` 重试路径。`cargo xtask pebble` 以与 CI 作业相同的方式运行这些测试：它用 `docker compose -f docker-compose.pebble.yml up -d` 启动 Pebble，最多等待 60 秒直到 `https://localhost:14000/dir` 可用，把 Pebble 的 minica 根证书从容器中复制到 `crates/lers-core/tests/fixtures/pebble.minica.pem`，然后运行

```sh
cargo nextest run -p lers-core -p lers-cli --features lers-cli/ml-dsa --test pebble --run-ignored only
```

并附上额外传入的参数。如果有任何失败，它会打印 Pebble 的日志。无论成败，它随后都会停止 Pebble 并删除复制出来的根证书；如果运行被中断（例如按了 Ctrl-C），可以用 `docker compose -f docker-compose.pebble.yml down` 停止 Pebble。按照 `.config/nextest.toml` 中 `pebble` 测试组的要求，这些测试逐个运行；`ml-dsa` 特性会加入使用 ML-DSA 密钥的测试。

HTTP-01 和 TLS-ALPN-01 测试在本机的 5002 和 5001 端口应答 Pebble 的验证请求。Pebble 通过 compose 网络的网关 10.30.50.1 访问本机，这在 Linux 上原生运行 Docker 时可行。使用 Docker Desktop 时，请把 `LERS_PEBBLE_HOST_IP` 设为 `host.docker.internal` 的地址，通常是 192.168.65.254。Docker Desktop 的转发偶尔会丢失 Pebble 向本机发起的某条连接；此时测试会在 Pebble 的 15 秒验证超时到期后失败，重新运行即可通过。

### 添加 DNS 提供方

一个提供方就是 `lers-dns` 中的一个模块，它驱动两种记录引擎之一：一种用于为每个值创建和删除一条 TXT 记录的 API（例如 Cloudflare 的 API），另一种用于整体替换某个名称的 TXT 记录集的 API（例如 Route 53 的 API）。引擎负责查找并缓存区域、保留同一名称下的其他值、在遇到限流和临时性故障时重试，并允许清理重复执行。模块只包含该 API 特有的部分：配置，以及一个 vendor 类型，它定义请求、请求的认证方式和 API 错误的含义。提供方类型是引擎在该 vendor 之上的类型别名，例如 `CrudProvider<Cloudflare<T>>`，引擎根据配置构建它。`lers` 二进制文件无需任何改动就能使用新的提供方。

```sh
cargo xtask new-provider <KIND> --archetype crud    # 或 --archetype rrset
```

这条命令会生成 `crates/lers-dns/src/dns_provider_<KIND>.rs` 和 `crates/lers-dns/tests/<KIND>.rs`，它们从一开始就能针对一个虚构的 JSON API 通过共享的契约测试。`<KIND>` 是配置中使用的名称：由小写字母和数字组成，单词之间用 `_` 连接，例如 `example_vendor`，对应的类型是 `ExampleVendorDnsProvider` 和 `ExampleVendorDnsConfig`。随后它会打印需要添加的内容：要添加到 `crates/lers-dns/Cargo.toml` 的 `provider-<KIND>` 特性、它在 `all-providers` 中的条目和它的测试目标，以及要添加到 `crates/lers-dns/src/lib.rs` 的模块声明和它在 `register_plugins!` 中的一行。按 TODO 注释的提示把虚构的 API 替换为真实的 API，然后运行 `cargo xtask check-features`，它会单独启用每个提供方来构建和测试 `lers-dns`。`crates/lers-dns/tests/support/contract.rs` 中的契约测试检查每个云提供方都必须做到的事：能根据设置构建，从文件读取凭据，且凭据不出现在 `Debug` 输出中；通过配置的代理发送请求；为同一名称保留两个值；清理已经不存在的记录；按错误类型重试或报告 API 错误。`crates/lers-dns/tests/proxy.rs` 还会仅凭必填设置构建注册表中的每个云提供方（包括新增的提供方），并检查它的请求是否经由代理发出。

## 生产集成与基准实测

`lers` 作为 **NozdormuCDN** 控制面（`nozdormu-ctrl-acme`）的分布式 ACME 证书自动化引擎投入生产验证，其独立 CLI/守护进程（`lers-cli`）已默认启用 **`mimalloc v3`** 作为全局内存分配器。

在 7 节点 40 GbE SR-IOV 集群（`AMD EPYC 7B13`、Debian 13、PostgreSQL 17 + Pebble ACME + `nozdormu-dns` 权威 DNS-01 解析器）实测中：

| 生产场景 | 数据面叠加并发负载 | 在线签发与热轮换耗时 | 可用性与错误统计 |
| :--- | :--- | :--- | :---: |
| **在线 ACME DNS-01 证书热轮换 (`ECDSA P-384`)** | `h2load` 20s 持续 HTTPS/2（`194,644 req/s`，`3,892,885` 请求）+ 同步 95 次独立全握手 `curl` 探针 | 端到端 DNS-01 TXT 下发、ACME 校验定单及边缘证书序列号原子切换耗时 **`2,067 ms`** | **`3,892,885 / 3,892,885` 全 `2xx`（`0` 错误）** · **`95 / 95` 全握手探针全通（`0` 失败）** |

### 2026-12-19 冻结基线验证摘要

完整实测口径与变更记录请参阅 **[docs/RELEASE_VERIFICATION_20261219.zh-CN.md](docs/RELEASE_VERIFICATION_20261219.zh-CN.md)**（验证基线 `a83ca54`）：

- **代码与门禁更新**：纯 Rust RFC 8555 ACME 客户端与续期引擎（`Renewer::with_clock` 可注入时钟调度与 `issuer`/`renewer` 单测扩充）、`lers-cli` 默认启用 `mimalloc v3` 全局分配器、`cargo doc --workspace --no-deps --all-features`（`-D warnings`）通过（`rc=0`），以及 `15/15` 白名单单元测试通过（`failed=0`）。
- **在线集群 Pebble ACME 签发与零中断热轮换（`G4.3` & `G5.2`）**：真实 Pebble 环境下完成 `ECDSA P-384` 签发及前向/反向热轮换实测（`G4.3` 在 `67,108,864` 字节在途长流期间零中断切换；`G5.2` 端到端 ACME 订单/质询/重载全周期耗时 **`2.47 s`**（`A'`）与 **`477.8 ms`**（`B'`）），叠加 HTTP/1.1、HTTP/2 与 HTTP/3 流量全程 `0` 错误。
- **发布就绪度**：离线单仓独立 Pebble 集成测试因本地无 Pebble 镜像或二进制保持 `blocked`（集群在线 `G4.3`/`G5.2` Pebble 轮换已实测通过）；多日集群浸泡标定（`G5.2`/`G5.3`/`G1`）与外部 `cargo-deny` 审计仍为正式发版前的后续待办事项。

## 许可证

[MIT](LICENSE) © 2026 lers 作者
