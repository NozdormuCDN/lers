# lers 发布验证与实测报告（2026-12-19 冻结基线）

- **验证基线提交**：`a83ca54`（`a83ca54a132dce531387ed1dcbb9894d9e0a9ca062f433eebf7099a08269dc4b`）
- **所属阶段**：`P2.1_r2` 离线验证 + `G4.3` / `G5.2` 集群在线 Pebble 签发与零中断热轮换实测

## 1. 架构与关键代码变更

1. **纯 Rust RFC 8555 ACME 客户端与证书生命周期引擎**：
   - 全工作区采用 `aws-lc-rs` + `rustls`，禁止 `unsafe_code`（`#![forbid(unsafe_code)]`），覆盖 `lers-proto`、`lers-http`、`lers-crypto`、`lers-dns`、`lers-solver`、`lers-storage`、`lers-core` 与 `lers-cli`。
   - 完整实现账户管理、HTTP-01 / TLS-ALPN-01 / DNS-01 质询、ARI（RFC 9773）续期窗口调度、`CertWatch` 热重载与多租户续期守护进程。
2. **`mimalloc v3` 全局内存分配器（`6e62198`）**：
   - `lers-cli` 默认采用 `mimalloc v3` 作为全局分配器，降低守护进程与批量证书操作场景下的内存碎片与分配开销。
3. **`Issuer` / `Renewer` 调度增强与文档测试修复（`a83ca54`）**：
   - 在 `crates/lers-core/src/renewer.rs` 中新增 `Renewer::with_clock`，支持可注入确定性时钟用于续期计划、退避窗口与 ARI 调度计算；
   - 扩展 `crates/lers-core/tests/issuer.rs` 与 `crates/lers-core/tests/renewer.rs` 单元测试覆盖，并确保全工作区 Rustdoc 在 `-D warnings` 下零警告构建。

## 2. 实测数据与验证证据

### 2.1 离线静态门禁与单元测试

| 检查项 | 命令 / 范围 | 实测结果 |
| :--- | :--- | :---: |
| **Rustdoc 严格文档检查** | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked` | **通过（`rc = 0`）** |
| **代码格式检查** | `cargo fmt --all -- --check`（Rust `1.99.0`） | **通过（`rc = 0`）** |
| **编译检查** | `cargo check`（`P2.1_r2`） | **通过（`rc = 0`）** |
| **白名单单元测试（`all-features`）** | `P2.1_r2` `ci_counts` | **`15 / 15` 通过（`failed = 0`）** |
| **白名单单元测试（`default`）** | `P2.1_r2` `ci_counts` | **`12 / 12` 通过（`failed = 0`）** |

### 2.2 在线集群 Pebble ECDSA P-384 证书签发与零丢包热轮换（`G4.3` & `G5.2`）

在 7 节点集群中（`nozdormu-ctrl` 集成 `lers` 驱动 ACME 客户端，配合 `nozdormu-dns` DNS-01 权威解析与 Pebble ACME CA，签发 `ECDSA P-384` 证书）：

1. **`G4.3` 前向与反向证书热轮换（含在途长流验证）**：
   - 在单条 **`67,108,864` 字节（64 MiB）** 在途 HTTP 响应流持续传输窗口内，完成证书前向轮换及反向恢复（`rev = 158`）；
   - 新建立的独立无复用 TLS 握手即时验证新/旧叶证书切换生效，原在途长流 **`1 / 1`** 完整读至 EOF（SHA-256 精确匹配，`lost_acknowledged = 0`，`wrong_body = 0`）；
   - 同步验证 HTTP/1.1（`200`）、HTTP/2（`200`）与 HTTP/3（前向 `4,333 / 4,333`、反向 `4,196 / 4,196`）全部 **`0` 错误**。
2. **`G5.2` 在线 `900 s` 混合压测期间全链路 ACME 轮换**：
   - 在 `3 × 300 s = 900 s` 持续 HTTP/1.1（`1,080` 采样）、HTTP/2（`1,080` 采样）、HTTP/3（`1,080` 采样）与 DNS 混合并发压测下，触发完整 ACME 订单、DNS-01 TXT 质询传播、Pebble 签发与边缘热加载全周期：
     - `A'` 全链路轮换耗时：**`2.47 s`**（`2,473,365 µs`）；
     - `B'` 全链路轮换耗时：**`477.8 ms`**（`477,758 µs`）；
   - 全程所有 HTTP/1.1、HTTP/2、HTTP/3 流量 **`0` 错误、0 丢包**。

## 3. 发布就绪度诚实声明

- **离线 Pebble 集成测试状态（`blocked`）**：在当前离线单仓环境中，由于本地没有独立的 Pebble 容器镜像或可执行二进制，独立 `lers` Pebble 集成测试（`--test pebble --run-ignored only`，`11` 项 ignored）保持 **`blocked`**；但端到端 Pebble ACME 签发、DNS-01 传播与零丢包证书热轮换已在集群在线 `G4.3` 与 `G5.2` 真实 Pebble 环境中得到充分实证。
- **其余后续发版前门禁**：多日集群长期浸泡标定（`G5.2` 剩余项 / `G5.3` / `G1`）以及外部 `cargo-deny` 离线合规审计仍为后续正式发版前的待完成事项。
