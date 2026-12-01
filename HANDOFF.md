# RustBox 交接说明（Handoff）

仓库：https://github.com/LianXia233/rustbox （private，分支 `master`）
许可证：GPL-3.0-or-later。独立重写，未复制 sing-box 源码；参考其行为与配置语义。

## 1. 任务要求（原始目标）

以 SagerNet/sing-box 为功能基准，用 Rust + Tokio + TOML 从底层复刻一个独立、生产级的网络代理/网络管理核心，交付到上述 GitHub 仓库。必须包含：

1. 原生 DNS 引擎（报文编解码、缓存、分流、DoT/DoH 客户端与服务端）。
2. DNS 接管（权限/后端探测、备份、规则应用、回读验证、失败回滚、模拟模式）。
3. 原生异步网络测试引擎（DNS/TCP/TLS/HTTP/ICMP 分阶段计时、并发限流、优先级队列、历史统计）。
4. 完整协议栈、路由、代理组、故障恢复。
5. 不允许 TODO/占位/假数据/未接线 UI；每个模块必须经编译、测试、实际验证。
6. CI 必须绿色；GitHub Actions 需 Node 24 兼容版本（`actions/checkout@v5`）。

## 2. 技术形态

- Cargo workspace，12 个 crate：`rbx-common`、`rbx-option`、`rbx-match`、`rbx-dns`、`rbx-probe`、`rbx-route`、`rbx-protocol`、`rbx-runtime`、`rbx-recovery`、`rbx-platform`、`rbx-api`、`rbx-cli`。
- 二进制 `rustbox`（`rbx-cli`），子命令：`run` / `check` / `convert` / `probe` / `takeover`。
- 配置为 TOML，`rbx-option` 做严格类型化解析 + 语义校验 + 环境覆盖 + JSON→TOML 转换。
- 运行时装配在 `rbx-runtime`，`Runtime::start(&Config)` 返回 `Arc<Runtime>`，任一端口绑定失败即启动失败。

## 3. 已完成并验证的能力

### 3.1 配置与匹配
- TOML 全量结构、枚举校验、重复 tag、端口冲突、监听地址注册、TLS 证书存在性、duration 单位、规则语义校验。
- 域名/IP/CIDR/端口/网络/入站/进程字段匹配器（进程/用户/接口数据源尚未接入，见缺口）。
- 规则集加载与缓存（文本/JSON 形式）；SRS/MRS 二进制未实现。

### 3.2 DNS
- 报文编解码、压缩名、EDNS0、截断。
- LRU 缓存 + 负缓存 + TTL 钳制 + `get_optimistic` 过期窗后台刷新 + 单飞合并。
- hosts、fakeip 池、DNS 分流组（`[[dns.groups]]` 并发择优 + 组独立缓存）。
- 上游传输：UDP、TCP、DoT、DoH（客户端）。
- 服务端：UDP、TCP、**DoT**（`[dns.tls]`）、**DoH**（`dns.doh_listen_port`，RFC 8484 GET/POST）。
- 查询审计（环形记录、上游统计、命中率、预热任务）。

### 3.3 出站/入站协议
- 入站：socks（TCP + UDP associate）、http、mixed、direct、shadowsocks（AEAD 三方法）、trojan（TLS）、vless（TLS + UUID）、vmess（AEAD，alter_id=0）、naive（HTTP/2 CONNECT over TLS + Basic）、anytls（TLS + SHA-256 认证 + 多流会话）。
- 出站：direct、block、socks5、http connect、shadowsocks、trojan、vless、vmess、naive、anytls。
- 代理组：selector、urltest（周期刷新）、fallback（手动）、loadbalance（轮询）。
- 路由：规则匹配、final、按网络/入站/域名/IP/端口分流。
- 恢复引擎：失败分类、指数/线性/固定退避、熔断 + 冷却、执行与验证、事件历史；FlushDnsCache 已真实接线，其余动作显式返回 "not wired"。
- 平台 DNS 接管：preflight、resolv.conf 字节级备份、nft/iptables 规则生成、应用、回读验证、失败回滚、simulate；CLI `rustbox takeover --simulate/--rollback`。
- 探测引擎：DNS/TCP/TLS/HTTP/ICMP 分阶段计时、并发限流、优先级队列、单飞合并、历史/统计、周期任务。
- REST API：`/status`、`/dns/resolve`、`/dns/purge`、`/dns/audit`，Bearer secret，随 runtime 启停。

### 3.4 安全与 CI
- Dependabot 打开告警为 **0**（lru 已升级到 0.16.4）。
- GitHub Actions：`actions/checkout@v5` + `dtolnay/rust-toolchain@stable`，`cargo clippy --workspace --all-targets -- -D warnings` 通过。
- 令牌只通过环境变量注入 push URL，未写入 remote、未落盘、仓库内无痕迹。

### 3.5 测试
- `cargo test --workspace`：**111 项全部通过**。
- 端到端覆盖：socks 隧道、HTTP、规则拒绝、mixed、socks 出站、Shadowsocks、Trojan(TLS)、VLESS(TLS)、VMess(TLS AEAD)、Naive(h2+TLS)、AnyTLS(TLS 多流)、DNS 分流组、DoT、DoH、API、恢复引擎接线、DNS 接管（simulate/回滚）。
- 测试证书位于 `crates/rbx-runtime/tests/data/{cert.pem,key.pem}`（自签，CN=trojan.test）。

## 4. 未完成项（明确缺口，不得当作已完成）

### 4.1 协议/传输
- 传输层仅 `tcp`；`ws`/`httpupgrade`/`http`/`http2`/`grpc`/`quic` 在配置校验阶段显式返回 Unsupported（此前的静默忽略已修复）。
- 未实现协议：hysteria、hysteria2、tuic（QUIC 栈）、shadowtls、ssh、tor、wireguard endpoint、TUN/redirect/tproxy 入站、REALITY/uTLS。
- Shadowsocks/Trojan/VLESS/VMess 的 UDP 数据面未实现（`Outbound::connect_udp` 仅 direct 可用；代理 UDP 需要先抽象 `Box<dyn OutboundUdp>` 并改造 SOCKS UDP 关联）。
- Trojan/VLESS/VMess 仅 CONNECT/TCP；Trojan 非 CONNECT 返回 Unsupported，VLESS 非 TCP 命令返回 Unsupported。
- VLESS `xtls-rprx-vision` 明确 Unsupported。

### 4.2 DNS
- DoQ / DoH3 未实现（需 QUIC）。
- DNS 组无组级 strategy/detour；组缓存不落盘、未与预热联动。
- 审计仅内存环，无应答体快照，未接入 API 全量暴露。
- fakeip 与缓存无持久化；`dns.reverse_mapping` 仅配置层。
- `udp + detour` 构建期返回 Unsupported（折衷，记录在 DEBT/BLOCKERS）。

### 4.3 规则/平台/API
- 二进制规则集 SRS/MRS/geosite.dat/geoip.dat 未实现。
- 进程名、用户、接口匹配器缺少数据源（Linux `/proc` inode 映射未做）。
- Clash API / v2ray API 未实现；REST API 仅上述 4 个端点，无连接列表、无流式事件、无鉴权刷新。
- 恢复引擎除 FlushDnsCache 外的动作（SwitchDnsServer/SwitchOutbound/ResetConnectionPool/Reapply*/ReloadConfig）返回 "not wired"，未真实执行。
- 配置热加载/文件监听未实现（仅一次性加载与 `check`）。
- TUN 需要 CAP_NET_ADMIN 与 TUN 设备；当前云主机 euid=1234 非 root，只能 simulate。

## 5. 环境与运行约束

- 开发/验证环境：Linux 云主机，非 root（euid=1234），有 `iptables`、无 `nft`，无 TUN 设备。
- Rust 工具链通过 `PATH` 引入 `~/.cargo/bin`；cargo 使用 rsproxy.cn 镜像。
- 因此 DNS 接管只做 simulate + 回滚验证；真实流量接管、TUN、QUIC 系协议无法在本机完成端到端验证。

## 6. 关键实现约定（接手必读）

- TOML 表顺序：`[[inbounds.users]]` 之后的键都属于该 user；`tls` 等父级字段必须前置。
- 所有代理出站返回 `Box<dyn rbx_route::outbound::OutboundStream>`；不要把 `AsyncRead + AsyncWrite` 拼进同一个 trait object。
- `OutboundTarget::resolve` 的 DNS 参数是 `Option<Arc<DnsEngine>>`，用 `.as_ref()`，不要 `.as_deref()`。
- DNS 配置没有 `cache_enabled`，只有 `cache_capacity`/`disable_cache` 等；`[recovery]` 的退避参数必须 > 0。
- `Config::parse_str` 内部已执行语义校验，错误在 parse 阶段返回。
- 规则中的 `inbound` 是数组。
- 测试 cwd 为 crate 目录，证书路径写作 `tests/data/cert.pem`。
- 不提交任何令牌；push 使用 `https://x-access-token:${GITHUB_TOKEN}@github.com/...` 临时 URL。

## 7. 验收方式

```bash
cargo build --workspace
cargo test --workspace          # 期望 111 passed
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
./target/debug/rustbox check --config examples/config.toml
./target/debug/rustbox takeover --simulate
```

## 8. 建议的后续优先级（按依赖）

1. UDP 抽象（`OutboundUdp` + SOCKS UDP 改造）→ Shadowsocks/Trojan/VLESS/VMess UDP。
2. 传输层 WebSocket（RFC 6455）→ 接入 VLESS/Trojan/VMess 入站出站；之后 httpupgrade / HTTP2 / gRPC。
3. 进程/用户/接口匹配器数据源（Linux `/proc`）。
4. 二进制规则集 SRS/MRS。
5. 恢复动作真实接线（SwitchDnsServer / SwitchOutbound / ReloadConfig）。
6. QUIC 栈（quinn）→ DoQ / DoH3 → hysteria2 / tuic。
7. shadowtls / ssh / tor / wireguard / REALITY（需协议规范与相应 crypto）。
8. Clash API 兼容层与连接级观测。

## 9. 提交历史（里程碑）

`d9fad61` 初版核心 → `4a8cb29` recovery+takeover → `605f7f2` shadowsocks → `3ac27de` lru 修复 → `f899dfd` DNS 组 → `2dbc001` clippy 清零 → `13fc87a` VMess → `f01e9a1` Naive → `bdb87bf` AnyTLS → `a8660ad` REST API → `0093084` 文档修正 → `7917428` DoT → `4e0cef9` 文档 → `b25bbfc` DoH → `2baf421` 传输显式拒绝。

## 10. 相关文档（仓库内相对路径）

- `README.md`、`ROADMAP.md`、`CHANGELOG.md`
- `docs/FEATURE_MATRIX.md`、`docs/PROTOCOL_MATRIX.md`、`docs/LICENSE_NOTES.md`
- `docs/reference-analysis/REFERENCE_ANALYSIS.md`、`ATOMDNS_ANALYSIS.md`
- `.project/PROJECT_STATE.md`、`CURRENT_PHASE.md`、`NEXT_TASKS.md`、`DECISIONS.md`、`BLOCKERS.md`、`DEBT.md`、`SESSION_LOG.md`
