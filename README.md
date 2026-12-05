<div align="center">

# ANOVEX

**以 [sing-box](https://github.com/SagerNet/sing-box) 生态为功能参照，使用 Rust + Tokio + TOML 从零构建的高性能网络代理与网络管理核心**

[![CI](https://github.com/LianXia233/ANOVEX/actions/workflows/ci.yml/badge.svg)](https://github.com/LianXia233/ANOVEX/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20stable-orange?logo=rust)](https://www.rust-lang.org/)
[![Tokio](https://img.shields.io/badge/Async-Tokio%201.x-25a162?logo=rust)](https://tokio.rs/)
[![Workspace](https://img.shields.io/badge/Workspace-12%20Crates-blue)](Cargo.toml)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey)](docs/ARCHITECTURE.md)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](docs/LICENSE_NOTES.md)

[架构设计](docs/ARCHITECTURE.md) · [协议矩阵](docs/PROTOCOL_MATRIX.md) · [功能矩阵](docs/FEATURE_MATRIX.md) · [路线图](ROADMAP.md) · [变更日志](CHANGELOG.md)

</div>

---

## 核心能力

- **原生 DNS 引擎（`anovex-dns`）**
  - 自研报文编解码（压缩指针、EDNS0、EDNS Client Subnet / RFC 7871、扩展 RCODE）。
  - 支持 **UDP / TCP / DoT / DoH / DoQ / DoH3** 全部 6 种上游传输，且 **全部支持 `dns.servers[].detour` 经任意出站隧道转发**（`quic` / `h3` 通过 `quinn::AsyncUdpSocket` 适配 `DatagramConnector`）。
  - **节点域名解析 `dns.proxy_server_nameserver`**（Mihomo `proxy-server-nameserver` 语义）：订阅/配置下发的 DoH/DoT/DoQ/DoH3/UDP/TCP 解析器专用于解析当前配置的出站节点服务器域名；专用引擎按 profile 隔离、仅直连（禁 detour）、独立缓存、无规则。配置/订阅下发时独占；未下发时默认回退内置国内 DoH，`proxy_server_nameserver_fallback = false` 可关闭回退。节点拨号器为严格模式：没有任何专用解析器或解析失败时域名解析直接失败，不回退系统解析器，避免跨配置解析泄漏与解析环回。
  - 内置 **UDP / TCP / DoT / DoH（RFC 8484 GET/POST）** DNS 服务端。
  - **内置公共加密 DNS 强制注入**：每次加载配置都会按 tag 幂等补齐内置公共 DNS（国内 阿里/腾讯 + 国际 Cloudflare `1.1.1.1` / Google `8.8.8.8` / Quad9 `9.9.9.9`，均为 IP 式 DoH、bootstrap-free），**即使 `dns.servers` 已配置也强制加入**；用户/订阅自定义的同名服务器原样保留、不被覆盖。`dns.public_dns_fallback = false` 可显式关闭。国内外端点同时在线，配合 `dns.rules` / `[[dns.groups]]` 即可开箱分流。
  - **默认 Real-IP DNS**：DNS 始终返回真实上游 A/AAAA，配合入站 sniff 做域名规则匹配；legacy `fakeip` 配置仅作兼容识别，运行时跳过并告警，不再分配假 IP。
  - LRU + 负缓存 + TTL 钳制 + 乐观刷新（stale-while-revalidate）+ 单飞合并 + `disable_expire` + `reverse_mapping` + `experimental.cache_file` 原子持久化 + `[[dns.groups]]` 并发择优与组级 `strategy`。
  - **WebUI 完整 DNS 支持**：内嵌 WebUI 新增「DNS 原生配置」页（`GET/PUT /dns/raw`），覆盖内核 `DnsOptions` 全部字段——解析策略/超时/独立缓存、缓存开关与容量、反向映射/EDNS 子网、内置公共 DNS 与节点域名解析开关、`optimistic`/`prewarm`、`servers`/`groups`/`rules`/`final`、内置 UDP/TCP/DoT/DoH 服务端监听等；表单与 JSON 双模式，保存经真实内核解析器 `parse + validate` 校验后再写盘并自动重载，非法配置明确拒绝且不落盘。原「DNS 进阶」页的 mihomo 投影保持不变，两页数据互通。
- **完整代理协议与传输栈（`anovex-protocol`）**
  - 入站与出站全覆盖主流 TCP/UDP 与 QUIC 协议（详见下方[协议矩阵](#协议支持矩阵)）。
  - 支持 `tcp` / `tls` / `ws`（RFC 6455）/ `httpupgrade` / `http`（HTTP/1.1 streaming）/ `http2`（CONNECT）/ `grpc`（Hunk over h2）/ `quic`（v2rayquic）/ `vless.tls.reality` + `utls`。
  - 内置 **TUN userspace 协议栈**（基于 `smoltcp`，支持 IPv4/IPv6 TCP 终止与 IPv4/IPv6 UDP 会话转发）：非阻塞收包、每帧一次写入、按 MSS 分段与 MTU 约束；进程内通过 rtnetlink 自配地址、`fwmark` 策略路由与 `rp_filter`，TUN 重建/进程重启后自愈。
- **路由与匹配引擎（`anovex-match`、`anovex-route`）**
  - 域名（exact / suffix / keyword / regex）、IP CIDR、端口、网络、入站、Linux `/proc` 进程与 UID（`process_name` / `process_path` / `user_id`）匹配。
  - 规则集支持 `inline` / `local` / `remote`（JSON source 与 sing-box 二进制 **SRS**）及 legacy `geoip.dat` / `geosite.dat`。
  - 代理组支持 `selector` / `urltest`（支持真实穿透隧道 HTTP 测速）/ `loadbalance` / `fallback`。
- **异步探针与自愈引擎（`anovex-probe`、`anovex-recovery`）**
  - 原生异步网络测试引擎：DNS / TCP / TLS / HTTP / ICMP 分阶段耗时、HTTP 下载/上传吞吐测量、并发限流、优先级队列、单飞合并与 P50/P95/丢包/抖动统计。
  - Recovery Engine：失败分类、指数/线性/固定退避、熔断与冷却、`SwitchOutbound` / `SwitchDnsServer` / `RestartDnsServer` / `ResetConnectionPool` / `FlushDnsCache` / `ReloadConfig` 真实执行与验证。
- **控制面 API 与内置 WebUI（`anovex-api`）**
  - REST API（`/status`、`/dns/resolve`、`/dns/purge`、`/dns/audit`，Bearer 鉴权）。
  - **Clash 兼容 API + 内置 ANOVEX WebUI**：`[experimental.clash_api]` 启用，默认监听 **127.0.0.1:9090**（高位端口，无需 root），浏览器打开 `http://127.0.0.1:9090/anovex/`；支持 `/anovex/api/*`、`/ws` 实时快照、连接级字节观测与强关、`/auth/refresh` 密钥轮换、订阅导入/定时自动更新与 `Subscription-Userinfo` 流量解析、配置备份恢复、`allowInsecure` 全局开关与 `--supervise` 自动重启。
  - **DNS 引擎观测视图**（对齐 AtomDNS 能力集）：上游延迟/失败/成功率、缓存命中比、热门域名排名、查询日志与清缓存，数据来自内核审计环（不记录客户端 IP）。
  - **v2ray StatsService gRPC API**（`experimental.v2ray_api`，手写 protobuf over h2，支持 `GetStats` / `QueryStats` / `ListStats`）。
- **配置迁移（`anovex convert` / `anovex import`）**
  - sing-box JSON → TOML，以及 **MetaCubeX/mihomo（Clash.Meta）YAML → TOML**：监听端口、ss/vmess/vless/trojan/hysteria2/tuic/socks5/http/wireguard/ssh 代理、`select/url-test/fallback/load-balance` 分组、常用规则（DOMAIN*/IP-CIDR/PROCESS-NAME/MATCH）、DNS（nameserver/proxy-server-nameserver/nameserver-policy；legacy `fake-ip` 跳过并告警）与 TUN 映射；订阅中的 `GEOIP`/`GEOSITE` 国内外分流默认忽略并告警，改为注入 anovex 基于本地 `GeoIP.dat`/`GeoSite.dat` 的内核分流规则；内核在数据库缺失时按“用户镜像优先、内置加速镜像/上游兜底”的顺序自动下载，校验后原子落盘，并按周期刷新；不支持项逐条告警而非静默丢弃。
  - `anovex import` 支持 http(s) 订阅链接（含 base64 订阅）导入并校验后落盘。
- **严格配置与平台适配（`anovex-option`、`anovex-platform`）**
  - TOML 严格类型化解析、语义校验、环境变量覆盖（`ANOVEX_SECTION__FIELD`）、热加载 diff 及 sing-box JSON→TOML 转换。
  - Linux DNS 接管（`anovex takeover`：preflight、字节级备份、nftables/iptables 规则应用、回读验证、失败回滚与 `--simulate`）。

---

## 协议支持矩阵

> 详细说明与限制请见 [docs/PROTOCOL_MATRIX.md](docs/PROTOCOL_MATRIX.md)。

| 协议 / 传输 | 入站（Inbound） | 出站（Outbound） | 备注 |
|---|:---:|:---:|---|
| **SOCKS5** | ✅ | ✅ | 入站 TCP + UDP Associate；出站 TCP + **UDP ASSOCIATE**（`connect_udp_session`，复用控制连接、`BND.ADDR=0` 回落 peer IP） |
| **HTTP / Mixed** | ✅ | ✅ | HTTP CONNECT / absolute-form；Mixed 首字节分流 |
| **Direct / Block** | ✅（direct） | ✅ | 固定目标转发 / 规则拒绝 |
| **Shadowsocks** | ✅ | ✅ | 经典 AEAD（`aes-128/256-gcm`、`chacha20-ietf-poly1305`）+ **SS-2022**（`2022-blake3-*`）+ **SIP003**（`v2ray-plugin` / `obfs-local`），TCP + UDP |
| **Trojan** | ✅ | ✅ | TLS + SHA-224，TCP + UoT + 多传输层 |
| **VLESS** | ✅ | ✅ | TLS + UUID，支持 **`xtls-rprx-vision`**、**XUDP（`CMD_MUX`）**、**`tls.reality`（Xray 兼容实现，未实机互通验证）+ `tls.utls`** 与多传输层 |
| **VMess** | ✅ | ✅ | AEAD（`aes-128-gcm` / `chacha20-poly1305` / `none` / `zero`，`alter_id=0`），TCP + UDP；请求头/KDF/分块长度对齐 V2Fly 规范，并与 sing-vmess 官方服务端对拍 |
| **Naive** | ✅ | ✅ | HTTP/2 CONNECT over TLS + Basic 鉴权 |
| **AnyTLS** | ✅ | ✅ | TLS + SHA-256 认证 + **完整 padding scheme**（默认 scheme、`padding-md5` 协商、`CMD_UPDATE_PADDING`）；**双向多路复用**：出站多 stream 共享一条 TLS 会话并带空闲池（30s 过期、上限 8、失效重连一次）；每流 512 KiB / 会话 8 MiB 接收预算，卡死流只断自己 |
| **Hysteria2** | ✅ | ✅ | QUIC + HTTP/3 认证（status 233）+ TCP `0x401` + UDP datagram + **端口跳跃（`server_ports` / `hop_interval`）** |
| **TUIC v5** | ✅ | ✅ | QUIC + TLS exporter 认证 + TCP + native/UoT/`udp_over_stream` + **`zero_rtt_handshake`（0-RTT）** |
| **ShadowTLS v3** | ✅ | ✅ | v3 握手与记录层双向可用；出站可经 `detour` 作 VLESS/Trojan 内层传输；**decoy `hmacIgnore` 已实现**；入站支持 `wildcard_sni`（off/authed/all）、`handshake` 与 loopback `detour` 桥 |
| **SSH** | ⏳ | ✅ | 出站支持 `direct-tcpip`（密码/私钥/host key 固定）；入站为 `PLANNED` |
| **WireGuard** | — | ✅ | 标准 BLAKE2s/MAC1/cookie 握手 + ChaCha20-Poly1305；**数据面应用字节流隧道，不封装 IP，不能与 wg-quick/Cloudflare 边缘互通** |
| **Cloudflare WARP** | — | ✅ | 设备注册/密钥轮换 + 端点候选 + 复用上述 WireGuard 数据面；WebUI 可生成配置 |
| **Tor** | — | ✅ | SOCKS5 → Tor SocksPort + `.onion` 域名透传 |
| **TUN** | ✅ | — | `tun2socks` userspace 栈（IPv4/IPv6 TCP + UDP）；非 Linux 返回 `Unsupported` |
| **REALITY / uTLS** | — | ⚠️ | 仅 `vless.tls.reality`；`chrome` / `firefox` / `safari` 3 套近似指纹 + TLS 1.3；独立 `type = "reality"` 拒绝，未与 Xray 实机互通验证 |

### Cloudflare WARP

WebUI「工具 → Cloudflare WARP」可注册新设备（或加载已有 `warpscout-account.json`）、轮换密钥、刷新边缘端点并生成 `[[outbounds]]` 配置片段；后端 API 位于 `/anovex/api/warp/*`。WARP 复用本项目 WireGuard 数据面；该数据面只实现了标准握手/加密报文，载荷不封装 IP，**不能与 Cloudflare WARP 边缘真实互通**（TD-022），仅可作自有对端实验。注册直连 `api.devices.cloudflare.com`（受限网络可在请求中传 `proxy`）；AmneziaWG / MASQUE 传输暂不支持。

---

## 工作区结构

| Crate / 目录 | 职责 |
|---|---|
| `crates/anovex-common` | 基础地址类型（`SocksAddr`）、网络工具、缓冲池、连接追踪、统计注册表、`Dialer` / `StreamConnector` |
| `crates/anovex-option` | TOML 配置解析、环境变量覆盖、语义校验、热加载 diff、JSON→TOML 转换 |
| `crates/anovex-match` | 域名 / IP / 端口 / 规则集匹配器、SRS 二进制解析、GeoIP/GeoSite protobuf 解析 |
| `crates/anovex-dns` | DNS 报文、缓存（LRU / 乐观 / 持久化）、UDP/TCP/DoT/DoH/DoQ/DoH3 客户端与服务端、detour 适配器 |
| `crates/anovex-probe` | 原生异步网络探针（分阶段计时、HTTP 吞吐、ICMP/TCP ping、并发调度与统计） |
| `crates/anovex-route` | 路由表、Outbound trait、代理组（`selector` / `urltest` / `loadbalance` / `fallback`）、DNS detour 连接器 |
| `crates/anovex-protocol` | 全部入站 / 出站协议、传输层（WS / HTTPUpgrade / HTTP / HTTP2 / gRPC / QUIC）与 TUN userspace 栈 |
| `crates/anovex-recovery` | 自愈引擎（失败分类、退避策略、熔断器、动作执行与验证） |
| `crates/anovex-platform` | Linux `/proc` 进程反查、nftables/iptables DNS 接管、TUN 设备抽象与 rtnetlink 策略路由自编程（非 Linux 显式 `Unsupported`） |
| `crates/anovex-api` | REST API、Clash 兼容 API + ANOVEX WebUI、v2ray StatsService gRPC API |
| `crates/anovex-runtime` | 配置构建装配、运行时生命周期管理、Recovery 接线 |
| `crates/anovex-cli` | `anovex` 二进制入口（`run` / `check` / `convert` / `import` / `probe` / `takeover`） |
| `docs/` | [架构文档](docs/ARCHITECTURE.md)、[功能矩阵](docs/FEATURE_MATRIX.md)、[协议矩阵](docs/PROTOCOL_MATRIX.md)、[许可证说明](docs/LICENSE_NOTES.md) |
| `examples/` | 示例配置 [config.toml](examples/config.toml) |

---

## 快速开始

### 构建与验证

```bash
# 编译整个 workspace
cargo build --workspace

# 运行全量单元测试与端到端集成测试
cargo test --workspace

# 代码格式与严格静态检查
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings

# 运行 Criterion 性能基准
cargo bench -p anovex-dns
cargo bench -p anovex-match
cargo bench -p anovex-probe
```

### CLI 子命令

```bash
# 校验配置文件
anovex check examples/config.toml

# 启动运行时（WebUI 默认 http://127.0.0.1:9090/anovex/）
anovex run --config examples/config.toml

# WebUI 里应用订阅/保存配置需要重启内核时，用监管模式启动：
anovex run --supervise --config examples/config.toml

# sing-box JSON → TOML（自动识别 JSON/YAML）
anovex convert singbox.json -o config.toml

# mihomo/Clash YAML → TOML（转换 + 校验）
anovex convert clash.yaml -o config.toml --format mihomo --validate

# 订阅导入：本地文件或 http(s) 订阅链接（base64/YAML 自动识别），校验后写盘
anovex import https://example.com/sub?flag=clash -o config.toml

# 主动网络探测
anovex probe https://example.com

# DNS 接管（支持模拟模式与回滚）
anovex takeover --simulate
```

---

## Release 构建

版本 `v0.0.1`（`Cargo.toml` workspace 与 `Cargo.lock` 同步）。发布由 `.github/workflows/release.yml` 驱动：推送 `v*` 标签自动触发，或在 Actions 页手动触发并指定 tag。编译完成后**默认上传 GitHub Release**（非 draft / 非 prerelease）。

| OpenWrt 目标 | Rust target | CPU 调优 |  Release 产物 |
|---|---|---|---|
| `aarch64_cortex-a53` | `aarch64-unknown-linux-musl` | `-C target-cpu=cortex-a53` | `anovex-v0.0.1-aarch64_cortex-a53-musl-static` |
| `aarch64_generic` | `aarch64-unknown-linux-musl` | `-C target-cpu=generic` | `anovex-v0.0.1-aarch64_generic-musl-static` |
| `x86_64` | `x86_64-unknown-linux-musl` | `-C target-cpu=x86-64` | `anovex-v0.0.1-x86_64-musl-static` |

三平台均由 `cross` 在容器内交叉编译为 **musl 静态二进制**，规避宿主 glibc 版本差异与 OpenWrt 无 glibc 加载器的问题。每个二进制附带独立 `.sha256`，汇总清单 `SHA256SUMS` 一并上传。`master` 推送与 PR 的常规格式/静态检查/测试仍由 `ci.yml` 负责。

### 实机验证快照（2026-12-05，ImmortalWRT SNAPSHOT / aarch64）

以 `aarch64-unknown-linux-musl` 静态二进制交叉部署，经备份、bypass 红线核对、180s watchdog 与同会话验证后确认稳定。以下为清空缓存后的实测数据（端到端耗时，非理论值）：

| 项目 | 实测结果 |
|---|---|
| DNS 冷查询（国内 8 域名） | 0.08–0.14s（baidu / qq / taobao / jd / bilibili / 163 / douyin / zhihu） |
| DNS 冷查询（国外 8 域名，经 `dns-remote` 加密 DoH 代理） | 0.58–0.73s（google / github / cloudflare / youtube / wikipedia / amazon / microsoft / apple） |
| DNS 缓存命中 | 约 1.7ms（google 连续查询） |
| TCP 代理出口 | google / github / cloudflare / youtube 全部 HTTP 200，0.88–1.70s |
| UDP 数据面 | 直查引擎 UDP 1053 返回 A/AAAA 正常 |
| 防火墙 | 4 张表结构完整，SSH/LAN/私网 bypass 与部署前基线零偏差 |

> `/dns/audit` 端点核心未实现，返回 `supported:false`，属诚实边界而非故障。

---

## 已知边界

- **跨平台范围**：工作区支持在 **Linux 与 Windows** 上完整编译与测试（CI 包含 `windows-portability` 任务）；Linux 专属能力（真内核 TUN、`redirect` / `tproxy` netfilter、`/etc/resolv.conf` 接管、`/proc` 进程匹配、ICMP ping socket）在非 Linux 平台会显式返回 `Unsupported`，不静默降级。
- **尚未实现的入站**：`ssh` 入站标记为 `PLANNED`（上游 sing-box 亦无 ssh 入站，属自研项）。
- **透明代理入站**：`redirect` / `tproxy` 已实现（TCP 走 `SO_ORIGINAL_DST` / TPROXY 本地地址恢复目标，UDP 走 `IP_RECVORIGDSTADDR`），但**内核转发规则需另行安装**（`anovex_platform::transparent::plan_rules` 生成 iptables/nft 命令）；TPROXY 需要内核 `xt_TPROXY` 模块，部分 nftables 环境下 REDIRECT UDP 无法恢复原始目标。非 Linux 平台显式返回 `Unsupported`。
- **REALITY 兼容性**：`vless.tls.reality` 认证 tag 采用自定义 HMAC 扩展（仅 SHA-256 套件），与 Xray 原生 AES-GCM 封口不完全互通，且尚无真实 Xray 服务端 e2e；独立 `type = "reality"` 出站校验期拒绝。
- **出站 UDP 缺口**：SOCKS5 出站 UDP ASSOCIATE 已实现；HTTP/Naive/AnyTLS/ShadowTLS/SSH 出站无 UDP（与上游一致）。
- **AnyTLS 流控**：协议无 per-stream 窗口，客户端用每流 512 KiB / 会话 8 MiB 预算兜底——超预算的流被单独切断，其余流不受影响；Naive padding 仍未实现。
- **出站 detour**：本地 TCP bridge，支持 Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH 的 TCP；UDP 仅 VLESS/Trojan/VMess；单跳，组/QUIC/UDP-原生协议校验期拒绝。
- **Geo 分流数据库由内核托管**：`[route.geoip]` / `[route.geosite]` 可只写 `path`（相对路径按配置文件目录解析），内核在文件缺失时自动下载：先尝试 `download_url` / `download_urls`（可配置稳定加速源），再按内置 gh-proxy 加速镜像 → ghfast → jsDelivr/raw → v2fly 上游 releases 顺序回退；响应经 protobuf 解析校验后原子替换，失败逐源告警但不阻断启动。默认每 24h 刷新磁盘文件（`update_interval` 可改，配置重载后生效）；下载走直连，不经系统代理或 `download_detour`。仍缺库时规则不命中并落入 `final`，启动告警 `geo rules are configured but no GeoIP/GeoSite database is loaded`。
- **Fake-IP 已退役**：引擎只返回真实 IP；导入配置中的 legacy `fakeip` 服务器/规则会被跳过并告警，不再参与分流。

---

## 许可证与致谢

本项目全部代码独立编写，未直接复制上游项目源码；架构设计、配置语义与协议线格式的实现参考了 [sing-box](https://github.com/SagerNet/sing-box)（GPL-3.0）、[mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0）、[Xray-core](https://github.com/XTLS/Xray-core)（MPL-2.0）、[AtomDNS](https://github.com/jasonxtt/atomdns)（GPL-3.0）与 [v2ray-core](https://github.com/v2fly/v2ray-core)（MIT）等项目，在此致谢。各上游按其自身许可证独立分发，版权归各自作者所有。本工作区统一以 **GPL-3.0-or-later** 分发；完整的来源透明说明、参考范围与「直接移植清单」见 [docs/LICENSE_NOTES.md](docs/LICENSE_NOTES.md)。
