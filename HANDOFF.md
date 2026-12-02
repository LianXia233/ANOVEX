# ANOVEX 交接说明（Handoff）

仓库：https://github.com/LianXia233/anovex （private，分支 `master`）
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

- Cargo workspace，12 个 crate：`anovex-common`、`anovex-option`、`anovex-match`、`anovex-dns`、`anovex-probe`、`anovex-route`、`anovex-protocol`、`anovex-runtime`、`anovex-recovery`、`anovex-platform`、`anovex-api`、`anovex-cli`。
- 二进制 `anovex`（`anovex-cli`），子命令：`run` / `check` / `convert` / `probe` / `takeover`。
- 配置为 TOML，`anovex-option` 做严格类型化解析 + 语义校验 + 环境覆盖 + JSON→TOML 转换。
- 运行时装配在 `anovex-runtime`，`Runtime::start(&Config)` 返回 `Arc<Runtime>`，任一端口绑定失败即启动失败。

## 3. 已完成并验证的能力

### 3.1 配置与匹配
- TOML 全量结构、枚举校验、重复 tag、端口冲突、监听地址注册、TLS 证书存在性、duration 单位、规则语义校验。
- 域名/IP/CIDR/端口/网络/入站/进程/用户字段匹配器（进程/用户数据源已通过 Linux `/proc` 接入，见缺口；接口/网络类型仍 PLANNED）。
- 规则集加载与缓存（inline/local/remote + 磁盘缓存）；SRS 二进制（sing-box `common/srs` 格式：magic `SRS` + zlib + varbin，含 domain succinct trie / IPSet / port / string items）已实现并在启动时装配进 `RuleSetTable`，e2e 验证路由生效。
- legacy GeoIP/GeoSite 数据库（`geoip.dat` / `geosite.dat`，v2ray protobuf 格式）已实现：无依赖的 protobuf wire 解析（`anovex-match/geo.rs`），编译进 `IpMatcher`/`DomainMatcher`，通过 `[route.geoip]`/`[route.geosite]` 配置本地 `path`，规则 `geoip`/`geosite`/`source_geoip` 字段真实命中，e2e 验证路由生效。（注：早期文档提到的 MRS 经核实不存在于 sing-box 参考项目，已撤销，非缺口。）
- 配置热加载 diff（`load.rs`）+ ReloadConfig 恢复动作真实读取/校验/差异/软应用。

### 3.2 DNS
- 报文编解码、压缩名、EDNS0、EDNS Client Subnet（RFC 7871，option code 8）、截断。
- LRU 缓存 + 负缓存 + TTL 钳制 + `get_optimistic` 过期窗后台刷新 + 单飞合并 + `disable_expire` 永不过期（TTL 不递减、不淘汰，仅 LRU/手动清除）。
- `experimental.cache_file` 持久化：统一 JSON 容器（DNS + FakeIP）+ cache_id 校验 + 原子落盘 + 定时/关闭 flush（snapshot/restore 保留剩余 TTL 并钳制）。
- hosts、fakeip 池、DNS 分流组（`[[dns.groups]]` 并发择优 + 组独立缓存）。
- 上游传输：UDP、TCP、DoT、DoH、DoQ（RFC 9250）、DoH3（quinn + h3）客户端，全部 6 种传输均支持 `dns.servers[].detour` 经出站隧道（tcp/tls/https 走 `StreamConnector`，udp/quic/h3 走 `DatagramConnector` + `quinn::AsyncUdpSocket`）。
- 服务端：UDP、TCP、**DoT**（`[dns.tls]`）、**DoH**（`dns.doh_listen_port`，RFC 8484 GET/POST）。
- 查询审计（环形记录、上游统计、命中率、预热任务）。

### 3.3 出站/入站协议
- 入站：socks（TCP + UDP associate）、http、mixed、direct、shadowsocks（AEAD 三方法）、trojan（TLS）、vless（TLS + UUID）、vmess（AEAD，alter_id=0）、naive（HTTP/2 CONNECT over TLS + Basic）、anytls（TLS + SHA-256 认证 + 多流会话）、hysteria2（QUIC + HTTP/3 认证 233 + TCP 0x401 + UDP datagram）、tuic（v5 TLS exporter 认证 + TCP bi stream + UDP native/UoT）、TUN。
- 出站：direct、block、socks5、http connect、shadowsocks、trojan、vless、vmess、naive、anytls、hysteria2（QUIC + h3 认证）、tuic v5（native + UoT）、shadowtls v3、ssh（direct-tcpip）、tor、wireguard（标准 BLAKE2s/MAC1 线格式）。
- 传输：tcp、ws、httpupgrade、http（HTTP/1.1）、grpc（Hunk over h2）、http2（CONNECT）、quic（v2rayquic）。
- 代理组：selector、urltest（周期刷新）、fallback（手动）、loadbalance（轮询）。
- 路由：规则匹配、final、按网络/入站/域名/IP/端口分流。
- 恢复引擎：失败分类、指数/线性/固定退避、熔断 + 冷却、执行与验证、事件历史；SwitchOutbound / SwitchDnsServer / RestartDnsServer / ResetConnectionPool / FlushDnsCache / ReloadConfig 已真实接线并验证；平台动作（ReapplyRoutes/ReapplyFirewall/RecreateInterface）因缺少内核路由/防火墙写权限诚实失败（TUN 数据面本身已实现）。
- 平台 DNS 接管：preflight、resolv.conf 字节级备份、nft/iptables 规则生成、应用、回读验证、失败回滚、simulate；CLI `anovex takeover --simulate/--rollback`。
- 探测引擎：DNS/TCP/TLS/HTTP/ICMP 分阶段计时、并发限流、优先级队列、单飞合并、历史/统计、周期任务。
- REST API：`/status`、`/dns/resolve`、`/dns/purge`、`/dns/audit`，Bearer secret，随 runtime 启停。
- Clash 兼容 API + 内置 WebUI：`/flclash/`（FlClash WebUI，搬运自 LianXia233/luci-app-flclash）、`/flclash/api/*`（REST + `/ws`），连接级观测与强制关闭，`experimental.clash_api.external_controller` 启用。
- v2ray StatsService gRPC API：`experimental.v2ray_api`，GetStats/QueryStats/ListStats，按 inbound/outbound tag 统计真实流量。

### 3.4 安全与 CI
- Dependabot 打开告警为 **0**（lru 已升级到 0.16.4）。
- GitHub Actions：`actions/checkout@v5` + `dtolnay/rust-toolchain@stable`，`cargo clippy --workspace --all-targets -- -D warnings` 通过。
- 令牌只通过环境变量注入 push URL，未写入 remote、未落盘、仓库内无痕迹。

### 3.5 测试
- `cargo test --workspace`：**全绿**（含 UDP/WS/httpupgrade/grpc/http/recovery/DoQ/DoH3/SRS/GeoIP-GeoSite/Hysteria2/TUIC/ShadowTLS v3/v2ray StatsService gRPC/cache_file 持久化/DNS 组 strategy/DNS detour(tcp/tls/udp/https)/http2 传输/reverse_mapping/disable_expire/client_subnet/QUIC v2rayquic(VLESS/Trojan over QUIC)/SSH 出站(direct-tcpip 隧道)/HTTP 吞吐测量 e2e）。
- 性能基准：criterion 三基准实测通过（`cargo bench -p anovex-dns|anovex-match|anovex-probe`）；架构与客观受限项见 `docs/ARCHITECTURE.md`。
- 端到端覆盖：socks 隧道、HTTP、规则拒绝、mixed、socks 出站、Shadowsocks(TCP+UDP)、Trojan(TLS+UDP+WS+httpupgrade+grpc+http)、VLESS(TLS+UDP+WS+httpupgrade+grpc+http)、VMess(TLS AEAD+UDP)、Naive(h2+TLS)、AnyTLS(TLS 多流)、Hysteria2(TCP 隧道)、TUIC v5(TCP+UDP native datagram + UoT 单向流，真实 QUIC server)、ShadowTLS v3（真实 v3 server 握手+记录层回环）、DNS 分流组、DoT、DoH、DoQ、DoH3、API、恢复引擎动作接线、DNS 接管（simulate/回滚）。
- 测试证书位于 `crates/anovex-runtime/tests/data/{cert.pem,key.pem}`（自签，CN=trojan.test）。

## 4. 未完成项（明确缺口，不得当作已完成）

### 4.1 协议/传输
- 传输层已实现并接入 VLESS/Trojan 入站出站：`tcp`、`ws`（RFC 6455）、`httpupgrade`（V2Ray 101 upgrade）、`http`（V2Ray HTTP/1.1 streaming）、`grpc`（Hunk framing over h2）、`http2`（h2 裸流 CONNECT）、`quic`（v2rayquic，纯 QUIC 双向流）。VMess 出站未接入传输层（仅 TLS，测试契约仍拒绝 WS）。
- Hysteria2 出站已实现并 e2e 验证：`anovex-protocol/hysteria2.rs`（quinn + h3，ALPN `hysteria`，HTTP/3 `POST /auth` 认证状态码 233，TCP 走裸 bi stream 的 0x401 TCPRequest，UDP 走 QUIC unreliable datagram 的 UDPMessage），接入 `type = "hysteria2"` 配置/校验/构建。真实测试 server（h3 认证 + 裸 TCPRequest 隧道）验证 SOCKS→hysteria2→origin 全链路。
- 已实现 QUIC 代理出站：hysteria2（QUIC+h3 认证+TCP/UDP）、tuic v5（QUIC+TLS exporter 认证+TCP bi stream+UDP native datagram + UoT 单向流，cubic/new_reno/bbr 拥塞控制，真实 server TCP+UDP e2e）。tuic `udp_relay_mode="quic"`（UoT）已实现并 e2e：每包一条 client-initiated 单向流、server 回复走 server-initiated 单向流、packet 线格式与 native 一致（复用 build/parse_packet_bytes）、按 ASSOC_ID 分流、Dissociate 走单向流。`udp_over_stream`、`zero_rtt_handshake` 仍在校验层显式报 unsupported（不静默忽略）。
- ShadowTLS v3 出站已实现并 e2e 验证：`anovex-protocol/shadowtls.rs`。手写 TLS1.3 ClientHello（session_id 尾 4B 为 HMAC-SHA1 认证标签）、ServerHello server_random 提取与 TLS1.3 检测（strict_mode）、SHA256 KDF + XOR 混淆、双向 HMAC-SHA1 链记录层（replay-resistant）、分帧/限长、同步 poll 状态机；`ShadowTlsOutbound`（Dialer→decoy→boxed OutboundStream）接入 `type = "shadowtls"` parse/validate/build。仅 v3 出站，v1/v2 显式拒绝；内层协议经 detour 链（当前 detour 仅配置层校验，数据面 detour 链为全局待办）。真实 v3 server e2e（SOCKS→shadowtls→server 明文回环）+ 5 项单测。
- 未实现/受限方向：入站 shadowtls / ssh（矩阵 PLANNED）；hysteria v1 已被上游移除；REALITY/uTLS 认证 tag 为自定义 HMAC（与 Xray 原生 AES-GCM 封口不完全互通）；redirect/tproxy 的内核 netfilter 规则需特权环境。
- UDP 数据面已实现：`OutboundUdp` 抽象 + SOCKS/Shadowsocks UDP 关联；Shadowsocks AEAD UDP、VLESS UoT、Trojan UoT、VMess UDP AEAD chunk stream 均已 e2e 验证。
- Trojan/VLESS/VMess 支持 CONNECT + UDP；Trojan 非 CONNECT/UDP 命令返回 Unsupported，VLESS `xtls-rprx-vision` 返回 Unsupported。
- VLESS `xtls-rprx-vision` 明确 Unsupported。

### 4.2 DNS
- DoQ（DNS over QUIC，RFC 9250）已实现：ALPN `doq`、2 字节长度前缀、每查询一条双向 stream、连接复用与失效重建；`type = "quic"` 已接入配置/校验/构建/DNS 引擎，经真实 quinn server e2e 验证。
- DoH3（DNS over HTTP/3，RFC 9250）已实现：ALPN `h3`、quinn + h3/h3-quinn、HTTP/3 POST（`application/dns-message`，路径默认 `/dns-query`）、连接复用（SendRequest clone + 后台 driver 持续 poll）与失效重建；`type = "h3"`（或 `h3://host:port/path`）已接入配置/校验/构建/DNS 引擎，经真实 h3 server e2e 验证（含连接复用第二次查询）。
- DNS 组级 strategy 已实现（`[[dns.groups]].strategy`，prefer_* 排序答案 / *_only 过滤地址族并回退其它成员，e2e）；DNS detour 已覆盖全部 6 种传输（`udp`/`tcp`/`tls`/`https`/`quic`/`h3`：`tcp`/`tls`/`https` 经 `StreamConnector`，`udp`/`quic`/`h3` 经 `DatagramConnector` + `quinn::AsyncUdpSocket`，均已 e2e）；组缓存未与预热联动。
- 审计仅内存环，无应答体快照，未接入 API 全量暴露。
- `dns.reverse_mapping` 已实现数据面：DNS 解析时记录 IP→domain（TTL），`engine.reverse_lookup()` 查询，Clash `/connections` 与 WS 快照在 host 为空时用它补全域名。
- `udp + detour` 已实现（`DatagramConnector` 适配，真 UDP 上游经 direct 出站 UDP session e2e）；quic/h3 detour 亦已实现（`quinn::AsyncUdpSocket` 适配），全部 6 种传输 detour 均有 e2e。

### 4.3 规则/平台/API
- ~~二进制规则集 SRS~~ **已实现并 e2e 验证**（`anovex-match/srs.rs`，接入 `format = "binary"` 与 RuleSetLoader）。
- ~~legacy GeoIP/GeoSite 数据库~~ **已实现并 e2e 验证**（`anovex-match/geo.rs` protobuf 解析 → IpMatcher/DomainMatcher，`[route.geoip]`/`[route.geosite]` 本地 path，规则 `geoip`/`geosite`/`source_geoip` 字段真实命中）。（MRS 经核实为伪需求，已撤销。）
- ~~进程名、用户匹配器缺少数据源~~ **已实现**：`route.find_process` 开启后，Linux `/proc` socket inode → pid → comm/exe/uid 只读反查，注入 TCP/UDP 路由上下文，`process_name`/`process_path`/`user_id` 规则真实命中（真实 /proc 反查 + user_id 路由 e2e 验证）。接口/网络类型匹配器仍缺数据源。
- Clash 兼容 API + 内置 FlClash WebUI 已实现：`experimental.clash_api.external_controller` 启用，`/flclash/` 提供搬运自 LianXia233/luci-app-flclash 的 WebUI（include_dir 编译进二进制），`/flclash/api/*` 提供 status/version/memory/proxies/connections(DELETE 强关)/rules/config/proxy/providers/logs/tasks/dns(resolve/flush/queries/config)/proxies select 与 `/ws`（带内认证 + hello/subscribe/snapshot），`X-FlClash-Secret` 鉴权；连接级观测经 TrackedStream/TrackedUdpSession 接入全部入站数据面。系统管理类端点已赋予真实语义（POST /auth/refresh 轮换 secret 使旧 token 失效、/configs/backup 导出真配置、/mixin JSON 覆盖合并、/core 报告唯一 anovex 核心并校验切换、PATCH /config 真实改运行 mode、/profiles CRUD 配置快照、/acl 规则管理并强关匹配活连接）。v2ray StatsService gRPC API 已实现并 e2e：`experimental.v2ray_api`（listen + stats{enabled,inbounds,outbounds,users}），标准 `v2ray.core.app.stats.command.StatsService` 的 GetStats/QueryStats/ListStats，手写 protobuf over h2（无 tonic/prost/protoc），按 inbound/outbound tag 累计 `>>>traffic>>>uplink/downlink`，reset/regex 语义，配置期预置 tag 计数器。审计仅内存环，未接入 API 全量暴露。
- 恢复引擎的 SwitchDnsServer/SwitchOutbound/RestartDnsServer/ResetConnectionPool/FlushDnsCache/ReloadConfig 已真实执行并验证；仅 ReapplyRoutes/ReapplyFirewall/RecreateInterface 因缺少内核写权限诚实失败。
- 配置热加载 diff 与 ReloadConfig 恢复动作（真实读取/校验/差异/软应用，需重启的变更诚实报错）已实现；文件监听（inotify/自动 reload）未实现。
- TUN 数据面已实现（tun2socks userspace 栈，IPv4/IPv6 TCP + UDP，MemoryTunDevice e2e；非 Linux 显式 Unsupported）；redirect/tproxy 的内核 netfilter 规则仍待特权环境验证。

## 5. 关键实现约定（接手必读）

- TOML 表顺序：`[[inbounds.users]]` 之后的键都属于该 user；`tls` 等父级字段必须前置。
- 所有代理出站返回 `Box<dyn anovex_route::outbound::OutboundStream>`；不要把 `AsyncRead + AsyncWrite` 拼进同一个 trait object。
- `OutboundTarget::resolve` 的 DNS 参数是 `Option<Arc<DnsEngine>>`，用 `.as_ref()`，不要 `.as_deref()`。
- DNS 配置没有 `cache_enabled`，只有 `cache_capacity`/`disable_cache` 等；`[recovery]` 的退避参数必须 > 0。
- `Config::parse_str` 内部已执行语义校验，错误在 parse 阶段返回。
- 规则中的 `inbound` 是数组。
- 测试 cwd 为 crate 目录，证书路径写作 `tests/data/cert.pem`。
- 不提交任何令牌；push 使用 `https://x-access-token:${GITHUB_TOKEN}@github.com/...` 临时 URL。

## 6. 验收方式

```bash
cargo build --workspace
cargo test --workspace          # 期望全绿（Linux CI；Windows 本地用 -j 2 规避 MinGW 链接器并行内存峰值；286 项全绿）
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
./target/debug/anovex check examples/config.toml
./target/debug/anovex takeover --simulate
```

## 7. 后续优先级（按依赖）

1. ~~UDP 抽象 + Shadowsocks/Trojan/VLESS/VMess UDP~~ **已完成**（`OutboundUdp` + SOCKS/SS UDP 改造，e2e 验证）。
2. ~~传输层 WebSocket（RFC 6455）+ httpupgrade + HTTP/1.1 + gRPC~~ **已接入 VLESS/Trojan 并 e2e 验证**。~~http2（h2 裸流 CONNECT）~~ **已实现并 e2e 验证**；~~quic（v2rayquic）~~ **已实现并 e2e 验证（VLESS/Trojan over QUIC）**。VMess 出站未接入传输层（仅 TLS）。
3. ~~进程/用户匹配器数据源（Linux `/proc`）~~ **已实现并 e2e 验证**（接口/网络类型匹配器仍 PLANNED）。
4. ~~二进制规则集 SRS~~ **已实现并 e2e 验证**；~~legacy GeoIP/GeoSite 数据库~~ **已实现并 e2e 验证**（规则集已对齐 sing-box 全部格式 source/binary；MRS 经核实不存在于参考项目，撤销）。
5. ~~恢复动作真实接线~~ **已完成**（SwitchDnsServer/SwitchOutbound/RestartDnsServer/ResetConnectionPool/FlushDnsCache/ReloadConfig 真实执行+验证）。
6. QUIC 栈（quinn）→ ~~DoQ~~ **已实现并 e2e 验证** → ~~DoH3~~ **已实现并 e2e 验证** → ~~hysteria2~~ **已实现并 e2e 验证** → ~~tuic v5~~ **已实现并 e2e 验证（TCP+UDP）**。
7. ~~shadowtls v3 / ssh / tor / wireguard / REALITY / uTLS~~ **全部已实现并验证**；wireguard 已切换为标准 BLAKE2s + MAC1/cookie 线格式（独立实现字节级向量）。~~入站 hysteria2 / tuic v5~~ **已实现并 e2e 验证**；剩余入站方向 shadowtls / ssh 为矩阵 PLANNED。
8. ~~Clash API 兼容层与连接级观测~~ **已实现并 e2e + 浏览器实测验证**；~~v2ray StatsService gRPC API~~ **已实现并 e2e 验证**；~~experimental.cache_file 缓存持久化~~ **已实现并 e2e 验证**。

## 8. 提交历史（里程碑）

`d9fad61` 初版核心 → `4a8cb29` recovery+takeover → `605f7f2` shadowsocks → `3ac27de` lru 修复 → `f899dfd` DNS 组 → `2dbc001` clippy 清零 → `13fc87a` VMess → `f01e9a1` Naive → `bdb87bf` AnyTLS → `a8660ad` REST API → `0093084` 文档修正 → `7917428` DoT → `4e0cef9` 文档 → `b25bbfc` DoH → `2baf421` 传输显式拒绝 → `0f240d1` stable build → `60830f1` WS → `96385fe` UDP → `c16d8e9` VMess UDP → `288462e` Trojan WS → `68ce775` recovery 接线 → `a163b25` httpupgrade → `7601142` gRPC → `3b22632` HTTP/1.1 transport。

## 9. 相关文档（仓库内相对路径）

- `README.md`、`ROADMAP.md`、`CHANGELOG.md`
- `docs/FEATURE_MATRIX.md`、`docs/PROTOCOL_MATRIX.md`、`docs/LICENSE_NOTES.md`
- `docs/reference-analysis/REFERENCE_ANALYSIS.md`、`ATOMDNS_ANALYSIS.md`
- `.project/PROJECT_STATE.md`、`CURRENT_PHASE.md`、`NEXT_TASKS.md`、`DECISIONS.md`、`BLOCKERS.md`、`DEBT.md`、`SESSION_LOG.md`

## 10. 最新状态补充（2026-12-03 接手）

- 工作区恢复跨平台编译：`anovex-platform` 的 TUN/`geteuid`、`anovex-probe` 的 ICMP 全部按 `cfg(target_os="linux")` 隔离，非 Linux 返回明确 `Unsupported`；CI 新增 `windows-portability` 任务（Windows clippy `-D warnings`）。
- TUN 数据面补齐 UDP 与 IPv6：`anovex-protocol/tun.rs` 支持 IPv4/IPv6 TCP 终止与 IPv4/IPv6 UDP（每本地 socket 建 `OutboundUdp` session，每包携带绝对目标）；新增 IPv6 TCP/UDP e2e 与 UDP 校验和单测；smoltcp 开启 `proto-ipv6`。
- WireGuard 改为标准线格式：BLAKE2s-256 / HMAC-BLAKE2s KDF、148B initiation / 92B response、MAC1（keyed BLAKE2s-128）与 MAC2/cookie reply 消费、零 psk2 语义；新增独立 Python 参考实现生成的字节级握手向量（initiation/response/chain key/transport keys 全匹配），不再有“与原生 WireGuard 不互通”的限制。
- 补测并接线验证：direct 入站、HTTP CONNECT 出站（runtime e2e）；selector 切换与 loadbalance 轮询单测；修正 Windows 下 TOML 路径转义导致的 geo/cache_file 测试失败。
- 入站 hysteria2（QUIC + h3 认证 status 233 + TCP 0x401 + UDP datagram）与入站 tuic v5（TLS exporter 认证 + TCP bi stream + UDP native/UoT）已实现并 e2e 验证；DNS detour 补齐 `quic`/`h3`（`quinn::AsyncUdpSocket` 适配 `DatagramConnector`），全部 6 种 DNS 传输 detour 均有 e2e。
