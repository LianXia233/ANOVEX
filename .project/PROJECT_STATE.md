# Project State

- 项目名称：anovex（仓库内代号 anovex-*；GitHub 仓库 LianXia233/ANOVEX）
- 项目目标：以 SagerNet/sing-box 生态为功能参照，用 Rust + Tokio + TOML 从零构建一个生产级的网络代理与网络管理核心（代码独立编写、未直接复制上游源码，来源与致谢见 `docs/LICENSE_NOTES.md`）
- 参考项目：https://github.com/SagerNet/sing-box（GPL-3.0，Copyright (C) 2022 nekohasekai）及其余上游，完整清单与致谢见 `docs/LICENSE_NOTES.md`
- 技术栈：Rust stable / Tokio 1.x / TOML / async-trait / rustls 0.23 / quinn 0.11 / smoltcp 0.11（proto-ipv4+ipv6）/ 自研 DNS 报文层
- 当前阶段：sing-box 基准内闭环模块完成；运行时链路已按代码与实机状态收敛（VMess 互通、DNS profile 隔离、TUN 非阻塞/逐帧写/MTU 推导与策略路由、Geo 缺库告警）；剩余 PLANNED/部分实现见 `.project/CURRENT_PHASE.md` 与 `.project/DEBT.md`（入站 ssh、WireGuard IP 封装、接口/网络类型匹配数据源）
- 总体完成度：基准内模块均有实现（配置/匹配/DNS/探针/路由/代理组/恢复/平台 DNS 接管/REST/Clash/v2ray API/CLI/多协议多传输/TUN userspace 数据面/Hysteria2+TUIC v5 入站/全传输 DNS detour/Mihomo 配置转换与订阅导入/内置 WebUI 默认高位端口）；入站 shadowtls v3 已实现（含 `wildcard_sni` 与 `detour`），入站 ssh 仍 PLANNED；WireGuard/WARP 握手标准但数据面不封装 IP；REALITY 认证 tag 与 Xray 原生不完全互通；Linux/Windows/Android 三平台编译验证（Android/Windows 为交叉 check）
- 当前架构：Cargo workspace，12 个 crate（anovex-common / option / match / dns / runtime / route / protocol / probe / recovery / platform / api / cli）
- 当前分支：master
- 最新提交：以 `git log -1 origin/master` 为准；运行时修复与 Geo 缺库告警已在 master
- 当前编译状态：最近一次全量验证 `cargo build --workspace` 通过；`x86_64-pc-windows-gnu`、`aarch64-linux-android` 交叉 `cargo check --workspace` 通过
- 当前测试状态：最近一次全量验证 `cargo test --workspace` 全绿，**498 项通过 / 0 失败 / 0 ignored**（Linux，2 核 3GB；含 SOCKS5 出站 UDP e2e 2 项、ShadowTLS 入站 e2e 3 项、AnyTLS 会话复用 e2e 3 项 + 卡死隔离 1 项、detour_e2e 2 项、TD-034 前缀遍历回归 1 项、TD-054 监听冲突回归 1 项等）；Windows 本地此前全量 286 项通过；交叉目标仅编译检查不运行测试
- 已完成的核心功能：
  - SocksAddr / 网络工具 / 缓冲区池 / 原子统计 / Dialer + StreamConnector / 节点域名严格解析器（anovex-common）
  - TOML 配置解析、类型化 inbound/outbound/dns/route/tls/transport、环境变量覆盖、严格语义校验（未实现字段显式拒绝）、热加载 diff、sing-box JSON→TOML、**Mihomo/Clash YAML→TOML**（anovex-option）
  - **CLI 配置迁移：`convert`（auto/singbox/mihomo）+ `import`（本地文件 / HTTP(S) 订阅 / base64，校验后写盘）**（anovex-cli）
  - 域名/IP/端口/进程/用户匹配、规则编译、inline/local/remote 规则集、SRS 二进制、legacy GeoIP/GeoSite（anovex-match）
  - DNS 报文/缓存（LRU、负缓存、乐观刷新(窗口可配)、单飞、disable_expire、cache_file 持久化、prewarm 预热）、UDP/TCP/DoT/DoH/DoQ/DoH3 客户端、Real-IP DNS（fake-IP 已退役）、hosts/分组 strategy/detour(udp/tcp/tls/https/quic/h3)/reverse_mapping/按客户端分流(source_ip_cidr)、UDP/TCP/DoT/DoH 服务端、节点域名解析 proxy_server_nameserver（profile 隔离专用直连引擎 + 出站严格注入 + 默认国内 DoH 回退可关闭）、审计/上游统计/域名排名 + Clash API /dns/upstreams + WebUI「DNS 引擎」视图（anovex-dns）
  - Linux/Android /proc socket→pid→comm/exe/uid 反查；resolv.conf+nftables/iptables 事务式 DNS 接管；TUN 设备抽象（LinuxTunDevice + MemoryTunDevice）与最小 rtnetlink 策略路由自编程（anovex-platform）
  - 入站：socks/http/mixed/direct/shadowsocks/trojan/vless/vmess/naive/anytls/shadowtls/hysteria2/tuic/TUN；出站：direct/block/socks（TCP + UDP ASSOCIATE）/http/shadowsocks/trojan/vless/vmess/naive/anytls/hysteria2/tuic/shadowtls/ssh/tor/wireguard；传输：tcp/ws/httpupgrade/http/grpc/http2/quic；TUN userspace 栈支持 IPv4/IPv6 TCP + UDP，非阻塞读/逐帧写/MSS 分段/UDP MTU 上界（anovex-protocol）
  - 路由规则、selector/urltest/loadbalance/fallback（含 UDP session 委托）、Geo 缺库告警、连接追踪、恢复引擎真实动作、探针引擎、REST/Clash/v2ray StatsService API、内置 ANOVEX WebUI（默认高位端口 9090）
- 当前主要缺陷：入站 ssh 未实现（PLANNED，上游亦无）；接口/网络类型匹配器缺数据源；redirect/tproxy 内核规则需特权环境；WireGuard/WARP 数据面不封装 IP、无法与标准对端互通（TD-022）；；ShadowTLS 未与真实 sing-box 客户端互通实测（TD-023 剩余）；Mihomo 转换不支持 SSR/snell/hysteria v1/.mrs 二进制 provider 与 VLESS reality-opts（显式 warning）；Geo 规则依赖外部 `.dat` 数据文件
- 当前主要风险：平台接管与真内核 TUN 需要 root/CAP_NET_ADMIN，CI 只能覆盖规则生成与 MemoryTunDevice 数据面；Geo 全部下载源不可用时规则不命中并落入 final（已逐源告警）
- 最近更新日期：2026-12-07
- 2026-12-05 审计修复：TUIC UoT 会话表泄漏 + unbounded 队列修复（改 parking_lot 同步锁 + bounded channel/try_send）；WebUI MIME 静态映射消除 Box::leak 并移除 mime_guess；TUN relay 读缓冲循环外复用；transparent CMSG 长度校验修正；FFI SAFETY 契约 11→30；清理 `_peer` 占位与未用 tempfile；复核关闭 TD-001/009/012。fmt/clippy/check 通过，protocol 单测 91 项全绿。
- 2026-12-05 数据面性能优化：DNS 缓存 16 分片（8 线程并发 3.0x）；Linux TCP `splice(2)` 零拷贝 relay 接入透明代理数据面（修正两级 as_any 穿透 + spawned-task Send 约束 + 字节统计补偿），非 Linux/framed 流自动降级；新增 4 项单测，fmt/clippy/check 全绿。
- 2026-12-05 统计热路径优化：StatsRegistry 预解析计数器句柄（冷路径），TrackedConnection 字节统计热路径从 RwLock+哈希改为直接原子加；reset 语义不变（单测验证），common 20 项 + protocol 93 项全绿。
- 2026-12-05 实机部署与验证：以 aarch64-unknown-linux-musl 静态二进制交叉部署至 ImmortalWRT SNAPSHOT（aarch64），md5 `aca4e93b678df28e906d6d6f9c139033`。安全流程：部署前只读基线 → 备份 `/tmp/anovex_binbackup_20261205-130606`（旧二进制/配置/nft 表/ruleset）→ 三项 bypass 红线核对 → 180s watchdog → 同会话验证通过后写 `/tmp/anovex_bin_ok` 解除回滚；未 flush ruleset、未改 lan/br-lan/dropbear，nft anovex 表与备份 md5 一致 `e8b3677a...`。验证：WebUI 端口注入 9090、`/dns/raw` 原生端点 200、内置公共加密 DNS 强制注入齐全、dns-native.js 加载 200。DNS 冷查询（先清缓存）：国内 8 域名 0.08–0.14s，国外 8 域名经 dns-remote 加密 DoH 约 0.58–0.73s，缓存命中约 1.7ms；TCP 代理出口 google/github/cloudflare/youtube 全 200（0.88–1.70s），UDP 1053 直查引擎 A/AAAA 正常。`/dns/audit` 端点核心未实现（`supported:false`，诚实边界）。
- 2026-12-06 outbound detour：新增本地 TCP bridge（`anovex-runtime/src/detour.rs`），支持 Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH；单跳，组/QUIC/UDP-原生协议显式拒绝；`detour_e2e` 真实回环 + 5 项校验用例。DEBT TD-024..028/030..032 关闭，TD-023 部分解决。
- 2026-12-06 对照 sing-box 协议复刻：SOCKS5 出站 UDP ASSOCIATE（TD-011 关闭）、ShadowTLS v3 入站 + decoy `hmacIgnore`（PROTO-011/TD-014/TD-023 关闭）、AnyTLS padding scheme + **客户端会话复用**（单会话多 stream、空闲池、创建串行化、失败重试；TD-029 仅余 Naive padding）；修复 DNS 缓存并发假失败与 h3 e2e（根因是 mock 未就绪 + 公网 DNS 回退掩盖）。fmt/check/clippy/全量测试全绿（483 项）。
- 下一步开发方向：入站 ssh → 接口/网络类型匹配数据源；按需补齐 Geo 数据自动发现；splice 真机吞吐 A/B 实测（当前仅 benchmark/单测证据）；`/dns/audit` 端点接线（如需要）
- 2026-12-05 全量审计：修复 DNS 名字解码放大/SRS 区间与 zlib、SOCKS UDP 越界、SS 入站 UDP 通配、HTTP 首包余量、VLESS 响应头、各协议 Pending 重发、SS-2022 padding/UDP 方向、Tor IP 字面量、Hysteria2 obfs + UDP 分片/demux、TUIC UDP demux/分片、TUN 序列号与 Direct UDP override、透明 UDP cmsg、nft 接管 stdin/持久化备份、ICMP 判定、API percent-decode panic；未实现能力改为显式 Unsupported。aarch64 实机验证：SOCKS/HTTP/Mixed、SS/Trojan/VLESS/VMess/Naive/AnyTLS/Hysteria2/TUIC（TCP+UDP，含并发 UDP）、DNS UDP/TCP/DoT/DoH/DoQ/DoH3、TUN 真内核 TCP+UDP、nft REDIRECT TCP+UDP。遗留（截至该次审计）：WireGuard IP 封装、ShadowTLS ignore 链、VMess 入站 chunk masking、DNS Unknown RDATA 压缩、DoH client IP、TUN IPv6 平台接线等；其中 VMess masking、DNS RDATA、DoH client IP、TUN IPv6/MTU 与 detour 已在后续批次关闭（见 DEBT TD-022..032）。

- 2026-12-07 全仓复审修复：对 12 个 crate 逐文件复审，修复 TD-034..059 共 26 项。三条远程可触发的
  进程级崩溃（REALITY 未认证 ServerHello 越界、SRS CIDR 展开无界、mihomo 逻辑规则栈溢出），
  五条数据面静默损坏/永久挂死（REALITY 分片记录错位、ShadowTLS 短写永不唤醒、WebSocket 丢字节并
  谎报已写、VMess AEAD 每 1 GiB nonce 重用、透明代理 UDP 每包泄漏会话），以及 urltest 完成序错配、
  多 urltest 组仅刷新最后一个、探针单飞取消即永久卡死、端口冲突误判致启动即 abort、
  订阅内容参与 `${VAR}` 展开、`PATCH /profiles` 静默清空订阅 URL、DNS 缓存命中率虚报等。
  两处新回归带负对照（还原修复即失败），证明用例有效。fmt / clippy `-D warnings` / 498 项全绿。
- 当前主要缺陷（补充）：见 DEBT.md TD-060..070 —— API 默认无鉴权且无 Host 校验、订阅导入无内网
  地址阻断、v2ray Stats 无鉴权、`/service/stop` 留僵尸守护、路由动作 `bypass` 语义与参照实现相反、
  一批「解析但无消费者」的配置字段未进拒绝清单。这些属产品/策略决策，本轮只在 DEBT 登记未擅改。
- 下一步开发方向（补充）：TD-061 鉴权默认策略与 TD-066 路由动作语义需要先定方向再动代码；
  TD-068 把规则集解析移入 `spawn_blocking`；TD-022 WireGuard IP 封装决策（smoltcp 或永久降级定位）。
