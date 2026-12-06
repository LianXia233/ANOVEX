## 本轮已完成（2026-12-05 第六轮）

- DNS 原生配置改为标准表单块（全局 .form-field 组件），修复卡片挤压

## 本轮已完成（2026-12-05 第五轮）

- DNS 原生配置：分区导航、行内字段、JSON 编辑器与条数统计

## 本轮已完成（2026-12-05 第八轮 · 实机验证 + 文档）

- aarch64 musl 静态二进制交叉部署至 ImmortalWRT 实机（md5 `aca4e93b...`），备份/watchdog/bypass 核对/同会话验证全流程通过，nft 表与基线零偏差
- 验证 WebUI 端口注入 9090、`/dns/raw` 原生端点、DNS 强制注入、国内外 DNS 分流解析速度与 TCP/UDP 链路
- 文档来源透明化：统一「独立重写/未复制源码」措辞为合规透明表述，新增上游致谢表（许可证已核实）

## 本轮已完成（2026-12-05 第四轮）

- 内存详情「本进程」置前，加入语义色点与彩色数值块，卡片百分比按水位变色

## 本轮已完成（2026-12-05 第三轮）

- 内存信息卡片改为系统占用概览，详情按 /proc 实测项分组展示

## 本轮已完成（2026-12-05 第二轮）

- 开关组件全局尺寸稳定；透明代理模式按实际值显示
- 实时连接 / DNS 记录统一列表组件；非域名目标显示目的 IP
- 设置/卡片/列表样式收口到 app.css，移除 DNS 页面级样式块

## 本轮已完成（2026-12-05）

- DNS 引擎默认监听 + 局域网 DNS 接管（实机已开启）
- 网络诊断目标解析/EOF/IP 字面量修复
- DNS 查询/引擎/进阶手机端排版

# ✅ Tasks & Progress

> 按优先级追踪已完成任务与剩余 `PLANNED` 待办事项。

---

## 🔴 P0 — Critical
- [x] `PROBE-001` 探针引擎骨架（分阶段计时、Semaphore、取消、优先级队列、单飞合并、历史统计）
- [x] `RT-001` `anovex-runtime`：装配 DNS/探针/路由/入站，启动即绑定，Ctrl-C 优雅退出
- [x] `CFG-001` 配置热加载实际生效（`ReloadConfig` 恢复动作：读取/校验/diff/软应用；需重启变更诚实报错）

## 🟠 P1 — High
- [x] `DNS-016` 分流组（`[[dns.groups]]`，组内并发择优 + 独立缓存）
- [x] `DNS-029` `dns.client_subnet`（EDNS Client Subnet，RFC 7871，单测 + 真 UDP 上游 E2E）
- [x] `DNS-028` `dns.disable_expire` 缓存永不过期（`DnsCache::with_disable_expire`，全路径跳过 TTL 递减）
- [x] `DNS-027` `dns.reverse_mapping` 反向映射 + Clash `/connections` 主机名补全
- [x] `DNS-026` / `DNS-027` / `DNS-028` / `DNS-030` DNS detour 全传输支持（TCP / DoT / UDP / DoH / DoQ / DoH3 经出站隧道 E2E）
- [x] `DNS-025` DNS 组级 `strategy`（`prefer_ipv4`/`prefer_ipv6`/`ipv4_only`/`ipv6_only`）
- [x] `DNS-024` `experimental.cache_file` 缓存持久化（DNS 缓存；legacy `store_fakeip` 字段仅兼容保留 + `cache_id` 校验 + 原子落盘）
- [x] `PROBE-002` ICMP/TCP Ping、丢包与抖动统计
- [x] `PROBE-003` HTTP 下载/上传吞吐测试（`Check::Throughput`）
- [x] `PROTO-001` `direct`/`block` 出站 + `socks`/`http`/`mixed`/`direct` 入站（TCP + UDP associate）+ `socks`/`http` 出站
- [x] `PROTO-002` Shadowsocks AEAD（`aes-128-gcm`/`aes-256-gcm`/`chacha20-ietf-poly1305`）出站与入站（含 UDP）
- [x] `PROTO-003` VMess / VLESS / Trojan 出站（TLS / WS / httpupgrade / http / grpc + UDP 数据面）
- [x] `DNS-021` / `DNS-023` DoQ & DoH3（RFC 9250，QUIC / HTTP/3 E2E 验证）
- [x] `ROUTE-001` 路由引擎接线（`rule → outbound` 选择，DNS 规则与网络规则解耦）
- [x] `REC-001` / `REC-002` Recovery Engine 接入 runtime（失败分类、退避、熔断、动作执行器）
- [x] `PLAT-001` Linux `iptables`/`nftables` DNS 接管（事务式 + 备份 + 回滚 + simulate）

## 🟡 P2 — Medium
- [x] `PROBE-004` 历史记录与聚合统计（P50 / P95 / 丢包 / 抖动）
- [x] `DNS-022` DNS 请求合并指标（`coalesced`）与 per-server 统计
- [x] `MATCH-001` 规则集 SRS (binary) 格式解析与 E2E 路由验证
- [x] `MATCH-002a` legacy `geosite.dat` / `geoip.dat`（v2ray protobuf 解析 + E2E）
- [x] `MATCH-002b` ~~MRS~~ 已撤销（sing-box 权威源码仅定义 `source`/`binary` 两种格式）
- [x] `MATCH-003` 进程/用户匹配器数据源（Linux `/proc` socket inode → pid → comm/exe/uid）

## 🟢 P3 — Low & 特性补齐
- [x] `QUIC 系` `hysteria2` / `tuic` v5 / `tuic` UoT 入出站（QUIC + h3 认证 + TCP/UDP E2E）
- [x] `代理传输` `http2`（h2 CONNECT）与 `quic`（v2rayquic）入出站接线与 E2E
- [x] `协议扩展` `shadowtls` v3 出站、`ssh` 出站、`tor`、`wireguard`（标准 BLAKE2s + MAC1/cookie）
- [x] `API` Clash 兼容 API + 内置 ANOVEX WebUI（`/anovex/`）+ v2ray `StatsService` gRPC + `/auth/refresh` + 系统管理端点
- [x] `PLAT` TUN 数据面（`tun2socks` userspace 栈 IPv4/IPv6 TCP + UDP，`LinuxTunDevice` / `MemoryTunDevice`）
- [x] `CFG-002` / `CFG-003` / `CFG-004` Mihomo/Clash YAML → TOML 转换器、CLI `convert`/`import`、`reject_ignored_fields` 诚实边界
- [x] `UI-001` 内置 WebUI 默认监听 `127.0.0.1:9090`
- [x] `PLAT-002` / `PLAT-003` Windows / Linux / Android (`aarch64-linux-android`) 跨平台编译与 CI 验证
- [x] `DNS-031` / `DNS-032` `proxy_server_nameserver` 节点域名直连解析、AtomDNS 预热/乐观缓存/审计视图
- [x] `PROTO-005` / `PROTO-006` 入站 `hysteria2` 与入站 `tuic` v5
- [x] `benches` Criterion 三基准（`dns_cache` / `rule_match` / `probe_sched`）

## 🚀 2026-12-04 协议全特性与 WebUI 闭环
- [x] `AUDIT-001` WebUI 与安全审计修复：`allowInsecure` 开关、`stats.dns`/`tunStack`/`proxyMode` 真实状态、`local_ip()` `OnceLock` 缓存、`Subscription-Userinfo` 解析、`socks`/`http` 15s 握手超时
- [x] `PROTO-007` SS 0-RTT `accept` 修复 + VMess `chacha20-poly1305`/`none`/`zero` + `UrlTestGroup` 真实隧道 HTTP 测速
- [x] `PROTO-008` TUIC `0-RTT`（`into_0rtt`）与 `udp_over_stream` + Hysteria2 端口跳跃（`server_ports`、`hop_interval`、`?mport=`）
- [x] `PROTO-009` Shadowsocks-2022（`2022-blake3-*` TCP+UDP）+ SIP003 插件（`v2ray-plugin`、`obfs-local`）
- [x] `PROTO-010` VLESS `xtls-rprx-vision` + XUDP（`CMD_MUX`）+ `vless.tls.reality` 兼容实现（Ed25519 + HMAC-SHA512，未实机互通）+ `tls.utls` 指纹
- [x] `CFG-005` Mihomo 转换补齐 `rule-providers`（`http`/`file`/`inline`，支持 `yaml`/`text`/`srs` + `anovex-match` 加载器）与逻辑规则（`AND`/`OR`/`NOT` 含嵌套）
- [x] `DOCS-001` 全仓文档美化排版与真实状态同步（`README.md`、`CHANGELOG.md`、`ROADMAP.md`、`docs/*`、`HANDOFF.md`、`.project/*`）

## 2026-12-04 运行时链路修复
- [x] VMess 出站请求头/KDF/分块长度与 V2Fly、sing-vmess 对齐，并与官方服务端对拍
- [x] DNS profile 隔离：节点域名专用解析器、禁 detour、默认直连 DoH 回退可关闭、无解析器 fail-closed
- [x] TUN 数据面：非阻塞读、逐帧写、TCP MSS/UDP MTU 上界与进程内 rtnetlink 策略路由自愈
- [x] selector / urltest / loadbalance UDP session 委托，消除分组 UDP 会话不支持
- [x] Geo 规则缺库显式告警，规则引用与 `.dat` 路径状态不再静默漂移
- [x] Geo 数据库缺库由内核多源自动下载（用户镜像优先 + 内置加速镜像/上游兜底）、校验后原子落盘，默认 24h 刷新
- [x] `DOCS-002` 全仓文档按代码现状收敛（`README.md`、`CHANGELOG.md`、`ROADMAP.md`、`HANDOFF.md`、`AGENTS.md`、`docs/*`、`.project/*`、`examples/config.toml`）

---

## 📋 Remaining (`PLANNED`)
- [x] `PROTO-011` 入站 `shadowtls` v3（ClientHello 认证 + decoy 透传 + `S`/`C` 链 + `wildcard_sni` + `handshake`/`detour` 桥；7 单测 + 3 e2e）
- [ ] `PROTO-012` 入站 `ssh`（`russh` server `direct-tcpip`/session）
- [ ] `MATCH-004` 接口名 / 网络类型（Wi-Fi / Cellular）路由匹配数据源


## 2026-12-06 协议细节优化（对照 sing-box 源码与官方文档）

- [x] `TD-011` SOCKS5 出站 UDP ASSOCIATE：`connect_udp_session()` + `Socks5UdpSession`（OutboundUdp），复用控制连接、BND.ADDR unspecified 回落 peer IP、FRAG≠0 丢弃不摧毁关联；3 编解码单测 + 2 双 runtime e2e。
- [x] `PROTO-011` / `TD-014` 入站 `shadowtls` v3 + `TD-023` hmacIgnore：手写 ClientHello/SNI 解析、`wildcard_sni` 三态、decoy 透传与重打标签、`S`/`C` 链记录层、loopback `detour` 桥、取消安全帧解码；配置校验拒自身/tun/redirect/tproxy/嵌套。
- [x] `TD-029`（部分）AnyTLS padding scheme：上游完整默认 scheme、`padding-md5` 协商、`CMD_UPDATE_PADDING` 下发、waste 帧与认证块 padding；md5 `75cff2ad...` 常量比对单测。
- [x] 质量门禁：`cargo fmt --all`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings` 全绿。
- [x] AnyTLS 客户端会话复用：`SessionPool` + 单会话多 stream + 空闲过期 + 失败回退；3 项 e2e（顺序复用 / 并发复用 / 死会话快速失败）。
- [x] `TD-029` Naive padding：`Padding` 头 + 双向前 8 次写分帧 + 入站强制校验（400/407）；TD-029 全项关闭。
- [x] `TD-033` AnyTLS 每流缓冲隔离：512 KiB/流、8 MiB/会话、512 流上限，超限只失败该流；e2e 64 MiB 洪水下同会话其他请求仍可用。
- [ ] `TD-023` 剩余：与真实 sing-box 客户端（uTLS TLS 握手）互通实测。

## 2026-12-06 审计后剩余任务

- [ ] `TD-022` WireGuard/WARP：实现 smoltcp IP 封装数据面，或永久保持“仅自有对端实验”定位并在文档/校验中禁止标准 WG 预期。
- [x] `TD-023` ShadowTLS v3：decoy `hmacIgnore` 链已实现（出站忽略链 + 服务端重打标签/XOR），入站 v3 同步落地；遗留仅“未与真实 sing-box 客户端互通实测”。
- [x] `TD-024` VMess 入站 SHAKE128 chunk masking + global padding 已实现（参考向量单测）。
- [x] `TD-025` DNS Unknown RDATA 已覆盖 DNAME/KX/RP/AFSDB/RT/PX/NAPTR 去压缩与重编码。
- [x] `TD-026` DoH 服务端已接入 `ConnectInfo`，`source_ip_cidr` 对 DoH 生效。
- [x] `TD-027` DNS 接管已用 `SO_MARK=0x1a2b` + nft/iptables mark ACCEPT 排除自身上游。
- [x] `TD-028` `[testing] enabled/interval/test_url` 已消费，其余旋钮校验期拒绝；API 端口冲突已校验。
- [x] `TD-029`（关闭）Hysteria2/TUIC 入站 session/分片表上限；AnyTLS padding scheme + 会话复用 + 每流缓冲隔离；Naive padding 已实现并端到端验证。
- [x] `TD-030` TUN IPv6 地址/路由与按 MTU 计算 MSS/UDP 上限已实现（MemoryTunDevice IPv6 e2e；实机 IPv6 未复测）。
- [x] `TD-031` 出站 `detour` 已用本地 TCP bridge 实现（单跳，TCP 承载协议），见 `anovex-runtime/src/detour.rs` 与 `detour_e2e`。
- [x] `TD-032` DoH detour 已复用 TLS+h2，DoQ/DoH3 endpoint 按地址族创建；DoT/TCP keep-alive 仍未暴露。


## 2026-12-07 全仓复审后新增待办（详见 DEBT.md TD-060..070）

- [x] `AUDIT-1207` 12 crate 逐文件复审 + TD-034..059 修复（26 项，含 3 项远程进程级崩溃）
- [x] `TD-054` 监听地址规范化与同族重叠判定（负对照回归 `listeners_that_resolve_to_the_same_socket_are_rejected`）
- [x] `TD-051/052/053` urltest 完成序错配 / 单飞取消卡死 / 多组仅刷新最后一个
- [ ] `TD-061` API 默认鉴权策略：绑非环回时强制生成并持久化 secret、`/auth/refresh` 落盘、Host/Same-Origin 校验
- [ ] `TD-066` 路由动作语义：`bypass` 当前等价拦截；`sniff`/`resolve`/`hijack-dns`/`predefined` 命中后不终止评估 —— 按 D-0006 改显式拒绝或补齐实现
- [ ] `TD-062` v2ray StatsService：鉴权 + gRPC 帧长上限 + 查询正则长度/缓存
- [ ] `TD-063` 订阅导入内网地址阻断（RFC1918 / 环回 / link-local / 元数据 IP）与错误串不回显内部响应
- [ ] `TD-064` `/service/stop` 僵尸守护与 `/service/start` 虚假 `running:true`
- [ ] `TD-065` `local_ip()` OnceLock 跨接口变更失效
- [ ] `TD-067` 配置诚实清单：把「解析但无消费者」的字段并入 `reject_ignored_fields`
- [ ] `TD-068` 规则集/Geo 解析与 SRS trie 重建移入 `spawn_blocking`，并为线性 rank/select 建索引
- [ ] `TD-069` TUN 用户态流表上限与半开/空闲老化
- [ ] `TD-070` `reality` / `wireguard` 出站 `detour` 接线或显式拒绝
