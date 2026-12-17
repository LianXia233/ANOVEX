# Technical Debt

- TD-001 ~~anovex-dns 依赖中 hex/bytes/url/ipnet 部分未使用~~ 已复核关闭：源码实测 bytes 57 处、url 12 处、ipnet 3 处在用，hex 未在 manifest；clippy `-D warnings` 无告警，无需清理
- TD-002 Stream 枚举手写 AsyncRead/AsyncWrite，未做 poll_write_vectored 优化
- ~~TD-003 DNS 引擎的失败切换是“主 server + 其它轮询”，未实现 per-server 健康评分~~（已优化：成功率 + EWMA 延迟评分排序，见 CHANGELOG Unreleased）
- TD-004 ~~截断未保留 EDNS OPT~~ 已解决：`truncate_response` 重写——按 RFC 2181 §9 **整组丢 RRset**（同名同类型同 class 一起走）、顺序为 answer → authority → 非 OPT additional，OPT 最后才丢（RFC 6891），TC 恒置位；4 单测覆盖（不截断原样返回 / 截断后 OPT 仍在且 TC 置位 / 只丢超尺寸 RRset / 只剩 question 仍可解析）。
- TD-005 配置热加载只有 diff，没有“应用+失败回滚”执行器
- TD-006 ~~anovex-recovery / anovex-platform / anovex-api 仍是占位~~ 已解决：recovery 动作真实接线、platform DNS 接管 + /proc 进程数据源、api REST 端点均落地；anovex-route 的 fallback 仍只实现手动选择
- TD-009 ~~代理链无环检测缺失~~ 已解决：`validate.rs::check_detour_cycles` 对出站 detour/group 边做三色 DFS，配置期拒绝环；`outbound_detour` 覆盖全部 21 种出站类型
- TD-010 ~~urltest 只测成员端点 TCP 延迟，未通过代理隧道测真实请求延迟~~ 已解决：`UrlTestGroup` 配置 `url` 后经各成员出站隧道真实发起 HTTP 探测并计算端到端 RTT
- TD-011 ~~SOCKS5 出站 UDP ASSOCIATE 缺失~~ 已关闭：`Socks5Outbound` 抽出 `handshake()`，新增 `Socks5UdpSession`（实现 `OutboundUdp`）经 `connect_udp_session()` 暴露，独立 UDP socket + 复用控制连接；BND.ADDR 为 unspecified 时回落到控制连接 peer IP（避免域名重解析）；FRAG≠0 与畸形包丢弃而不摧毁关联；monitor 任务监视控制连接 EOF 置 closed。测试：3 编解码单测 + 2 双 runtime e2e（单关联两目标 / 不可达目标不摧毁关联）。HTTP 出站无 UDP（对齐上游）。
- TD-012 ~~字节统计（bytes_up/down）未接入 relay~~ 已复核关闭：`inbound/mod.rs::dial_via_router` 统一用 `TrackedStream` 包裹 TCP 数据流，`poll_read/poll_write` 经 `add_down/add_up` 计入连接与全局 Counters
- TD-007 ~~规则集下载无条件请求~~ 已解决：`RuleSetLoader` 把上游 `ETag`/`Last-Modified` 存进旁路 `.meta`，下次带 `If-None-Match`/`If-Modified-Since`，304 直接用缓存（缓存缺失则退回无条件重取）；测试用本地 HTTP 源验证第二次必然带条件头且命中 304。
- TD-008 ~~未实现 process/user 平台相关匹配器的数据源~~ 已解决：Linux `/proc` socket inode → pid → comm/exe/uid 只读反查并注入路由上下文，process_name/process_path/user_id 真实命中 e2e；package/wifi/接口/网络类型数据源仍未落地

- TD-013 ~~cookie reply 单向~~ 已补齐 responder 侧：`cookie_reply()`（XChaCha20-Poly1305，AAD=收到的 MAC1，报文 type 3 / receiver=发起方 index / 24B nonce）、`initiation_cookie_required()`（cookie = keyed-BLAKE2s-128(cookie_key, ip||port)，MAC2 覆盖到自身之前的整段消息，与 wireguard-go `AddMacs` 的 `msg[:size-CookieSize]` 一致）、`process_initiation_with_cookie()`。测试：确定性往返（含「换端口 MAC2 失效」）+ 真实 UDP 往返（客户端收到 cookie reply 后必须带 MAC2 重发，隧道才建立并回显数据）。说明：ANOVEX 目前只有 WG 出站、没有 WG 服务端，该能力是协议层实现，供后续入站/自建对端使用。
- TD-014（部分解决）入站 shadowtls v3 已实现（见 TD-023）；ssh **入站**仍未实现（上游 sing-box 亦无 ssh 入站，属 PROTO-012 自研项，保持 PLANNED）；入站 hysteria2 / tuic v5 与出站方向均已实现并 e2e。
- TD-015 Windows CI 仅跑 clippy，不跑测试；Windows 下 TUN/ICMP/接管为显式 Unsupported，测试仅在 Linux 覆盖。Windows 本地已用 `cargo test --workspace -j 2` 全量验证（286 项）。
- TD-016（已解决，见 TD-026）DoH 服务端已通过 axum `ConnectInfo` 填充客户端 IP，`source_ip_cidr` 对 DoH 入站生效；UDP/TCP/DoT 同样支持。
- TD-017 AtomDNS 路由学习（直连/代理/无 A/无 AAAA 记忆 + TTL）未实现；DoT/TCP 上游 keep-alive 连接池复用未实现（已优化：TCP/DoT 4 条空闲连接 LIFO 池；UDP 共享 socket + 事务 ID 重写 demux；DoQ/DoH3/DoH(reqwest) 已复用）。
- `TD-018` Mihomo 转换未覆盖：`SSR`/`snell`/`hysteria` v1/`.mrs` 二进制 rule-provider（上游 sing-box 亦无这些协议/格式，按「上游没有的不做」保持告警跳过）；`vless REALITY`（`reality-opts` → `tls.reality` + `tls.utls` + `flow`）已补齐并单测；hysteria2 `up/down` 改为明确告警丢弃，不再生成校验必失败的配置。
- TD-019 已解析但未实现的配置字段（domain_strategy/bind_interface/udp_over_tcp 等）目前在校验期显式拒绝；实现后需同步移除拒绝并补 e2e。入站 sniff（明文/透明入站）、VLESS `packet_encoding = "xudp"` / `xtls-rprx-vision` / `tls.reality` + `tls.utls`、Shadowsocks-2022 + SIP003、VMess `chacha20-poly1305` / `none` / `zero`、Hysteria2 端口跳跃、TUIC `udp_over_stream` / `zero_rtt_handshake`、TUN `auto_route` / `route_table` / `route_mark` / `route_rule_priority` 均已实现并解除拒绝；TUN 数据面 sniff 仍未实现，保持显式拒绝。
- TD-020（已关闭）GeoIP / GeoSite `.dat` 缺库自动下载已落地：内核按用户镜像 → 内置加速镜像/上游顺序直连下载、校验后原子落盘，默认 24h 刷新；`update_interval = "0s"` 可关闭。若全部源失败仍落入 `final` 并告警。
- TD-021 legacy fake-IP 仍保留配置字段兼容识别与跳过告警；待下游配置清理完成后可移除兼容层。

## 2026-12-17 DNS 引擎优化后补完批次

- DNS 健康评分、UDP 共享 socket demux、TCP/DoT 4 连接池（TD-003 / TD-017 剩余）见 CHANGELOG。
- `route.rule_set[].update_interval` 定时刷新接线（TD-067 最后一项）；`inline` 规则集带 `update_interval` 校验期拒绝。
- `recovery.restore_dns/restore_routes/restore_interfaces` 门控接线（关闭时对应恢复动作显式失败），单测覆盖。
- Mihomo VLESS `reality-opts` + `flow=xtls-rprx-vision` 原生映射（TD-018 剩余），单测覆盖；hysteria2 `up/down` 不再输出被校验拒绝的字段（修复既有 2 个失败单测）。
- 复核 `ReloadConfig`：`requires_restart` 已诚实返回错误，DEBT 旧描述已过期。
- 按「上游 sing-box 没有的不做」跳过：入站 `ssh`、AtomDNS 路由学习、Mihomo SSR/snell/hysteria v1/.mrs 转换。上游有但尚需独立大改的：WireGuard/WARP 真实 IP 封装数据面（需 smoltcp netstack 客户端栈）、TUN 数据面 sniff。

## 2026-12-05 代码审计修复批次

- FIX-001（已修复）TUIC UoT `TuicUdpStreamSession::drop` 用 `tokio::sync::Mutex::try_lock` 清理 dispatch 表，锁竞争时静默跳过导致 assoc_id 残留、late packet 无界入队。改为 `parking_lot::SyncMutex` 同步锁 + `lock()` 可靠清理。
- FIX-002（已修复）TUIC UoT UDP 分发用 `unbounded_channel`，消费停滞时无界增长。改为 `mpsc::channel(256)` + `try_send`（满则丢弃最新数据报，符合 UDP 语义），并为 connection-wide demux 加背压保护。
- FIX-003（已修复）WebUI `webui_file()` 每次请求 `Box::leak(mime.to_string())` 造成持续内存泄漏。改为静态 MIME 映射表 `webui_mime()`，并移除 `mime_guess` 依赖。
- FIX-004（已修复）TUN `relay_task` 每轮循环 `vec![0u8; 8192]` 重新分配。改为循环外单次分配、按实际读取长度切片复用。
- FIX-005（已修复）transparent.rs CMSG 解析用 `cmsg_len` 直接判断数据长度，未扣除 cmsghdr 头部，可能越过 cmsg 数据区读取（control buffer 内不 UB 但语义错误）。改为 `cmsg_len - size_of::<cmsghdr>()` 精确判断。
- FIX-006（已修复）FFI unsafe 块 SAFETY 契约覆盖不足（11/32）。为 transparent/tun/icmp 的 socket/ioctl/recvmsg/CMSG/sockaddr 转换补齐 SAFETY 注释，提升至 30/32。
- FIX-007（已修复）`anovex-option` 的 `tempfile` dev-dependency 完全未使用，删除。
- 保留建议（需 benchmark 证据，未改）：TD-002 vectored I/O、WebUI feature 裁剪开关、大文件拆分。均在无实测基线前不盲目改动。
- （原「DNS 缓存分片/splice 零拷贝需实测未改」条目已作废：两项已在本批次前实现并有 benchmark/单测证据，见下。）

## 2026-12-05 数据面性能优化批次（吸收 VPP 零拷贝/无锁理念）

- PERF-001（已实现）DNS 缓存分片：由单 `Mutex<LruCache>` 改为 16 分片独立锁，容量守恒、稳定 hash 路由，TTL/负缓存/乐观刷新/快照语义不变。benchmark `dns_cache/concurrent_get`：8 线程 10.32ms→3.41ms（3.0x）、4 线程 5.49ms→2.33ms（2.36x），单线程略慢。
- PERF-002（已实现）Linux TCP 零拷贝 relay：`anovex-common::zerocopy::splice_bidirectional` 用 `splice(2)` + pipe 在内核搬运字节，去掉每连接 8KiB 用户态缓冲与两次拷贝；非 Linux/异常 errno 自动降级。
- PERF-003（关键修复）splice 此前是死代码：`inbound::relay_tcp` 的 downcast 目标是 `TrackedStream<TcpStream>`，但实际链为 `TrackedStream<Box<dyn OutboundStream>>`→`TcpStream`，且透明代理数据面 `transparent.rs` 仍走 `copy_bidirectional`。修正两级 `as_any()` 穿透（注意 `Box<dyn OutboundStream>` 命中 blanket impl 需 `**remote` 解引用），并将透明代理接入 `relay_tcp(.., zero_copy=true)`。sniff 用 `peek()` 不消费字节，接入安全。
- PERF-004（Send 修复）`&TrackedStream<Box<dyn OutboundStream>>` 非 `Send`（`dyn OutboundStream` 非 `Sync`），跨 `.await` 破坏 spawned task 的 `Send`。把 downcast 隔离到同步 helper `direct_tcp_stream`，只让 `&TcpStream` + 轻量 `ZeroCopyAccountant`（`Send`）跨 await；splice 绕过 poll hook 的字节统计由 accountant 精确补偿。
- 新增单测 4 项：`direct_tcp_stream_recovers_bare_socket` / `rejects_framed_outbound`（downcast 正确性）+ `splice_relays_both_directions` / `splice_moves_large_payload`（256KB 载荷一致）。fmt / clippy `-D warnings` / check 全绿；全量测试除既有环境依赖用例 `vmess_interop`（外部参考服务 ConnectionRefused）外通过。
- PERF-005（已实现）StatsRegistry 热路径解锁：`StatsRegistry::counter_handle` 在连接建立时（冷路径）一次性预解析 4 个命名计数器为 `Arc<AtomicU64>` 缓存到 `StatNames`；`TrackedConnection::add_up/add_down` 热路径从「每 chunk 拿 RwLock + String 哈希查找」改为直接 `fetch_add`。reset 用 `swap(0)` 原地清零、不移除条目，缓存句柄持续有效（新增单测 `counter_handle_survives_reset_and_shares_value` 验证）。证据等级：代码层确定性优化（消除每 chunk 锁+哈希），未做 microbenchmark（common crate 无 criterion 配置，避免引入新依赖）；20 项 common 单测 + 93 项 protocol 单测 + clippy 全绿。

## 2026-12-05 全量审计修复批次（P0 优先）

### 已修复（有源码/测试/实机证据）

- FIX-101 DNS `Name::decode`：压缩指针改为严格后向（RFC 1035），标签数与 253 字节上限在分配前累计检查；修复小报文放大 OOM + 前向指针链路。单测 `forward_compression_pointer_is_rejected` / `overlong_label_chain_is_rejected_early`。
- FIX-102 SRS：zlib 解压上限 64MiB；IP range→CIDR 改为最大对齐块（原实现恒展开 `/32`、全范围死循环）。单测 `range_tests::*`。
- FIX-103 SOCKS5 UDP 头越界 panic：IPv4 下界 8→10、IPv6 20→22；单测覆盖 0..10/0..22。
- FIX-104 Shadowsocks 入站 UDP 不再扩大绑定到通配地址；校验层同时登记 TCP+UDP 监听冲突。
- FIX-105 HTTP 入站：`read_headers` 返回 header 之后的余量并转发（absolute-form body 与 CONNECT 早发 ClientHello 不再丢失）；单测 `read_headers_returns_bytes_after_the_header_block`。
- FIX-106 VLESS 出站：CONNECT / XUDP 均读取并校验响应头 `[version][addon_len]`，消除每条隧道开头注入 `00 00` 的数据损坏。
- FIX-107 写路径 `Pending` 重发：SS 经典、SS-2022、VMess（两种 writer）、SIP003（obfs-http/obfs-tls）、VLESS Vision 均增加 pending 长度，重试只 drain、不重复加密/发送。
- FIX-108 SS-2022：TCP 首包按 SIP022 写入 1..900 随机 padding 且 salt+双头单次写；UDP 响应按 server→client 布局解析（client_session_id），并补切片越界检查；单测覆盖方向布局。
- FIX-109 Tor 出站：IP 字面量服务器按 IP 保留（此前严格节点解析器拒绝 `127.0.0.1`）；单测。
- FIX-110 Hysteria2：补齐 Salamander obfs（BLAKE2b-256 + 8B salt + XOR，含 Python 参考向量）；UDP 分片发送/重组 + 连接级 session demux（并发 UDP 不再互相偷包）；入站 h3 accept 与 `accept_bi` 竞争修复。aarch64 实机 TCP/UDP 并发验证通过。
- FIX-111 TUIC v5：native UDP 连接级 assoc demux + 分片发送；UoT 原有 demux 保留。aarch64 实机 native/UoT UDP 并发验证通过。
- FIX-112 TUN：TCP 只接受按序段（重复/乱序只回当前 ACK，不再重复写/静默丢弃）；`DirectOutbound` 的 UDP 会话补齐 `override_address/override_port`（此前 TUN UDP 回注目标再次进入 TUN，形成环路并耗尽 FD）。
- FIX-113 透明代理 UDP：`IP_ORIGDSTADDR`/`IPV6_ORIGDSTADDR` 按完整 `sockaddr_in`/`sockaddr_in6` 解析（旧实现整体错位 2 字节）；纯解析函数单测 + aarch64 netns nft REDIRECT TCP/UDP 实机验证。
- FIX-114 nft DNS 接管命令：`nft -f -` 脚本从 stdin 写入并加 15s 超时；回滚备份持久化到 `<resolv.conf>.anovex-bak` + backend meta，崩溃/重启后可恢复；接管时保留原 search/options。
- FIX-115 ICMP 探测：Linux ping socket 回包判定改为 8 字节 ICMP 头 + type/seq 匹配（原判定永不成立）；TTL 明确返回未知而非读负载。
- FIX-116 API：`percent_decode` 改为字节级解析，修复 `%` 后跟多字节 UTF-8 的切片 panic。
- FIX-117 配置诚实边界：`http/mixed` 入站 TLS、`http` 出站 TLS/path/headers、独立 `type="reality"`、DNS 上游 bind/interface/headers/independent_cache、TUN include/exclude/route_address/platform、`log.output`、`experimental.clash_api.external_ui` 均改为显式 `Unsupported`；单测覆盖。
- FIX-118 默认出站：未配置 `route.final` 时优先 `direct`，否则告警后取第一个，避免静默把全部流量送给第一条代理。
- FIX-119 DoQ/DoH3：按目标地址族创建 QUIC endpoint（此前固定 `0.0.0.0` 导致 IPv6 首次解析失败）；DNS UDP 截断补齐 TCP 回退；单响应体长度上限放宽到 65535 并加边界检查。
- FIX-120 其它：DNS 组 race 不再让 SERVFAIL 击败正常应答；singleflight leader 取消时 Drop guard 清理 inflight；SRS full-range 不再死循环；DNS `hosts` 支持 `path` 文件合并；`hosts`/`fakeip` 裸地址在构建期正确识别。

### 仍未解决（诚实遗留，禁止按“已支持”使用）

- TD-022 WireGuard/WARP 数据面（未解决）：握手/MAC1/cookie/注册是真实标准实现，但数据面是“应用字节流直接作为 WG payload 的私有单流隧道”，不封装 IP，**无法与 wg-quick / Cloudflare WARP 边缘互通**。要么实现 netstack（smoltcp IP 封装 + 内部 TCP/DNS/ARP），要么明确保持“仅 anovex 自有对端实验”定位。
- TD-023 ~~ShadowTLS v3 decoy `hmacIgnore` 未实现~~ 已关闭：出站忽略链（`ignore_armed` + 无后缀链 `verify_no_update`）与服务端侧 decoy app-data 重打标签 + XOR 均已按上游 `shadowtls` 库语义实现；同时补齐 **v3 入站**（ClientHello 解析/SNI 提取、`wildcard_sni` off/authed/all、未认证流量 decoy 透传、`S`/`C` 链记录层、`handshake` + loopback `detour` 桥、取消安全的 `FrameDecoder`）。测试：7 单测 + 3 e2e。**遗留**：未与真实 sing-box 客户端（uTLS 真 TLS 握手）互通实测，当前为 anovex↔anovex 语义验证。
- TD-024（已解决）VMess 入站 chunk masking/global padding：`0x04`/`0x08`（以及 `0x01/0x05/0x09/0x0d` 组合）已按 VMess AEAD 语义接入 SHAKE128 长度掩码与随机 padding；单测 `chunk_masking_matches_reference_vector` / `masked_padding_roundtrip` 覆盖参考向量与回环。
- TD-025（已解决）DNS 未知 RR 压缩指针：新增 `DNAME/KX/RP/AFSDB/RT/PX/NAPTR` 解析并在重编码时重新压缩，未知类型保留原始 RDATA；单测 `compressed_unknown_tests` 覆盖压缩指针重写。
- TD-026（已解决）DoH 入站客户端 IP：axum 路由改用 `into_make_service_with_connect_info`，`source_ip_cidr` 规则对 DoH 入站生效；e2e 覆盖。
- TD-027（已解决）DNS 接管自环：核心出站 socket 统一 `SO_MARK=0x1a2b`，nft `meta mark 0x1a2b accept` 与 iptables mark ACCEPT 规则排除自身上游；测试断言 3 条规则。
- TD-028（已解决）`[testing]` 未消费旋钮与 API 端口冲突：`enabled/interval/test_url` 作为 urltest 默认值消费；其余 `test_*`/`degraded_rtt_ms`/`unhealthy_loss_ratio` 在配置校验期显式拒绝；`experimental.api` 与 `clash_api` 端口冲突校验并测试。
- TD-029 ~~入站资源上限 / AnyTLS padding / Naive padding~~ 已关闭：Hysteria2/TUIC 入站已加 session/分片表上限与任务回收；AnyTLS **padding scheme**（默认 scheme、`padding-md5` 协商、`CMD_UPDATE_PADDING`、waste 帧）+ **客户端会话复用**（`SessionPool`，30s 空闲过期、上限 8）+ **每流缓冲隔离**（TD-033）均已实现；**Naive padding 已实现**：客户端每连接发 `Padding` 头（30–61 字符、前 16 位取自 `!#$()+<>?@[]^`{}`、其余 `~`），双向前 8 次写按 `[len:u16 BE][pad:u8][data][零填充]` 分帧、>65535 切块，接收侧按任意 chunk 边界解帧；入站与上游一致地**强制校验** `Padding` 头（缺失 400、认证失败 407、非 CONNECT 400）并回显新头。测试：padding 单测 4 项 + 端到端隧道 + 未加 padding 被拒 e2e。
- TD-030（已解决）TUN IPv6/MTU：平台层安装 `fd00:99::1/126` 地址与 v4/v6 策略路由（`AF_UNSPEC` fwmark），TUN 桥按配置 MTU 推导 TCP MSS/UDP 上限；MemoryTunDevice IPv6 TCP/UDP e2e + aarch64 实机 IPv4 真内核 TCP/UDP 已验证；**IPv6 平台接线已有代码与单测，但尚未在实机复测**。
- TD-031（已解决）`outbound.detour`：运行时新增 `anovex-runtime/src/detour.rs` 本地 TCP bridge，按「协议拨号器 → 127.0.0.1 桥 → detour 出站 → 真实服务器」链路工作。支持 Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH 的 TCP 拨号；UDP 仅 VLESS/Trojan/VMess 可用（其 UDP 封装在到服务器的 TCP 隧道内），Socks/HTTP 出站本身无 UDP，Naive/AnyTLS/ShadowTLS/SSH 无 UDP。Shadowsocks/Hysteria2/TUIC/WireGuard/WARP/REALITY/组与 QUIC 传输仍在校验期显式拒绝；仅支持单跳 detour，嵌套拒绝。e2e `detour_e2e` 覆盖 SOCKS 出站经 bridge 到上游的真实回环。
- TD-033 ~~AnyTLS 单流卡死会反压整条会话~~ 已解决：改为每流无界队列 + 字节预算（单流 512 KiB、会话 8 MiB、并发流上限 512），读循环不再对任何 stream 做 `await`；超预算只把该 stream 置 `cancel` 并向服务端发 FIN，其余 stream 不受影响。e2e `anytls_stall_isolation_e2e` 验证：64 MiB 洪水 + 客户端不读时，同会话第二个请求仍 <8s 完成，且卡死流被切断（反向对照放大预算后该用例失败，卡死流会持续投递 33 MB+）。
- TD-032（已解决）DoH detour 连接复用：`HttpsDetourTransport` 复用 TLS+h2 连接（失效重建、响应体 65535 上限）；DoQ/DoH3 endpoint 按目标地址族创建；DoT/TCP keep-alive 配置仍未暴露（不构成功能缺失）。

## 2026-12-07 全仓复审（12 crate 逐文件）+ P0/P1 修复批次

本轮对 `anovex-protocol` / `anovex-dns` / `anovex-match` / `anovex-route` / `anovex-probe` /
`anovex-option` / `anovex-runtime` / `anovex-api` / `anovex-platform` 做逐文件复审。
**release 配置 `panic = "abort"`（Cargo.toml `[profile.release]`）是本轮所有 panic 类问题的放大器：
任何一个数据面任务 panic 都会终结整个路由进程，而不是只断一条连接。**

### 已修复（均有代码/测试证据）

- TD-034（已解决）**REALITY 未认证路径远程 OOB panic**：`parse_server_hello` 的长度门写成
  `< TLS_HEADER + 4 + 2 + TLS_RANDOM_SIZE`（即 43），随后立刻索引 `server_hello[43]`。ClientHello
  是明文，任何链路上的对端都可以回一条 38 字节 payload 的 ServerHello → 43 字节报文通过检查 →
  越界 → `abort()`。修成 `SH_SESSION_ID_LEN_OFFSET + 1` 并补 cipher suite 的 `cursor + 2` 边界。
  回归测试 `truncated_server_hello_lengths_are_rejected_not_panicking` 遍历 0..len 全部前缀；
  **负对照**（把门改回 `+0`）报 `parse_server_hello panicked on a 43-byte ServerHello prefix`，
  证明用例有效。
- TD-035（已解决）**SRS ipset 解压后 CIDR 展开无上界**：`MAX_SRS_DECOMPRESSED` 只限制*输入*字节，
  而一段 `(from,to)` 约 10 字节可展开成 62 个 `String`（实测），1M range 上限对应 ~2.6 GiB，
  64 MiB 解压上限对应 ~17 GB。订阅一个规则集 URL 即可 OOM 掉整个进程。改为对*输出*条目数
  独立设 `MAX_SRS_CIDRS = 250_000` 预算并在超限时报错。
- TD-036（已解决）**mihomo 逻辑规则递归无深度限制 → 栈溢出**：`build_logical_rule` ↔
  `build_rule_condition` 互相递归且无 depth 参数，`AND,((AND,((…` 的嵌套层数等于括号层数；
  订阅导入 / `import-local` / `/config/validate` 三条路径都会走到，栈溢出是 SIGSEGV（比 panic 更糟）。
  加 `MAX_LOGICAL_RULE_DEPTH = 32` 并贯穿两个函数，超限按既有约定 warning + 跳过。
- TD-037（已解决）**REALITY 分片记录恢复即错位**：`poll_read_records` 把 `payload`/`filled` 放在
  栈上，而 `read_header_len` 在每轮开头归零。TLS 记录跨 TCP 段是常态（16 KiB 记录必然跨段），
  任何一次 `Pending` 都丢掉已读的 N 字节，重入后把下一段密文的前 5 字节当作记录头 → 该连接之后
  永久错位。改为 `read_payload` / `read_payload_len` 字段续读（本仓 `ChunkReader`、
  `shadow2022::ReadPhase` 已经是这个写法），解密后归零。
- TD-038（已解决）**ShadowTLS 短写后返回 `Pending` 但不注册 waker**：4 处
  （`ShadowTlsStream` / `ShadowTlsServerStream` 的 `poll_flush` + `poll_shutdown`）在
  `Ready(Ok(n)) if n < record.len()` 时把余部塞回队列并返回 `Pending`。内层 `poll_write` 已经
  返回 `Ready`，没有人会再唤醒该任务 → 隧道带半条记录永久挂死。改为循环泵剩余字节，只在真正
  `Pending`（会注册 waker）时让出，并补 `Ok(0)` 的 `WriteZero` 分支。
- TD-039（已解决）**WebSocket `poll_write` 静默丢弃并谎报已写**：仅当 `write_queue.is_empty()`
  才把 `buf` 编码入队，否则直接排空队列里的旧帧后返回 `Ok(buf.len())`。`poll_read` 收到 Ping 会
  入队一条 Pong，因此**服务端发一个 Ping 就会吞掉调用方的整块数据**（`write_all` 认为已成功）。
  新增 `write_pending_payload` 状态位，改为「先排空积压、队列空了才接管 `buf`」，只有自己的帧
  发完才返回 `Ok(buf.len())`。
- TD-040（已解决）**VMess AEAD chunk nonce 每 1 GiB 必然重用**：nonce 布局是
  `counter_be16 || iv[2..12]`，计数器 `u16` 且 `wrapping_add`，`MAX_CHUNK = 1<<14` →
  65536 × 16 KiB = 正好 1 GiB 之后同一密钥下 nonce 重复（AES-GCM 密钥流重用且 tag 可伪造，
  ChaCha20-Poly1305 密钥流重用），单向一条大下载就能触发，且完全静默。字节序是线格式、不能加宽，
  故改为 `checked_add` + 耗尽即终止该流（4 处调用点，读写双向），错误信息说明需要重新握手。
- TD-041（已解决）**REALITY 握手缓冲无上界**：`complete_tls13_handshake` 的
  `while !server_finished` 只限单条记录 `MAX_RECORD`，不限记录条数与总量；服务端（xray 路径在验证
  证书 HMAC 之前 ServerHello 尚未认证，链路中间人即可）可持续投喂 type-22 记录使客户端内存无界增长。
  加 `MAX_HANDSHAKE_BUF = 256 KiB`。
- TD-042（已解决）**SS-2022 可变长头越界 panic**：`addr_len` 取自对端自己声明的 atyp/域名长度，
  却先 `&var_hdr[..addr_len]` 再检查 `var_hdr.len() < addr_len + 2`（检查晚了一句）。
  `var_len` 完全由对端控制，例如 `var_len = 3, atyp = 1` → `addr_len = 7 > 3` 直接 panic。
  现在切片前先判界（与 `decode_udp_body` 的正确写法一致）。当前入站未接线故尚不可远程触发，
  接线即 P0，提前修掉。
- TD-043（已解决）**认证密钥比较非常数时间**（3 处）：`anytls::server_authenticate` 用
  `hash != expected` 比较对端提交的 32 字节口令哈希（该哈希本身即凭据）；`naive::accept_connect`
  用 `creds == format!("{u}:{p}")`；`shadowtls::HmacChain::{verify,verify_no_update}` 用
  `expected == &full[..HMAC_SIZE]` 比较入站记录 tag。全部改为 `subtle::ConstantTimeEq`
  （同仓 `trojan.rs` / `wireguard.rs` 已是这个约定），ShadowTLS 侧保留失败时也推进链的语义。
- TD-044（已解决）**TUIC 分片重组表无上界**：`parse_packet_bytes` 只在「集齐」时删除条目，
  `packet_id`/`frag_total`/每片长度都由对端选，持续投喂不完整分片即可线性堆内存。
  按本仓 Hysteria2 已有写法补 `MAX_FRAGMENT_SETS = 1024` + 每集 64 KiB 预算 + 30s 陈旧回收 +
  `bytes` 计数。
- TD-045（已解决）**透明代理 UDP 每数据报泄漏一条会话**：`relay_udp` 每收到一个数据报 spawn 一个
  任务并 `open_udp_session`，随后**无超时** `recv_from`。无应答的数据报（DNS 丢包/被防火墙拦掉的
  目标，占多数）让 socket、tracker 连接记录与任务永久留存，按包速即可耗尽 FD/内存。
  改为用 `ctx.udp_timeout` 包裹等待。
- TD-046（已解决）**SSH 出站缓存会话失效后永久不可用**：`session()` 无条件返回缓存的会话，
  且没有任何地方清空它。服务端因空闲超时/重启/NAT 老化关闭连接之后（正常现象），
  后续每次 `channel_open_direct_tcpip` 永远失败——结构体注释还写着「会透明重建」，实际不会。
  改为 `handle.is_closed()` 时清缓存重连（与 `tuic.rs` / `hysteria2.rs` 一致）。
- TD-047（已解决）**DoH / DoH3 响应体无上限**：`https.rs` 直接 `response.bytes()` 缓冲整个 body；
  `h3.rs` 的 `body.len() > 65535` 检查在读取循环**之后**。恶意或被劫持的 DoH 上游每条查询可
  制造 `timeout × 带宽` 的分配，再乘 `exchange_with_failover` 的重试与候选数。
  改为先看 `content_length`，再用 `Response::chunk()` 边读边限 65535
  （不用 `bytes_stream()`，那需要 reqwest 的 `stream` feature，本 workspace 未启用）；
  h3 的检查移入循环并失效会话。
- TD-048（已解决）**22 字节 DNS 报文强制 576 KiB 分配**：`Message::parse` 用报文头里的计数做
  `Vec::with_capacity`，而计数只有常量上限（4096）从未与实际到达字节数比较，记录还没开始解析就
  已经分配。按 `剩余字节 / 5` 夹紧容量。
- TD-049（已解决）**SRS/ipset 之外新增备份解压炸弹防护**：`/backup/upload` 与备份恢复只在
  *压缩后*体积上限 24 MB（且该检查实际被 axum 默认 2 MB body limit 挡住，属于死代码），
  `GzDecoder::read_to_string` 解压侧完全不限。两处改为 `Read::take(MAX_BACKUP_DECOMPRESSED = 64 MiB)`。
- TD-050（已解决）**订阅内容参与 `${VAR}` 环境变量展开**：`Config::parse_with_path` 对每一次解析都
  展开 env 引用，而订阅转换产物同样走这条路径。节点名/口令/URL 里的一段 `${HOME}` 会被替换成
  守护进程的环境值并写进 profile 文件（随后进 WebUI / `/diagnostics` / 错误串），变量未定义时
  整个导入直接失败（远程可触发的配置面 DoS）。新增 `Config::parse_untrusted`：跳过 env 展开与
  `apply_env_overrides`，`profiles::finalize` 改用它；用户自己写入磁盘的配置行为不变。
- TD-051（已解决）**urltest 探测结果按完成序回填成员**：`run_many` 用 `buffer_unordered` 返回
  **完成顺序**，`UrlTestGroup::refresh` 却 `requests.iter().zip(reports.iter())` 按位置配对，
  于是 p50 被记到任意成员头上——并发探测的意义恰恰是完成序 ≠ 提交序。改用 `buffered(n)`
  保序（仍受同一并发上限约束）。这条此前会让 urltest 稳定选中错误的「最快」节点。
- TD-052（已解决）**探针单飞在 leader 被取消时永久卡死该目标**：`run()` 先插 `inflight` 条目再
  `acquire_owned().await` / `execute().await`，只有两条正常完成路径会移除。endpoint 关停、热重载
  `select!`、WebUI 探测被客户端中断都会在持有唯一 `Sender` 的情况下被丢弃——receiver 只有在
  所有 `Sender` 都 drop 后才报错，于是 follower 永久挂起，且之后同一 `dedupe_key` 的探测全部
  加入这条死通道。补 `InflightGuard`（`anovex-dns::engine` 早就是这个写法）。
- TD-053（已解决）**只刷新最后一个 urltest 组**：`build_route` 里 `refresh` 是单个
  `Option<Arc<RefreshHandle>>` 槽位，循环中后一个覆盖前一个，因此配 2 个以上 `urltest` 出站时
  只有最后一个有周期探测，其余的 `current` 永远是 `None`、`pick()` 把全部流量钉在
  `candidates[0]`，且不报错不打日志。改为 `Vec<RefreshHandle>`，runtime 逐个 spawn。
- TD-054（已解决）**端口冲突校验漏判导致「配置合法但启动即 abort」**：`register_listener` 以
  *原始* `listen` 字符串建键，而 `build.rs` 把省略解析为 `127.0.0.1`、空串解析为 `0.0.0.0`。
  于是「省略 listen」+「listen = "127.0.0.1"」、或 `0.0.0.0` 与任一 IPv4 字面量同端口，都能通过
  校验，然后在 bind 处 `abort()`。新增 `canonical_listen_host` + `listen_hosts_conflict`
  （wildcard 只与同族地址冲突，v4/v6 仍算两个 socket）。
  回归测试 `listeners_that_resolve_to_the_same_socket_are_rejected`；**负对照**（还原成原始串建键）
  该用例失败。
- TD-055（已解决）**TaskRegistry 剪枝函数从未被调用**：`prune()` 早就写好了但零调用点，
  每次 `probe/batch`、`system/geo`（仪表盘自动刷新就会周期性打）都留下一条完成态任务连同整个
  `result` JSON，`cancelled` 集合更是只增不减。改为在 profile 调度 tick 上每 300s 剪一次，
  并让 `prune()` 同时回收 `cancelled` 里已不在 `tasks` 中的 id。
- TD-056（已解决）**DNS 缓存命中率虚报**：`get()` 真正的 miss（键不存在）经 `guard.get(key)?`
  直接返回，不加 `misses`；只有「过期」分支加。于是冷缓存的 `hit_ratio()` 恒约 1.0，
  WebUI/审计口径全错。改为 miss 也计数。
- TD-057（已解决）**`PATCH /profiles/{id}` 静默清空订阅 URL**：`meta.url = body.url` 无条件赋值，
  任何不带 `url` 字段的 PATCH 都会把订阅源抹掉——结果是那个 profile 之后再也不自动更新，
  用户完全看不见。改为仅在非空时覆盖。
- TD-058（已解决）**mihomo 转换把 hysteria2 `up`/`down` 静默丢掉**：mihomo 实际写成
  `"500 Mbps"` 这类字符串，`map_u64` 解析失败后既不落字段也不告警，违反本仓「不得静默丢弃」的
  硬约束。改为逐键区分「没配」与「配了但不是纯数字 Mbps」，后者产 warning。
- TD-059（已解决）**`doq_runtime_e2e` 在 2 核满载下假红**：4s 预算是单次 QUIC 握手的墙钟预算，
  全量并发时被调度饥饿顶掉（隔离连跑 3 次 0.08–1.13s 通过）。按本仓 `doh3_runtime_e2e` 的既有
  先例统一到 20s 并写明理由，既吸收饥饿又仍能捕获真挂死。

### 本轮复核后确认「文档与代码漂移」并纠正

- `NEXT_TASKS.md` 末尾 `- [ ] TD-011 SOCKS5 出站 UDP ASSOCIATE 仍未实现` 与
  `DEBT.md` TD-011（已关闭）、提交 `56ccb82`、`QUALITY_STATUS.md` 记录直接矛盾 → 已删除该条。
- `AGENTS.md`「当前阶段」仍把 入站 `shadowtls`、AnyTLS 会话复用/padding、SOCKS5 出站 UDP、
  ShadowTLS `hmacIgnore` 列为剩余项，这些均已实现 → 已按代码收敛。
- `CURRENT_PHASE.md` PLANNED 第 4 项「Naive padding（TD-029 剩余）」已实现（提交 `a95e9a9`）→ 移除。

### 仍未解决（诚实遗留，禁止按「已支持」使用）

- TD-022 WireGuard/WARP 数据面仍不封装 IP，无法与 wg-quick / Cloudflare WARP 边缘互通。
- TD-002 Stream 枚举仍未实现 `poll_write_vectored`（无实测基线，不盲目改）。
- TD-003 DNS 仍是「主 server + 其它轮询」，无 per-server 健康评分。
- TD-005 配置热加载：本轮确认**进程内并不存在重配路径**——所有 `PUT /config` 类端点都是
  「校验 → 落盘 → 退出等待 supervisor 重启」。因此不存在「半重配 / 无监听」状态，
  但反过来也没有 apply+rollback 执行器：`Runtime::start` 任一 bind 失败即整体退出，
  且不会回滚 `write_config_text` 早已写好的 `.toml.bak`（例：`external_controller` 端口被占
  → 重启循环，WebUI 与内核同端口一起没掉）。另外 `recovery.rs::ReloadConfig` 在
  `load::diff` 把任何真实变更都标 `requires_restart` 的前提下只会「什么都没变」才成功，
  却仍记一条 `config reloaded` 并向熔断器报 `Recovered` ——这是装饰性成功，应改为显式失败。
- TD-060 入站 `ssh`（PROTO-012 自研项）、MATCH-004 接口/网络类型匹配数据源：仍未实现。
- TD-061 ~~API 默认无鉴权且 Host 校验缺失~~ 已解决：`clash_api.secret` 为空且监听非环回地址时启动自动生成 32 位密钥并写入配置目录旁 `anovex-api.secret`（0600，QSettings 般原子写入），重启后自动加载；`/auth/refresh` 轮换的新密钥同样持久化，令牌比较改常量时间。新增 Host/Origin 校验中间件：`Host` 为域名且无有效密钥时 403（IP 字面量 / localhost 不受限），`Origin` 主机必须与 `Host` 一致（跨端口放行，兼容 :80 WebUI 调 :9090 API）。e2e `host_and_origin_guard_blocks_dns_rebinding`。
- TD-062 ~~v2ray StatsService gRPC 无鉴权 + 帧长不限 + 正则无缓存~~ 已解决：`V2rayApiOptions.secret` 新增，非环回 `listen` 必须配置（校验期拒绝）；RPC 校验 `authorization: Bearer` 或 `x-anovex-secret`，未授权返回 gRPC 16；`read_grpc_body` 边读边限 64 KiB；`QueryStats` pattern ≤512 字节并带 32 条编译缓存（`MAX_QUERY_PATTERN_LEN` 单测）。
- TD-063 ~~订阅导入 SSRF~~ 已解决：新增 `clash/net_guard.rs`：仅 http/https，IP 字面量与 DNS 解析结果均拒环回/RFC1918/link-local/CGNAT/ULA/组播/未指定/广播/`169.254.169.254` 等保留段，重定向手动跟随（≤5 跳）且每跳重新校验，连接 `resolve()` 固定到已校验地址防重绑定，错误串改为固定短文案不回显内网信息；显式内网订阅可设 `ANOVEX_ALLOW_PRIVATE_SUBSCRIPTION=1`。单测覆盖保留段与 URL 校验。
- TD-064 ~~/service/stop 不退出、/service/start 假 running~~ 已解决：`run_until_ctrl_c` 同时 `select!` shutdown token 取消，API stop 后进程真正收尾退出；token 已取消后 `/service/start` 返回 409 + `running:false`。e2e `service_stop_and_start_report_truthful_state`。
- TD-065 ~~`local_ip()` OnceLock 永久缓存~~ 已解决：改为 30s TTL 缓存（失败结果不缓存），WAN 换 IP 后仪表盘自动刷新；单测 `local_ip_cache_refreshes_after_ttl_and_does_not_cache_failures`。
- TD-066 ~~规则动作 bypass 变拦截、sniff/resolve/hijack-dns/predefined 静默 continue~~ 已解决：`bypass` 实现为跳过余下规则直达 final/default；`sniff`/`resolve`/`hijack-dns` 与 DNS `predefined` 在校验期显式 Unsupported。路由/校验单测 `rule_actions.rs` + `honesty_tests`。
- TD-067（大部分解决，剩余见下）已补拒绝：outbound `connect_timeout`（仅 ssh/wireguard/warp/tor 保留）、`interrupt_exist_connections`、`urltest.idle_timeout`、tor 生成器字段、hysteria2 `up_mbps`、入站 `udp_timeout`（仅 socks 保留）、`dns.servers[].strategy/.idle_timeout`、`cache_file.store_fakeip`、geo/rule_set `download_detour`+`rule_set.http_client`；`dns.servers[].timeout` 改为真实生效（覆盖全局 dns.timeout）；`/capabilities` 的 `proxyProviders`/`ruleProviders` 改 false。剩余已清：`recovery.restore_dns/restore_routes/restore_interfaces` 已在 `RuntimeHandler` 按动作类别门控（关闭时诚实失败，不再静默执行）；`route.rule_set[].update_interval` 已接线定时刷新（`RuleSetRefresh`，失败保留旧集，inline 拒绝配置该字段）。
- TD-068 ~~规则集/Geo/SRS 阻塞 async 与 SRS 二次方重建~~ 已解决：`RuleSetLoader::parse_bytes`、Geo `.dat` 启动读取与下载校验、`fetch_validated` 解析全部 `spawn_blocking`；`srs.rs` succinct-trie 预计算 `RankSelect`（前缀 popcount + 置位索引），`count_zeros`/`select_ith_one` O(1)，guard 上限随规模放大；单测 `rank_select_matches_naive_scan`。
- TD-069 ~~TUN 流表无上限无老化~~ 已解决：TCP 4096 / UDP 2048 硬上限（UDP 满时淘汰最久未活跃项），半开 10s、TCP 空闲 300s、UDP 空闲 60s 老化，`to_outbound` 已关闭的连接即时清理；UDP `try_send` 满时丢弃单包而不再误杀关联；单测 `age_flows_drops_half_open_idle_and_dead_entries`。
- TD-070 ~~reality/wireguard detour 只存不用~~ 已复核关闭：reality 出站本身已整类拒绝（应使用 `vless.tls.reality`）；wireguard 等非 TCP 承载出站带 detour 由 `validate.rs` 的 `tcp_carried` 检查拒绝，不存在静默直连。
- TD-005（已复核）`RecoveryAction::ReloadConfig` 对 `requires_restart` 已显式报错、不再装饰性成功；进程内 apply+rollback 执行器属产品级改造且上游无对应机制，暂不做。`recovery.restore_*` 已接线见 TD-067。
- TD-023 剩余：ShadowTLS v3 未与真实 sing-box 客户端（uTLS 真 TLS 握手）互通实测。
- TD-030 剩余：TUN IPv6 平台接线有代码与 MemoryTunDevice e2e，未做 aarch64 实机复测。
