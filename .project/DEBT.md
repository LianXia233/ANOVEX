# Technical Debt

- TD-001 ~~anovex-dns 依赖中 hex/bytes/url/ipnet 部分未使用~~ 已复核关闭：源码实测 bytes 57 处、url 12 处、ipnet 3 处在用，hex 未在 manifest；clippy `-D warnings` 无告警，无需清理
- TD-002 Stream 枚举手写 AsyncRead/AsyncWrite，未做 poll_write_vectored 优化
- TD-003 DNS 引擎的失败切换是“主 server + 其它轮询”，未实现 per-server 健康评分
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
- TD-017 AtomDNS 路由学习（直连/代理/无 A/无 AAAA 记忆 + TTL）未实现；DoT/TCP 上游 keep-alive 连接池复用未实现（DoQ/DoH3/DoH(reqwest) 已复用）。
- `TD-018` Mihomo 转换未覆盖：`SSR`/`snell`/`hysteria` v1/`.mrs` 二进制 rule-provider/`vless REALITY` 参数 —— 转换时逐条 warning 跳过，不生成无效配置（`rule-providers` `yaml`/`text`/`srs` 与 `AND`/`OR`/`NOT` 逻辑规则已补齐）。
- TD-019 已解析但未实现的配置字段（domain_strategy/bind_interface/udp_over_tcp 等）目前在校验期显式拒绝；实现后需同步移除拒绝并补 e2e。入站 sniff（明文/透明入站）、VLESS `packet_encoding = "xudp"` / `xtls-rprx-vision` / `tls.reality` + `tls.utls`、Shadowsocks-2022 + SIP003、VMess `chacha20-poly1305` / `none` / `zero`、Hysteria2 端口跳跃、TUIC `udp_over_stream` / `zero_rtt_handshake`、TUN `auto_route` / `route_table` / `route_mark` / `route_rule_priority` 均已实现并解除拒绝；TUN 数据面 sniff 仍未实现，保持显式拒绝。
- TD-020（已关闭）GeoIP / GeoSite `.dat` 缺库自动下载已落地：内核按用户镜像 → 内置加速镜像/上游顺序直连下载、校验后原子落盘，默认 24h 刷新；`update_interval = "0s"` 可关闭。若全部源失败仍落入 `final` 并告警。
- TD-021 legacy fake-IP 仍保留配置字段兼容识别与跳过告警；待下游配置清理完成后可移除兼容层。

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
