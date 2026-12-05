# Technical Debt

- TD-001 ~~anovex-dns 依赖中 hex/bytes/url/ipnet 部分未使用~~ 已复核关闭：源码实测 bytes 57 处、url 12 处、ipnet 3 处在用，hex 未在 manifest；clippy `-D warnings` 无告警，无需清理
- TD-002 Stream 枚举手写 AsyncRead/AsyncWrite，未做 poll_write_vectored 优化
- TD-003 DNS 引擎的失败切换是“主 server + 其它轮询”，未实现 per-server 健康评分
- TD-004 server.rs 截断逻辑未处理 EDNS OPT 记录必须保留的细节（当前保留 header/question 与尽量多 answer）
- TD-005 配置热加载只有 diff，没有“应用+失败回滚”执行器
- TD-006 ~~anovex-recovery / anovex-platform / anovex-api 仍是占位~~ 已解决：recovery 动作真实接线、platform DNS 接管 + /proc 进程数据源、api REST 端点均落地；anovex-route 的 fallback 仍只实现手动选择
- TD-009 ~~代理链无环检测缺失~~ 已解决：`validate.rs::check_detour_cycles` 对出站 detour/group 边做三色 DFS，配置期拒绝环；`outbound_detour` 覆盖全部 21 种出站类型
- TD-010 ~~urltest 只测成员端点 TCP 延迟，未通过代理隧道测真实请求延迟~~ 已解决：`UrlTestGroup` 配置 `url` 后经各成员出站隧道真实发起 HTTP 探测并计算端到端 RTT
- TD-011 ~~socks 出站 UDP associate 未实现~~ 已解决：OutboundUdp 抽象 + SOCKS/SS UDP 关联 + UoT 全链路 e2e；HTTP 出站仍无 UDP
- TD-012 ~~字节统计（bytes_up/down）未接入 relay~~ 已复核关闭：`inbound/mod.rs::dial_via_router` 统一用 `TrackedStream` 包裹 TCP 数据流，`poll_read/poll_write` 经 `add_down/add_up` 计入连接与全局 Counters
- TD-007 规则集 remote 下载无 ETag/If-Modified-Since 条件请求
- TD-008 ~~未实现 process/user 平台相关匹配器的数据源~~ 已解决：Linux `/proc` socket inode → pid → comm/exe/uid 只读反查并注入路由上下文，process_name/process_path/user_id 真实命中 e2e；package/wifi/接口/网络类型数据源仍未落地

- TD-013 WireGuard 仅消费对端 cookie reply，本端不主动生成 cookie reply（抗 DoS 的 cookie 机制未实现）；普通握手与互操作不受影响。
- TD-014 入站 shadowtls / ssh 未实现（PROTOCOL_MATRIX 标为 PLANNED）；入站 hysteria2 / tuic v5 与出站方向均已实现并 e2e。
- TD-015 Windows CI 仅跑 clippy，不跑测试；Windows 下 TUN/ICMP/接管为显式 Unsupported，测试仅在 Linux 覆盖。Windows 本地已用 `cargo test --workspace -j 2` 全量验证（286 项）。
- TD-016 DoH 服务端未记录客户端 IP（axum ConnectInfo 接入），DoH 入站查询暂不参与按客户端分流；UDP/TCP/DoT 已支持。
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
