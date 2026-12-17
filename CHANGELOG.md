# Changelog

## [Unreleased] - 技术债收尾与协议兼容补完

### Fixed / Added

- **规则集定时刷新（TD-067）**：`route.rule_set[].update_interval` 真正生效，运行时按间隔经
  `RuleSetLoader` 重载（保持 ETag/304 缓存语义）并原地替换 `RuleSetTable` 条目；刷新失败保留
  旧规则集并告警；`inline` 规则集配置 `update_interval` 在校验期显式拒绝。
- **recovery 开关接线（TD-067）**：`recovery.restore_dns/restore_routes/restore_interfaces`
  分别门控 DNS 修复、出站/路由重建、接口重建类动作，关闭时显式失败而非静默执行。
- **Mihomo VLESS REALITY/Vision 转换（TD-018）**：`reality-opts` 映射为 `tls.reality`
  （public_key/short_id）+ `tls.utls`（默认 chrome，尊重 client-fingerprint），
  `flow = xtls-rprx-vision` 保留不再丢弃。
- **修复 Mihomo hysteria2 转换产出非法配置**：`up`/`down` 字段在 anovex 中本就显式拒绝，
  转换器改为告警丢弃（此前转换结果无法通过校验，导致 2 个既有单测失败）。
- 复核 `ReloadConfig` 已对 `requires_restart` 显式失败，文档同步纠正。

## [Unreleased] - DNS 引擎优化

### Performance / Reliability

- **DNS 上游健康评分与确定性切换（TD-003）**：`Health` 新增累计成功/失败计数与 EWMA 延迟，
  候选上游按 `成功率 × 1000 - 延迟 × 0.1` 排序（冷却中的排最后，无历史的中性先验），
  `HashMap` 随机顺序改为确定性排序并以 tag 兜底；检测到失败后在重试前重新排序。
  `server_health()` 等既有 API 保持不变。
- **UDP 上游共享 socket 与并发 demux**：`UdpTransport` 不再每次查询新建 `DatagramSocket`，
  改为每个上游复用一条共享 socket（reader task 按事务 ID 分发到 oneshot 等待者）；发出前
  重写事务 ID 避免并发冲突，返回时恢复原 ID 再走 `verify_response`；超时清理挂起表，
  读端退出自动失效并在下次查询重新拨号；`reset_pool()` 取消 reader 并关闭 socket。
- **TCP/DoT 空闲连接池扩容**：单条 `Option<PooledStream>` 改为最多 4 条 LIFO 空闲连接，
  取用/归还时清理过期连接（30s），并发查询可各自复用连接；`reset_pool()` 清空全部。
- 新增单测：UDP 顺序复用、16 并发同 socket demux、reset_pool 强制重拨。

## [0.1.3] - 2026-12-17（TD-061..070 修复：鉴权/SSRF/稳定性/协议语义）

### Security

- **Clash API DNS-rebinding 防护（TD-061）**：`Host` 为域名且请求未携带有效密钥时返回 403，
  `Origin` 主机必须与 `Host` 一致（跨端口放行）；`clash_api` 绑定非环回地址且未配置 secret 时
  自动生成 32 位密钥并持久化到配置目录旁 `anovex-api.secret`（0600），`/auth/refresh` 轮换
  同样落盘，重启不再回落为空密钥；令牌比较改常量时间。
- **v2ray StatsService 鉴权与配额（TD-062）**：新增 `experimental.v2ray_api.secret`（非环回
  listen 校验期强制要求）；gRPC 请求体边读边限 64 KiB；`QueryStats` pattern ≤512 字节且带
  32 条编译缓存。
- **订阅导入 SSRF 加固（TD-063）**：仅允许 http/https；IP 字面量与 DNS 解析结果拒绝环回 /
  RFC1918 / link-local / CGNAT / ULA / 组播 / 广播 / 169.254.169.254 等保留段；重定向手动
  跟随 ≤5 跳且逐跳重新校验，连接固定到已校验地址防 DNS 重绑定；错误串不再回显内部信息。
  自建内网订阅可设 `ANOVEX_ALLOW_PRIVATE_SUBSCRIPTION=1`。

### Fixed（稳定性 / 语义）

- **`/service/stop` 现在真正停止进程（TD-064）**：`run_until_ctrl_c` 同时等待 shutdown token；
  token 取消后 `/service/start` 返回 409 + `running:false`，不再谎报运行中。
- **`local_ip()` TTL 缓存（TD-065）**：由进程级 `OnceLock` 改为 30s TTL（失败不缓存），WAN
  换 IP 后仪表盘不再永久显示旧地址。
- **路由动作语义（TD-066）**：`bypass` 改为跳过后续规则直达 final/default（原实现变成拦截）；
  `sniff` / `resolve` / `hijack-dns` 与 DNS `predefined` 校验期显式 Unsupported。
- **未消费字段诚实拒绝（TD-067）**：outbound `connect_timeout`（ssh/wireguard/warp/tor 除外）、
  `interrupt_exist_connections`、`urltest.idle_timeout`、tor 生成器字段、hysteria2 `up_mbps`、
  入站 `udp_timeout`（仅 socks 生效）、`dns.servers[].strategy/.idle_timeout`、
  `cache_file.store_fakeip`、geo/rule_set `download_detour`、`rule_set.http_client` 改为校验期
  拒绝；`dns.servers[].timeout` 接入实际交换超时；`/capabilities` 的 proxyProviders /
  ruleProviders 改为 false。
- **规则集 / Geo 解析不再阻塞 async（TD-068）**：SRS/YAML/source 解析、`.dat` 启动读取与下载
  校验全部移入 `spawn_blocking`；SRS succinct-trie 重建由二次方扫描改为预计算 rank/select
  索引（O(1)）。
- **TUN 流表有界与老化（TD-069）**：TCP 4096 / UDP 2048 上限（UDP 满时淘汰最久未活跃项），
  半开 10s / TCP 空闲 300s / UDP 空闲 60s 老化，对端已关闭的流即时清理；UDP 队列满时丢弃
  单个数据报而不是摧毁整个关联。
- **TD-070 复核**：独立 reality 出站整类拒绝、wireguard 等非 TCP 承载 outbound 的 detour 由
  `tcp_carried` 校验拒绝，无静默直连。

### Tests

- 新增：Host/Origin 守卫 e2e、service stop/start 真实状态 e2e、AuthManager 持久化单测、
  local_ip TTL 单测、`rule_actions` 路由动作测试、校验拒绝用例、rank/select 对照测试、
  net_guard 保留段/URL 单测、TUN 流老化单测。

## [0.1.2] - 2026-12-07（全仓复审与安全加固）

对 12 个 crate 逐文件复审，修复 26 项缺陷（登记为 TD-034..059）。
前提：`[profile.release] panic = "abort"` —— 任何一个数据面任务 panic 都会终结**整个路由进程**，
因此下面每一条 panic/OOM 类问题都是远程可达的可用性故障，而不是「断一条连接」。

### Fixed（进程级崩溃 / 内存无界）

- **REALITY 未认证路径越界 panic（P0）**：`parse_server_hello` 的长度门比它自己要读的字节少 1
  （`< 43` 之后立刻索引 `[43]`）。ClientHello 是明文，链路上任何对端回一条 38 字节 payload 的
  ServerHello 即可让路由进程 abort。修复边界并补 cipher-suite 检查；新增遍历全部报文前缀的
  回归测试，负对照确认该用例确实捕获原来的 43 字节崩溃点。
- **SRS 规则集 CIDR 展开无界（P0）**：原先只限制*解压后*字节数，而一段 `(from,to)` 约 10 字节
  可展开成 62 个 `String`；64 MiB 上限对应约 4 亿条目 / ~17 GB。订阅一个 URL 即可 OOM。
  改为对展开后的条目数单独设预算并越限报错。
- **mihomo 逻辑规则栈溢出（P0）**：`AND/OR/NOT` 递归无深度上限，嵌套层数由订阅内容决定，
  溢出是 SIGSEGV（比 panic 更糟）。新增 `MAX_LOGICAL_RULE_DEPTH = 32`，超限按既有约定告警跳过。
- **备份接口 gzip 炸弹（P0）**：`/backup/upload` 与恢复路径只在**压缩前**限体积，
  解压侧完全不限。改为解压同样限 64 MiB。
- **TLS 握手缓冲、DoH / DoH3 响应体、DNS 报文头容量**三处补上界：
  REALITY 握手续传记录不再无界增长；DoH 先看 `content-length` 再边读边限 65535
  （DoH3 的长度检查从循环后移进循环内）；`Message::parse` 不再按未校验的头部计数预分配
  ——原来 22 字节的报文能逼出 576 KiB 分配。

### Fixed（数据静默损坏 / 永久挂死）

- **REALITY 分片记录错位**：TLS 记录跨 TCP 段是常态，而 payload 缓冲放在栈上、一次
  `Pending` 就丢弃已读字节，重入后把下一段密文当成记录头 —— 该连接此后永久错位。改为字段化续读。
- **ShadowTLS 短写永不唤醒**：4 处 `poll_flush`/`poll_shutdown` 在内层返回
  `Ready(Ok(n<len))` 时把余部塞回队列并返回 `Pending`，但此时没有任何人会被注册为 waker，
  隧道带半条记录永久挂死。改为循环泵完，只在真正的 `Pending` 上让出。
- **WebSocket 丢字节并谎报已写**：只在发送队列为空时才把新数据入队，否则排空积压之后
  照样返回 `Ok(buf.len())`；而 `poll_read` 收到 Ping 会往同一队列塞 Pong —— 也就是说
  **服务端发一个 Ping 就会吞掉调用方一整块数据**。改为「先清积压、再接管 buf、自己那条帧
  发完才算写完」。
- **VMess AEAD nonce 重用**：chunk 计数器是 `u16` 且 `wrapping_add`，nonce 布局
  `counter_be16 || iv[2..12]` 属线格式；`MAX_CHUNK = 16 KiB` 意味着**每条连接每方向正好
  1 GiB 之后 nonce 在同一密钥下重复**（AES-GCM 密钥流重用且 tag 可伪造，ChaCha20-Poly1305
  同样），一次大下载即可触发且毫无征兆。计数器无法加宽，改为耗尽即终止该流并要求重新握手。
- **SS-2022 越界**：先用对端自报的地址长度切片、再检查长度，`var_len=3, atyp=1` 直接 panic；
  顺序修正（入站接线后即 P0，提前修掉）。
- **透明代理 UDP 每包泄漏一条会话**：每个数据报 spawn 任务建立出站 UDP 会话后
  **无超时**地等待回执；无应答（丢包 / 被防火墙拦掉，属多数）就让 socket、连接追踪项和任务
  永久留存，按包速即可耗尽 FD。改为受 `udp_timeout` 约束。
- **SSH 出站永久不可用**：缓存的 SSH 会话从不校验也从不失效，服务端因空闲超时/重启/NAT 老化
  关闭之后（正常现象）每条新连接都失败到底 —— 结构体注释还写着「会透明重建」，实际不会。
  改为检测到会话已关闭即清缓存重连（与 TUIC / Hysteria2 一致）。
- **TUIC 分片重组表无界**：只在集齐时删条目，对端可以永远留着不完整的分片集线性堆内存。
  补齐条目上限 + 每集字节预算 + 30s 陈旧回收（本仓 Hysteria2 早就是这个写法）。

### Fixed（行为与事实性）

- **urltest 测速结果配错成员**：并发探测返回的是**完成顺序**，而调用方按位置 `zip` 回成员列表，
  于是每个节点的延迟都记到了别人头上 —— urltest 会稳定选中错误的「最快」节点，抗抖动逻辑
  也建立在错配数据上。改为保序收集（并发上限不变）。
- **多个 urltest 组只有一个真的在测速**：装配期刷新句柄是单个 `Option` 槽位，后一个覆盖前一个；
  配 2 个以上 `urltest` 出站时，其余组的候选永远停在第 0 个，且不报错、不打日志。改为逐个注册。
- **探针单飞在 leader 被取消时永久卡死目标**：`inflight` 条目在取许可证之前插入、只在两条正常
  路径上移除；endpoint 关停 / 热重载 `select!` / 客户端中断 WebUI 探测都会留下唯一的 `Sender`，
  于是 follower 永远收不到结束、且之后同 key 的探测全部加入这条死通道。补 Drop 守卫。
- **端口冲突误判导致「配置合法但启动即 abort」**：`register_listener` 按 `listen` 的原始字符串
  建键，而运行时会把省略解析为 `127.0.0.1`、空串解析为 `0.0.0.0`；于是「省略 listen」与显式
  `127.0.0.1` 同端口这种组合能通过校验再在 bind 处打死进程。新增地址规范化与同族重叠判定，
  并配负对照回归测试。
- **订阅内容参与 `${VAR}` 环境变量展开**：节点名/口令/URL 由订阅方提供，展开会把守护进程的
  环境值写进 profile（随后进 WebUI、诊断页与错误串），变量未定义时还会让整个导入失败。
  新增只用于不可信文本的解析入口，跳过 env 展开与 env 覆盖；用户自己写的配置文件行为不变。
- **`PATCH /profiles/{id}` 静默清空订阅 URL**：不带 `url` 字段的 PATCH 会把订阅源置空，
  该 profile 从此不再自动更新，用户完全看不见。改为仅在非空时覆盖。
- **DNS 缓存命中率虚报**：真正的 miss（键不存在）不加 `misses`，只有过期分支加 ——
  冷缓存的 `hit_ratio()` 恒约 1.0，WebUI 与审计口径全错。
- **mihomo 转换静默丢弃 hysteria2 带宽**：上游实际写成 `"500 Mbps"` 这类字符串，
  数值解析失败后既不落字段也不告警。现在区分「没配」与「配了但不是纯数字」并告警。
- **认证密钥比较改为常数时间**：AnyTLS 的口令哈希比较（该哈希本身即凭据）、Naive 的
  `user:password` Basic 凭据比较、ShadowTLS v3 入站记录 tag 比较原先都使用会短路的标准相等，
  等于给离线探测者一个逐字节预言机。统一改为 `ConstantTimeEq`。

### Changed（文档与代码对齐）

- 移除 `.project/*` 中与代码矛盾的历史条目：`NEXT_TASKS.md` 仍标记 SOCKS5 出站 UDP
  未实现（已实现并有 e2e）、`CURRENT_PHASE.md` 仍把 Naive padding 列为 PLANNED（已实现）、
  `AGENTS.md` 的「当前阶段」重复上述陈旧项。
- `.project/DEBT.md` 新增 TD-060..070，登记本轮**确认存在但未修**的遗留项
  （API 默认无鉴权与 Host 校验缺失、订阅导入无内网地址阻断、v2ray Stats 无鉴权 +
  帧长与正则无界、`/service/stop` 僵尸守护、`bypass`/`sniff`/`resolve` 等路由动作语义
  与参照实现相反或不终止评估、大批「解析但无消费者」的配置字段、规则集解析阻塞异步线程、
  TUN 流表无上限、REALITY/WireGuard 的 `detour` 只存不用）。


## [0.1.1] - 2026-12-04（开发中）

### Added（2026-12-06 对照 sing-box 协议细节复刻）

- **Naive padding 对齐上游**（TD-029 收口）：出站每个 CONNECT 带 `Padding` 头（30–61 字符，前 16 位取自 `!#$()+<>?@[]^`{}`，其余 `~`），双向**前 8 次写**按 `[len:u16 BE][pad:u8][data][零填充]` 分帧、超过 65535 字节自动切块；接收侧按任意 chunk 边界解帧（逐字节喂入也能还原）。入站与 sing-box 一致地**强制校验** `Padding` 头：缺失 → 400、认证失败 → 407、非 CONNECT → 400，并在 200 响应回显新的 `Padding` 头。此前无 padding 的裸 HTTP/2 CONNECT 会被上游拒绝，属互通性缺口。

- **AnyTLS 每流缓冲隔离**（TD-033 关闭）：读循环改为对每个 stream 只做无锁入队，不再 `await` 在单条流上；每条流 512 KiB、整会话 8 MiB 接收预算，另加 512 条并发流上限（入站同步拒绝超额 SYN）。超预算或会话关闭时只把该流 `cancel` + 向服务端发 FIN，其余流继续工作。e2e `anytls_stall_isolation_e2e`：64 MiB 洪水 + 客户端完全不读时，同会话第二个请求仍在 8s 内完成，卡死流被切断；反向对照（把预算放大到 1 GiB）该用例失败。

- **AnyTLS 客户端会话复用**（TD-029 部分收口）：客户端从「每目标一条 TLS 连接一条 stream」改为会话模型——`AnyTlsSession` 用单个 reader 任务按 `stream_id` 解复用 `SYNACK`/`PSH`/`FIN`/`HEART_REQUEST`/`UPDATE_PADDING`，`SessionPool` 优先复用最新健康会话（忙碌会话也可挂新 stream）、首次握手串行化避免并发建连风暴、空闲 30s 过期、上限 8、池内会话失效自动重连一次；`close()` 通过丢弃 writer channel + 取消 reader 真正关闭 TLS。测试：3 项 e2e（顺序 3 目标仅 1 条 TCP 连接、并发 3 目标仅 1 条 TCP 连接、池内会话被服务端杀死后快速失败），并做反向对照（禁用复用 → 立即退化为 3 条连接）。

- **SOCKS5 出站 UDP ASSOCIATE**（TD-011 关闭）：`Socks5Outbound` 的 greeting/auth 抽为 `handshake()`，新增 `connect_udp_session()` 与 `Socks5UdpSession`（实现 `OutboundUdp`）。语义对齐上游：独立 UDP socket + 复用原控制连接；应答 `BND.ADDR` 为 `0.0.0.0`/`::` 时回落到控制连接 peer IP（不再重解析域名）；`FRAG≠0` 与畸形包丢弃而不摧毁关联；monitor 任务监视控制连接 EOF 置 closed。测试：3 项编解码单测 + 2 项双 runtime e2e（单关联双目标 / 不可达目标不摧毁关联）。
- **ShadowTLS v3 入站 + decoy `hmacIgnore`**（PROTO-011 / TD-014 / TD-023 关闭）：新增手写 ClientHello 解析与 SNI 提取、`verify_client_hello`、取消安全的 `FrameDecoder`、`ShadowTlsServerStream`、`accept_v3()`，以及 `inbound/shadowtls.rs`（把认证后的明文流经 loopback 交给 `detour` 入站，对应上游 detour 语义）。三条 HMAC 链按上游 `sing-shadowtls` 语义实现：无后缀链用于 decoy app-data 重打标签 + XOR（客户端侧即 ignore 链）、`S` 服务端→客户端、`C` 客户端→服务端。配置新增 `ShadowTlsInboundOptions` / `ShadowTlsUser` / `ShadowTlsHandshakeOptions`、`wildcard_sni`（off/authed/all），校验拒绝「detour 指向自身 / tun / redirect / tproxy / 嵌套 shadowtls」与非 v3 配置。测试：7 单测 + 3 e2e（全链路 relay / 错密码必须失败 / 配置校验拒绝）。
- **AnyTLS 完整 padding scheme**（TD-029 部分）：替换占位实现为上游默认 `stop=8 / 0=30-30 / 1=100-400 / 2=400-500,c,500-1000×4 / 3=9-9,500-1000 / 4..7=500-1000`（md5 `75cff2ad89aadf5e257059ee571ebe11`），支持 `stop`（负数 → `u32::MAX`）与 `c`（check-mark 哨兵）；每帧前推进计数并按需写 waste 帧（≤65535 分片），认证块按 packet-0 尺寸填随机 padding；settings 帧携带 `padding-md5`，服务端不一致则下发 `CMD_UPDATE_PADDING`(6)，客户端握手与读循环均处理。测试：5 项单测（含上游 md5 常量比对）。

### Fixed（2026-12-06 测试稳定性）

- **DNS 缓存并发用例长期假失败**：`cache::tests::concurrent_inserts_and_lookups_are_consistent` 在 512 容量下并发写 1600 键，却断言「刚插入即可读」，LRU 淘汰下该断言本身不成立（2 核全量必现）。改为容量留 5x 余量、断言「无淘汰 → 插入必可读且命中值正确」，并新增 `concurrent_eviction_never_exceeds_capacity` 在真实压力下验证容量上界、不返回错值、确有淘汰。
- **DoH3 e2e 的假失败**：表现为 `resolve` 成功但答案不是 mock 的 `127.0.0.1`——真实原因是 mock 端点尚未就绪（`Endpoint::server` 在 spawn 内才绑定）且 DNS 引擎回退到内置公共 DoH，拿回了 example.com 的真实 Cloudflare IP。修复：先绑定端点再 spawn accept、统一 `resolve_through_mock` 重试助手、测试配置 `public_dns_fallback = false` 禁止公网 DNS 掩盖故障；连跑 12 次稳定。

### Verified（2026-12-05 实机）

- **透明代理 IPv6 双栈修复（下挂设备部分网站/App 内嵌网页打不开的根因）**：实机 LAN 开启 `ra/dhcpv6 hybrid` 下发全局 IPv6，下挂 Android 设备（REDMI-K80）拿到 `2409:8d5a::/64` 地址；DNS 引擎按 `prefer_ipv4` 仍返回 AAAA（如 google→`2404:6800::200e`），设备 WebView 优先走 IPv6。但 `TransparentInbound` 的 `listen_addr("0.0.0.0")` 只绑定 IPv4 socket，nft 的 IPv6 规则 `meta nfproto ipv6 tcp redirect to :7893` / `tproxy ip6 to [::1]:7894` 把 AAAA 流量导到**无监听**的 IPv6 端口，连接静默超时。修复：`start()` 在 IPv4 通配监听时派生 `[::]` 同端口 V6ONLY sibling（TCP+UDP，失败非致命不回归 IPv4）；`set_transparent` / `enable_orig_dst` 按地址族选 `SOL_IP|IP_TRANSPARENT(19)` / `SOL_IPV6|IPV6_TRANSPARENT(75)` 与 `IP_RECVORIGDSTADDR(20)` / `IPV6_RECVORIGDSTADDR(74)`（原误用硬编码 `50` 会让 IPv6 TPROXY 透明选项设置失败，改用 libc 具名常量）；`tcp_original_dst` 按地址族调用 `original_dst()` / `original_dst_ipv6()` 恢复 IPv6 重定向目标。新增 `companion_ipv6_addr` 单测（仅 IPv4 通配派生、显式 IPv4/IPv6/loopback 不派生）。
  - 实机交叉编译 `aarch64-unknown-linux-musl` 静态二进制 md5 `15f2e79550535e17822e3400b54b3062`，安全部署（备份 `20261205-135709` + 三项 bypass 核对 + 180s watchdog + md5 强校验 + 同会话写 verify_ok），未 flush ruleset、未改 lan/dropbear。验证 `netstat` 显示 `:::7893`/`:::7894` TCP+UDP 全部 LISTEN，启动日志 4 个 IPv6 listener 全 `enabled=true`（旧版 tproxy-in 因错误常量报 `IP_TRANSPARENT unavailable`）；出站 IPv6 经 7890 代理 200、IPv4 google/baidu 200 无回归、DNS 国内外分流正常、SSH/LAN/dropbear 保活、nft 4 表 8242 字节结构未变、watchdog 未回滚。
- **aarch64 实机部署与端到端验证**：HEAD `6731bff` 交叉编译为 `aarch64-unknown-linux-musl` 静态二进制（md5 `aca4e93b678df28e906d6d6f9c139033`）部署至 ImmortalWRT SNAPSHOT。安全流程：只读基线 → 备份 → 三项 bypass 红线核对 → 180s watchdog → md5 强校验 → 原子替换 → 同会话验证写确认标记解除回滚；未 flush ruleset、未改 lan/dropbear，nft 表与基线 md5 一致。验证 WebUI 端口注入 9090、`/dns/raw` 原生端点 200、内置公共加密 DNS 强制注入、dns-native.js 加载 200。
- **解析与链路实测**：清缓存后国内 8 域名冷查询 0.08–0.14s、国外 8 域名经 dns-remote 加密 DoH 0.58–0.73s、缓存命中约 1.7ms；TCP 代理出口 google/github/cloudflare/youtube 全 200（0.88–1.70s），UDP 1053 直查引擎 A/AAAA 正常。`/dns/audit` 端点核心未实现（`supported:false`，诚实边界）。
- **文档来源透明化**：统一优化「独立重写/未复制源码」措辞为合规透明表述，新增上游致谢表（sing-box / mihomo / Xray-core / AtomDNS / v2ray-core，许可证已核实），详见 `docs/LICENSE_NOTES.md`。

### Fixed
- **WebUI 完整支持内核 DNS 引擎全部能力**（`anovex-api/clash/webui_ext.rs` + `webui/js/views/dns-native.js`）：此前 WebUI 的 DNS 页面只走 mihomo 投影 `/dns/config`，仅暴露 nameserver/fallback/policy/ipv6/listen 等少数字段，内核 `DnsOptions` 的大量原生能力（strategy/timeout/缓存开关与容量/reverse_mapping/client_subnet/optimistic/prewarm/independent_cache/内置 UDP·TCP·DoT·DoH 监听/servers·groups·rules·final 的完整字段）无法配置。新增原生端点 `GET/PUT /dns/raw`（读写完整 `[dns]` 段，GET 直接返回内核 config.raw 原生结构 + supported_types），以及「DNS 原生配置」视图（表单 + JSON 双模式覆盖全部字段）。PUT 经 `json_to_toml` 转换后用真实内核 `Config::parse_str + validate` 校验，非法配置明确拒绝且不写盘；写盘复用既有备份/重启流程。新增 5 项单测（类型转换/嵌套字段/空集合跳过/合法完整配置合并/非法字段与类型拒绝）与 e2e 断言（原生端点返回完整字段 + 视图脚本可 serve）。既有三个 DNS 页保持不变、数据互通。
- **WebUI 与内核 API 端口接线修复**（`anovex-api/lib.rs` + `webui/js/config.js`）：内嵌 WebUI 由 uhttpd :80 托管时，前端 `fallbackApiBase()` 原先硬编码回退端口 `9098`（无监听），而内核 `external_controller` 默认 `9090`，导致跨源 API 调用全部 404——页面能打开但接口接不上。改为后端渲染 index 时注入真实绑定端口 `window.ANOVEX_API_PORT=<listen_port>`（仅数字、无注入面，置于 config.js 之前），前端优先读取注入值、数值校验兜底 `9090`。新增单测（端口注入/占位符替换/自定义端口）与 e2e 断言（服务端 HTML 注入端口 == 真实监听端口）。前端 API 客户端与各视图的字段访问已核查：均具 `|| []` / `Array.isArray` / `.catch` / 可选链防护，无空指针解引用。
- **内置公共加密 DNS 改为强制注入**（`anovex-option/dns.rs`）：`ensure_default_public_dns` 原仅在 `dns.servers` 为空时注入，导致用户/订阅一旦配置 DNS，内置的国内外公共加密 DNS 就缺席、无法开箱分流。改为每次加载都按 tag 幂等补齐内置公共 DNS（国内 阿里/腾讯 + 国际 Cloudflare/Google/Quad9，均 IP 式 DoH），**即使 servers 非空也强制加入**；用户/订阅自定义服务器（含复用内置 tag 者）原样保留不覆盖，typed 与 raw TOML 双向同步避免 WebUI 导出出现占位符，重复调用不产生重复项。`public_dns_fallback = false` 仍为显式关闭开关。同步更新 option/convert/mihomo 单测与 runtime recovery e2e 断言（切换上游不再硬编码 `dns-b`），README 增补说明。
- **Geo 数据库缺库由内核自动下载与更新**：`route.geoip` / `route.geosite` 新增 `download_urls`（多源有序回退）与 `update_interval`（默认 24h）；用户提供的高速镜像优先，内置 gh-proxy 加速镜像 → ghfast → jsDelivr/raw → v2fly 上游 releases 兜底，下载走直连。响应经 protobuf 解析校验后原子落盘，任一源失败逐源告警、不影响启动；周期刷新写盘后由下次重载生效。相对 `path` 按配置文件目录解析，`download_detour` 仅兼容解析并显式告警忽略。
- **国内外分流默认使用内核规则**：Mihomo 订阅中的 `GEOIP` / `GEOSITE` 分流规则（含嵌套逻辑规则）转换时逐条告警并忽略，改为注入 anovex 自有 `GeoIP.dat` / `GeoSite.dat` 分流规则与数据库路径，避免机场规则覆盖或误伤国内外分流。
- **VMess 出站与标准实现互通**（实机定位，订阅节点 `early eof` 根因）：修正请求头指令部分 4 处编码偏差与 1 处分块长度偏差，均对齐 V2Fly 规范与 sing-vmess / v2ray-core 实现。
  - 响应认证字节 `V` 由 16 字节改为规范要求的 **1 字节**（`RequestHeader.response_v: [u8;16] → u8`）。
  - 补齐 `P|S` 字节之后的 **1 字节 Reserved(0x00)**；`Security` 置于低 4 位，高 4 位写入随机 padding 长度（0–15）并追加对应随机填充字节。
  - 地址类型改用 VMess 编码 **`IPv4=0x01 / Domain=0x02 / IPv6=0x03`**，不再复用 Shadowsocks 的 SOCKS5 编码（`Domain=3 / IPv6=4`）；此前服务端会把域名按 IPv6 解析并直接断连。
  - **分块长度字段改为密文长度**（明文 + 16 字节 AEAD tag），与 `StreamChunkWriter` 位于 `Aes128GcmWriter` 内层的参考实现一致；此前写明文长度导致对端读越界与认证失败。单块上限收敛为 `2^14`（明文 `16368`）。
  - **响应头改为惰性读取**：从 `connect()` 内同步等待改为 `ChunkReader` / `SplitChunkReader` 首次 `poll_read` 时消费，消除「服务端需先收到首包应用数据才返回响应头」造成的死锁；同时新增响应头 `V` 一致性校验。
  - 入站 `parse_instruction` 同步改用规范布局（含 padding 长度解析），服务端解析与出站编码一致。
  - 新增单测：指令字节序逐字段断言、VMess 地址类型往返（并拒绝 SOCKS5 编码）、分块长度含 tag、响应头 `V` 校验通过与不匹配两条路径。
  - 新增 `crates/anovex-protocol/tests/vmess_interop.rs`：与 sing-vmess 官方服务端端到端对拍（200000 字节多 chunk 双向回显），本地即可复现/回归真实机场的失败场景。
- **VMess 分块读取跨 TCP 分片丢字节**（真实机场大响应体 `chunk too large` 根因）：`ChunkReader` / `SplitChunkReader` 的 2 字节长度与分块体读取在 `Poll::Pending` 时会丢弃已读字节，重入时重复读取导致流错位、后续长度字段解出垃圾值。改为持久化 `pending_len` / `pending_sealed` / `pending_filled` 字段，长度与分块体均循环读满；长度上限放宽为 `MAX_CHUNK + tag_len`（响应方向长度字段为密文长度）。
- **VMess KDF 实现与规范不一致**（握手必然失败的根因）：`kdf()` 原实现把父级 HMAC **输出**当作下一层 key，而 V2Fly 规范是**层层嵌套的 HMAC hash 函数**（外层 key = path，内层 hash = 父级 HMAC）。修正后 authId 解密 CRC 校验通过，并与 sing-vmess 官方服务端互通成功。
- **节点域名解析禁止回退系统 DNS**（跨配置泄漏与解析环回）：`DirectDialer` 新增 `strict_resolver` 与 `new_strict()`；全部代理出站（vmess/vless/trojan/ss/ss2022/shadowsocks-tls/reality/anytls/naive/socks5/http/tor + hysteria2/tuic/quic/ssh 的 `resolve_server`）在当前配置没有可用 `proxy_server_nameserver` 时**显式失败**，不再静默经 `tokio::net::lookup_host` 走系统解析器——那会让节点域名绕过本机场下发的 DNS（跨配置解析）并可能经代理成环。
- **机场下发的 DNS 强制直连**（防御纵深）：除配置校验层拒绝 `detour` 外，`build_proxy_server_resolver` 在运行期对任何带 `detour` 的 `proxy_server_nameserver` 硬失败，避免手改配置绕过校验后把解析请求隧道进代理形成死循环；bootstrap 解析器使用纯 IP 字面量 + 无 resolver 的 `DirectDialer`，严格直连。
- 修复 `anovex-dns` 测试编译错误（`DnsRouter::new` 多传一个 `None` 参数，geo 经 `.with_geo()` 挂载）。
- **TUN 数据面三处叠加缺陷修复**：`/dev/net/tun` 改用 `O_NONBLOCK`（阻塞读会永久占住 `drain_device`，使回包泵无法运行）；每帧一次 `write()`（多响应拼接会被内核当作畸形帧丢弃）；出站按 1460 字节分段且 MSS 选项仅在 SYN 发出，UDP 超 1472 字节丢弃，避免超过 MTU 的 DF 帧被静默丢弃。
- **Geo 分流静默退化修复**：配置存在 `geoip`/`geosite` 规则但未加载 `.dat` 数据库时，启动时明确告警并提示设置 `route.geoip.path` / `route.geosite.path`；该告警递归检查嵌套规则与 DNS 规则，不再让分流无声地落入 `final` 出站。
- **Fake-IP 退役**：运行时跳过 legacy `fakeip` 服务器/规则并告警，DNS 始终返回真实上游地址；导入与 WebUI 仅保留兼容字段识别。

### Added & Improved
- **WebUI 与内核全量接线**（PR #2 + 审查加固）：`/anovex` 与 `/anovex/api/*`、订阅导入/定时自动更新调度器、`Subscription-Userinfo` 流量/到期解析、备份目录路径安全隔离、`anovex run --supervise` 自动重启、设置页「允许不安全连接（`allowInsecure`）」全局开关、出口 IP 与真实节点测速。
- **Shadowsocks 增强**：修复入站 `SsStream::accept` 0-RTT 首包粘包丢数据问题；新增 **Shadowsocks-2022**（`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` TCP + UDP）；新增原生 **SIP003** 插件（`v2ray-plugin` WebSocket/TLS 与 `obfs-local` HTTP/TLS）。
- **VLESS / REALITY / uTLS 增强**：支持 `vless.tls.reality`（Xray-core 兼容 `session_id` AES-128-GCM 封装与 Ed25519 临时证书 HMAC-SHA512 验证）、`tls.utls`（`chrome` / `firefox` / `safari` 指纹）、`flow = "xtls-rprx-vision"` 帧封装与直通切换、以及 `packet_encoding = "xudp"`（`CMD_MUX = 0x02` 多路复用）。
- **VMess 加密套件扩展**：入站与出站新增 `chacha20-poly1305` 与 `none`/`zero`，并打通 `vmess://` 订阅 `scy` 字段解析。
- **QUIC 系协议增强**：Hysteria2 新增端口跳跃（`server_ports` + `hop_interval` + `?mport=`）；TUIC v5 新增 `zero_rtt_handshake`（`into_0rtt()`）与 `udp_over_stream`。
- **路由与入站稳定性**：`UrlTestGroup` 支持真实穿透隧道 HTTP 测速；明文 `socks` / `http` 入站增加 15s 握手读取超时。
- **TUN 策略路由自愈**：新增最小 rtnetlink 实现，TUN 打开时进程内安装地址、UP、`rp_filter=0` 与 `fwmark` 策略路由（`auto_route` 默认开启，`route_table` / `route_mark` / `route_rule_priority` 可覆盖，默认 105 / `0x163` / 105），设备销毁时移除规则；不再依赖外部脚本，重启/respawn 后数据路径自愈。
- **代理组 UDP 会话委托**：`selector` / `urltest` / `loadbalance` 补齐 `connect_udp_session()` 委托，修复 TUN/tproxy 下经组出站时的 `does not support UDP sessions`。

## [0.1.0] - 2026-12-03（开发中，未发布）
### Added
- Mihomo/Clash YAML 配置转换（`anovex-option/src/mihomo.rs`，纯 Rust + serde_yaml）：`mixed-port`/`port`/`socks-port` 生成 mixed/socks 入站，`tun` 生成 TUN 入站（非 Linux 告警）；代理覆盖 ss/vmess/vless/trojan/hysteria2/tuic/socks5/http/wireguard/ssh（TLS、ws/httpupgrade/http/grpc/h2 传输映射）；proxy-groups 映射 selector/urltest/fallback/loadbalance；规则覆盖 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX/IP-CIDR/IP-CIDR6/GEOIP/GEOSITE/PROCESS-NAME/NETWORK/DST-PORT/SRC-PORT/MATCH；DNS 覆盖 nameserver/fallback/proxy-server-nameserver/nameserver-policy/fake-ip；解析 YAML merge key `<<`；SSR/snell/hysteria v1/REALITY-over-VLESS/rule-providers/逻辑规则等未实现项逐条 warning 跳过，不静默丢弃。5 项单测（完整配置校验、ws/TLS 映射、merge key、fake-ip+TUN、非法 YAML）。
- CLI 配置迁移：`anovex convert --format mihomo|singbox|auto`（YAML/JSON 自动识别）与 `anovex import <url|file>`（HTTP(S) 订阅 UA 声明、base64 订阅自动解码、转换后强制 `Config::parse_str` 校验、默认写入 `config.toml`，校验失败不落盘）。新增 runtime e2e：真实 Mihomo YAML → TOML → 启动 runtime → SOCKS 隧道打通 → `/anovex/api/version` 与 `/anovex/` 可访问。
- 内置 WebUI 高位端口默认值：`[experimental.clash_api]` 存在但未写 `external_controller` 时默认监听 `127.0.0.1:9090`（`DEFAULT_WEBUI_CONTROLLER`），浏览器打开 `http://127.0.0.1:9090/anovex/`；新增 e2e 验证默认端口绑定与静态页/API 可用。
- 配置字段诚实边界：校验层新增 `reject_ignored_fields`——已解析但未实现的字段（`domain_strategy`、`packet_encoding`、`bind_interface`、`udp_over_tcp`、`global_padding`、`authenticated_length`、入站 `sniff`/`tcp_fast_open`/`tcp_multi_path`、`route.auto_detect_interface`/`default_interface`/`default_mark`/`override_android_vpn`、TUN `auto_route`/`strict_route`/`auto_redirect`/`address`/`udp_timeout` 等）在校验期显式报 `Unsupported`；TUN `stack` 仅允许 `gvisor`/`userspace`，loadbalance 仅允许 `round-robin`，出站 `network` 仅允许 `tcp`。默认值（false/空串/0/空数组）放行。新增 5 项单测。
- 跨平台：`anovex-probe` ICMP 与 `anovex-platform` 进程反查的 cfg 扩展为 `any(target_os = "linux", target_os = "android")`；CI 新增 `cross-compile` 矩阵（`x86_64-pc-windows-gnu`、`aarch64-linux-android`，Android 使用 NDK clang wrapper）执行 `cargo check --workspace`，本机交叉 check 通过。
- DNS 能力对齐 AtomDNS（不复制源码，行为对齐）：`[dns.prewarm]` 缓存预热（domains/interval，默认 300s，随 runtime 生命周期取消，e2e 验证无客户端流量的上游重查）；`[dns.optimistic] interval` 乐观缓存窗口配置化（默认 300s）；按客户端分流确认（DNS 规则 `source_ip_cidr`/`source_ip_is_private` + UDP/TCP/DoT 服务端填充 client IP，e2e 验证按客户端 IP 分流且其它上游零查询）；审计层新增热门域名排名 `top_domains`（含缓存命中）。
- 内置 WebUI DNS 引擎接线（不使用 AtomDNS WebUI，对齐其能力集）：新增「DNS 引擎」视图（上游延迟/失败/成功率/最大延迟、缓存命中比、热门域名排名条形图、查询日志、清空缓存、关键字过滤，3s 自动刷新），Clash API 新增 `GET /dns/upstreams`，`GET /dns/queries` 响应形状对齐 WebUI 查询日志视图（time/domain/qtype/origin/result/elapsed/cached，不暴露客户端 IP），QueryRecord 增加 answers 应答摘要；mock 数据同步。
- 节点域名解析 `dns.proxy_server_nameserver`（Mihomo `proxy-server-nameserver` 语义）：出站节点服务器域名仅经订阅/配置下发的 DoH/DoT/DoQ/DoH3/UDP/TCP 解析器解析。接受 Mihomo 原生 URL 字符串（`"https://223.5.5.5/dns-query"`、`"tls://8.8.8.8:853"`）与 `[[dns.proxy_server_nameserver]]` 表格双格式，机场订阅下发值可直接粘贴。专用解析引擎仅直连（校验层拒绝 detour，杜绝解析环回）、独立缓存、无规则，注入全部代理出站（TCP 系 dialer + hysteria2/tuic/quic/ssh resolve_server），不参与路由分流与服务端流量，各配置实例互相独立。订阅未下发时回退内置国内 DoH（223.5.5.5 / 120.53.53.53，IP 形式免 bootstrap；`proxy_server_nameserver_fallback = false` 可关闭）。E2E：DoH 表格形式与 URL 字符串形式的节点域名解析、仅节点域名零泄漏、detour 校验拒绝、回退关闭语义、回退列表单测。
- Hysteria2 入站（`type = "hysteria2"`）：`Hysteria2InboundOptions` / `Hysteria2User`、QUIC + HTTP/3 `POST /auth`（status 233，`hysteria-udp: true`）、TCP `0x401` 隧道与 UDP datagram 中继；runtime 装配及 TCP/UDP/鉴权拒绝 E2E。
- TUIC v5 入站（`type = "tuic"`）：`TuicInboundOptions` / `TuicUser`、QUIC + TLS keying-material exporter 认证、TCP 双向流 `[05 01 ADDR]`、native QUIC datagram 与 UoT 单向流双模式 UDP 中继（含 Dissociate/Heartbeat）；runtime 装配及 TCP/native UDP/UoT UDP/鉴权拒绝 E2E。
- DNS detour `quic`/`h3`（`dns.servers[].detour` + `type = "quic" | "h3"`）：`anovex-dns/client/quic_detour.rs` 通过 `quinn::AsyncUdpSocket` 适配 `DatagramConnector`，打通 DoQ 与 DoH3 经出站 UDP 会话隧道；至此全部 6 种 DNS 传输（`udp`/`tcp`/`tls`/`https`/`quic`/`h3`）均支持 detour 并通过 E2E。
- 跨平台构建：`anovex-platform` TUN/`geteuid` 与 `anovex-probe` ICMP 按 `cfg(target_os="linux")` 隔离，非 Linux 返回显式 `Unsupported`；CI 新增 `windows-portability`（windows-latest clippy `-D warnings`）。
- TUN userspace 栈补齐 UDP 与 IPv6：IPv4/IPv6 TCP 终止 + 每本地 socket 一条 `OutboundUdp` session（逐包绝对目标、UdpRepr 校验和封装）；smoltcp 开 `proto-ipv6`；新增 IPv6 TCP/UDP e2e 与 UDP 打包单测。
- WireGuard 改为标准 WireGuard 线格式：BLAKE2s-256 / HMAC-BLAKE2s KDF、148B initiation + 92B response、MAC1（keyed BLAKE2s-128）、MAC2/cookie reply 消费、零 psk2 语义；新增独立 Python 实现生成的字节级握手向量（initiation/response/chain key/transport keys 全匹配）。后续复核：仅握手/密钥调度对齐，数据面仍是应用字节流隧道、不封装 IP，不能与 wg-quick/Cloudflare 边缘实际互通（TD-022）。
- 测试补强：direct 入站 override_address runtime e2e；HTTP CONNECT 出站（mock 代理）runtime e2e；selector 切换/非法成员、loadbalance 轮询、urltest 健康成员选择单测；修复 Windows TOML 路径转义导致的 geo/cache_file 测试失败。
- 探针 HTTP 吞吐测量（PROBE-003）：`Check::Throughput` + `ProbeRequest::throughput(download, upload)`；GET body 读取耗时与独立连接 POST payload 写入耗时分别换算 bytes/sec，`StageTimings.transfer_ms`、`ProbeReport.download_bps/upload_bps`；真本地 HTTP server（大 body 下载 + POST 上传）e2e（2 项）。
- 性能基准（criterion）：`anovex-dns/benches/dns_cache.rs`（插入/热查/乐观过期/LRU 压力/disable_expire）、`anovex-match/benches/rule_match.rs`（大域名集/正则/规则集匹配）、`anovex-probe/benches/probe_sched.rs`（报告聚合 P50/P95/丢包/抖动 + 调度辅助）；`harness=false` 声明，`cargo bench` 实测输出纳秒/微秒级数据。
- 架构文档：`docs/ARCHITECTURE.md`（Mermaid 模块分层/连接数据流/DNS detour 流/出站协议矩阵/客观受限项/基准命令）；README 与 FEATURE_MATRIX 同步（hysteria v1 上游已移除）。
- DNS detour HTTPS 扩展（`dns.servers[].detour` + `type = "https"`）：DoH 查询经指定出站的 TCP 流隧道中转（对齐 sing-box `dialer`-based DoH）。anovex-dns 新增 `client/https_detour.rs`——`HttpsDetourTransport` 基于 `StreamConnector` 建 TCP（经出站）+ tokio-rustls TLS（ALPN h2、SNI/insecure）+ h2 client 执行 RFC 8484 POST/GET，解析响应体为 DNS Message；build.rs 放开 https detour，按 detour 有无选择 detour 版或 reqwest 版；quic/h3 detour 仍显式拒绝。3 项 E2E（真 TLS h2 DoH server 经 direct 出站全链路 + 未知出站/不支持传输拒绝）。
- DNS detour UDP 扩展（`dns.servers[].detour` + `type = "udp"`）：UDP DNS 数据报经指定出站的 UDP session 隧道中转（对齐 sing-box）。anovex-dns/client/udp.rs 新增 `DatagramSocket`/`DatagramConnector` 抽象与 `UdpTransport::with_connector`（`new(dialer)` 保留直连兼容）；anovex-route 新增 `OutboundDatagramConnector`，把 `Outbound::connect_udp_session()` 的 `OutboundUdp` 适配为 DNS 数据报 socket；build.rs 放开 tcp/tls/udp detour（quic/h3/https 仍显式拒绝）。2 单测 + 真 UDP DNS 上游经 direct 出站 UDP session 全链路 e2e。
- SSH 出站（`type = "ssh"`，sing-box `outbound/ssh` 兼容）：anovex-protocol 新增 `ssh.rs`（russh 0.65，password/private-key[passphrase] 认证、host key 固定校验、自定义 client_version；direct-tcpip channel 在单条 SSH 连接上复用，ChannelStream 作为 OutboundStream；host key 为空时接受任意服务端 key，对齐 sing-box；UDP 显式 NotSupported）；option 层 SshOutboundOptions（user/password/private_key/private_key_path/passphrase/host_key/client_version）+ validate（认证材料必填、私钥文件存在、key 与路径互斥）；build.rs 出站装配（默认端口 22）；2 单测 + 真 russh SSH server（direct-tcpip→origin）全链路 e2e。
- QUIC 代理传输（`transport/quic`，sing-box `v2rayquic` 兼容）：anovex-protocol 新增 `quic.rs`——`QuicClient` 出站（UDP endpoint + TLS1.3，默认 ALPN h3，连接复用 + open_bi，失效自动重建）、`QuicStream`（quinn bi stream 包装为 AsyncRead/Write）、`spawn_quic_listener` 服务端（accept connection/stream）、`quic_server_config`（PEM→quinn ServerConfig）；无自定义认证头，认证完全由 TLS 承担。trojan/vless 入出站 `with_quic`，QUIC 自带 UDP+TLS 故跳过 tokio-rustls acceptor；build.rs/validate 全接线；真实 QUIC server + VLESS/Trojan over QUIC 全链路 e2e（SOCKS→quic-out→quic-in→direct→origin）。
- `dns.client_subnet`（EDNS Client Subnet，RFC 7871）：报文层新增 `set_client_subnet`/`client_subnet`（option code 8，IPv4/IPv6、source/scope 前缀、按前缀截断地址、无 OPT 时自动创建），DnsEngine 按 `dns.client_subnet` 配置在出站查询注入 ECS；报文往返单测 + 真 UDP 上游 E2E。
- `dns.disable_expire`：缓存条目永不过期，TTL 保持原始值不递减，仅由 LRU 压力或手动清除移除（`DnsCache::with_disable_expire`；get/get_optimistic/purge_expired/快照均遵守）。全局与组缓存接线，单测 + E2E 验证配置驱动。
- `dns.reverse_mapping` 反向映射：DNS 解析时为 A/AAAA 记录建立 `IP → domain` 的 TTL 有界映射（`anovex-dns/reverse.rs`），DnsEngine 缓存命中与上游响应均记录；`reverse_lookup()` API；Clash `/connections` 与 WS 快照在目标无域名时用反查补全 host。真 UDP 上游 E2E 验证开关语义。
- HTTP/2 CONNECT 传输（`transport/http2`）：anovex-protocol 新增 `http2.rs`（client 以 authority-form CONNECT 建流、server 校验并桥接原始字节流，无 gRPC 帧）；trojan/vless 入站与出站 `with_http2` + ALPN h2；build.rs `http_transport` 分发与 validate 放开 http2；真实 TLS h2 隧道 e2e。
- DNS detour（`dns.servers[].detour`）：TCP/DoT DNS 查询经指定出站代理中转。anovex-common 新增 `StreamConnector`/`BoxedStream` 抽象（`DirectDialer` 与 anovex-route `OutboundConnector` 实现），DNS `StreamTransport` 走 connector，build 顺序调整为出站先于 DNS；registry 查找 + detour 校验；真 TCP DNS 上游经 direct 出站 e2e，未知出站拒绝。udp/https detour 已另行支持（见下文）；quic/h3 detour 仍显式拒绝（需 QUIC 代理）。
- DNS 组级 strategy：`[[dns.groups]].strategy` 支持 prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only；prefer_* 对成员响应答案按地址族排序，*_only 过滤异族地址记录并在无匹配时回退其它组成员；未指定时回退全局 `dns.strategy`。真实 UDP 双栈上游 e2e 验证。
- `experimental.cache_file` 缓存持久化：统一版本化 JSON 容器（DNS 响应缓存 + FakeIP 分配表），`cache_id` 校验（不符即丢弃，防止陈旧缓存跨配置复活）、原子落盘（临时文件 + rename）、后台定时 flush（默认 300s，可配 `flush_interval`）与优雅关闭时最终 flush。`DnsCache::snapshot/restore` 按剩余 TTL 序列化并做 TTL 钳制；FakeIP 支持从统一容器恢复。真实 runtime 重启恢复与 cache_id 失效 e2e 验证。
- v2ray StatsService gRPC API（`experimental.v2ray_api`）：标准 `v2ray.core.app.stats.command.StatsService` 的 GetStats/QueryStats/ListStats，手写 protobuf over h2（无 tonic/prost/protoc 依赖）；`anovex-common::StatsRegistry` 按 inbound/outbound tag 累计 `>>>traffic>>>uplink/downlink`，数据面经 ConnectionTracker 自动喂数；reset/regex 语义；配置期预置 tag 计数器；真实 gRPC client e2e 验证实时流量统计。
- TUIC v5 `udp_relay_mode=quic`（UoT）：UDP 包走 client-initiated 单向流（每包一条），server 回复走 server-initiated 单向流，线格式与 native datagram 一致；按 ASSOC_ID 分流 + 分片重组复用；Dissociate 走单向流；真实 UoT server UDP e2e 验证。仍显式拒绝 `udp_over_stream`/`zero_rtt_handshake`。
- ShadowTLS v3 出站：`type = "shadowtls"`。手写 TLS 1.3 ClientHello（session_id 尾部 4B 为 HMAC-SHA1 认证标签）、ServerHello server_random 提取与 TLS1.3 检测（strict_mode）、SHA256 KDF + XOR 混淆、双向 HMAC-SHA1 链记录层（replay-resistant）；`ShadowTlsStream` 同步 poll 状态机 + `ShadowTlsOutbound`（Dialer→decoy→boxed OutboundStream）；parse/validate（仅 v3、非空密码、TLS/detour 校验）/build 装配；5 项单测 + 真实 ShadowTLS v3 server e2e（SOCKS→shadowtls→server 明文回环）。
- Clash 兼容 API + 内置 ANOVEX WebUI：`experimental.clash_api.external_controller` 启用；`/anovex/api/*` 提供 status/version/memory/proxies/connections(DELETE 强关)/rules/config/proxy/providers/logs/tasks/dns(resolve/flush/queries/config)/proxies(select/delay) 与 `/ws` 订阅协议（带内认证 + hello/subscribe/snapshot）；`X-ANOVEX-Secret` 鉴权；未实现端点显式 501。连接级观测：`anovex-common::connection` 追踪器经 `TrackedStream`/`TrackedUdpSession` 接入所有入站数据面，记录上下行字节/生命周期/强制关闭。WebUI 静态资源（搬运自 LianXia233/luci-app-anovex）通过 `include_dir` 编译进二进制，`/anovex/` 提供。`Outbound` trait 新增 `group_info`/`select_member` 供代理组控制。浏览器实测 WebUI 首页正常渲染真实状态/内存/连接数据。
- TUIC v5 出站：原生 QUIC（quinn + ALPN tuic-v5）、TLS exporter 认证（label=UUID/context=password/32B）、TCP bi stream `[05 01 ADDR]`、UDP native datagram（assoc/pkt/frag/size/ADDR）+ Dissociate + 心跳；cubic/new_reno/bbr 拥塞控制；真实 QUIC server TCP+UDP 端到端验证
- Legacy GeoIP/GeoSite 数据库（protobuf wire 解析 → IpMatcher/DomainMatcher，geoip/geosite/source_geoip 规则字段，e2e）
- SRS 二进制规则集（magic+zlib+varbin，domain succinct trie/IPSet，启动装配 + e2e）
- DNS over HTTP/3（DoH3，RFC 9250，ALPN h3 + 连接复用 + e2e）与 DNS over QUIC（DoQ）
- Hysteria2 出站（QUIC + HTTP/3 认证 status 233 + TCP 0x401/UDP datagram + e2e）
- DNS over HTTPS 服务端（RFC 8484 GET/POST）
- DNS over TLS 服务端：`dns.tls` + 独立 TLS 监听，长度帧复用 TCP 处理路径，e2e 验证
- REST API（axum）：/status、/dns/resolve、/dns/purge、/dns/audit，Bearer 鉴权，随 runtime 启停
- AnyTLS 数据面（SHA-256 认证、会话帧、多流服务端、单流出站、e2e）
- Naive 数据面（HTTP/2 CONNECT over TLS、Basic 认证、入站/出站、e2e）
- VMess AEAD 数据面（EAuID/ALength/AHeader、aes-128-gcm 标准分块、入站/出站、e2e；alter_id>0 明确拒绝）
- VLESS 数据面（UUID 头编解码、TLS 入站/出站、e2e；xtls-rprx-vision 显式不支持）
- Trojan 数据面（SHA-224 口令头、TLS 入站/出站、e2e；仅 CONNECT）
- DNS 分流组：[[dns.groups]] 组内并发择优、组独立缓存，规则/默认可直接引用组标签
- 依赖安全：lru 升级至 0.16.4（修复 Dependabot #1/#2）
- Shadowsocks AEAD 数据面（三种方法、帧读写、入站/出站、e2e）
- DNS 乐观缓存与后台刷新、查询审计、上游统计、预热任务
- anovex-recovery 恢复引擎（退避/熔断/验证/历史）
- anovex-platform 事务式 DNS 接管（nftables/iptables 规则生成、备份、验证、回滚、simulate）+ CLI takeover
- anovex-probe 原生异步网络测试引擎（DNS/TCP/TLS/HTTP/ICMP 分阶段计时、优先级队列、单飞合并、历史统计）
- anovex-route 路由引擎与 selector/urltest/loadbalance 代理组
- anovex-protocol SOCKS5（含 UDP associate）/HTTP/mixed/direct 入站，direct/block/SOCKS5/HTTP 出站
- anovex-runtime 组件装配与优雅退出，anovex-cli（run/check/convert/probe）
- 端到端测试：socks 隧道、HTTP 转发、规则拒绝、mixed 分流、socks 出站链路
- Cargo workspace（12 crate）与持久化研发状态系统
- anovex-common：SocksAddr、consts、net、bufpool、stats、Dialer/DirectDialer
- anovex-option：TOML 配置全量类型化解析 + 语义校验 + 热加载 diff + JSON→TOML 转换
- anovex-match：域名/IP/端口匹配、规则编译、规则集加载与缓存
- anovex-dns：DNS 报文编解码、LRU/负缓存、单飞合并、UDP/TCP/DoT/DoH 客户端、hosts、fakeip、路由、引擎、UDP/TCP 服务端
