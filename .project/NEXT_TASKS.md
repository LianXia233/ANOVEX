# Next Tasks

## P0 - Critical
- [x] PROBE-001 探针引擎骨架（分阶段计时、Semaphore、取消、优先级队列、单飞合并、历史统计）
- [x] RT-001 anovex-runtime：装配 DNS/探针/路由/入站，启动即绑定，Ctrl-C 优雅退出
- [x] CFG-001 配置热加载实际生效（ReloadConfig 恢复动作：读取/校验/diff/软应用；需重启变更诚实报错）

## P1 - High
- [x] DNS-016 分流组（`[[dns.groups]]`，组内并发择优 + 独立缓存）
- [x] DNS-029 `dns.client_subnet`（EDNS Client Subnet，RFC 7871）：Message::set_client_subnet/client_subnet（option code 8，v4/v6 + 前缀长度 + 截断地址），DnsEngine 配置接线在发出查询注入 ECS；单测 + 真 UDP 上游 E2E 验证 CIDR 上线
- [x] DNS-028 `dns.disable_expire` 缓存永不过期（DnsCache::with_disable_expire；get/get_optimistic/purge_expired/snapshot 全程跳过过期与 TTL 递减；build.rs 全局+组缓存接线；单测+E2E 配置驱动验证）
- [x] DNS-027 `dns.reverse_mapping` 反向映射（anovex-dns/reverse.rs TTL 有界 IP→domain 表；DnsEngine 缓存命中/上游响应记录；`reverse_lookup()` API；Clash /connections + WS 快照 host 补全；真 UDP 上游 E2E）
- [x] DNS-026 DNS detour（`dns.servers[].detour`：anovex-common 新增 StreamConnector/BoxedStream 抽象，DirectDialer 与 anovex-route OutboundConnector 实现；DNS TCP/DoT transport 改走 connector；build 顺序调整为出站先于 DNS；真 TCP DNS 上游经 direct 出站 e2e，未知出站拒绝校验）
- [x] DNS-027 DNS detour UDP 扩展（anovex-dns/client/udp.rs 新增 DatagramSocket/DatagramConnector 抽象，UdpTransport::with_connector；anovex-route OutboundDatagramConnector 把 OutboundUdp session 适配为 DNS 数据报 socket；build.rs 放开 tcp/tls/udp detour，quic/h3/https 仍显式拒绝；真 UDP DNS 上游经 direct 出站 UDP session e2e）
- [x] DNS-028 DNS detour HTTPS 扩展（anovex-dns/client/https_detour.rs：HttpsDetourTransport 基于 StreamConnector 建 TCP（经出站）+ tokio-rustls TLS ALPN h2 + h2 client 执行 RFC 8484 POST/GET；build.rs 放开 https detour 按 detour 有无选择 HttpsDetourTransport 或 reqwest HttpsTransport；quic/h3 仍显式拒绝；真 TLS h2 DoH server 经 direct 出站 e2e）
- [x] DNS-025 DNS 组级 strategy（`[[dns.groups]].strategy`：prefer_ipv4/prefer_ipv6 排序答案，ipv4_only/ipv6_only 过滤地址族并回退其它成员；未指定时回退全局 dns.strategy；e2e 真 UDP 上游验证）
- [x] DNS-024 `experimental.cache_file` 缓存持久化（统一 JSON 容器：DNS 响应缓存 + FakeIP 分配表 + cache_id 校验 + 原子落盘 + 定时/关闭 flush；snapshot/restore 保留剩余 TTL 与 TTL 钳制；重启恢复与 cache_id 失效 e2e）
- [x] PROBE-002 ICMP/TCP Ping、丢包与抖动统计（icmp.rs ping socket + task.rs finalize 的 packet_loss/jitter，RTT 分阶段测量与 HTTP 延迟分离）
- [x] PROBE-003 HTTP 下载/上传吞吐测试（Check::Throughput + ProbeRequest.throughput(download,upload)，GET body 读耗时与独立连接 POST payload 写耗时 → bytes/sec；ProbeReport.download_bps/upload_bps；真本地 HTTP server 大 body 下载 + POST 上传 e2e）
- [x] PROTO-001 direct/block 出站 + socks/http/mixed/direct 入站数据面（TCP + UDP associate）+ socks/http 出站
- [x] PROTO-002 Shadowsocks AEAD（aes-128-gcm/aes-256-gcm/chacha20-ietf-poly1305）出站与入站（含 UDP）
- [x] PROTO-003 VMess / VLESS / Trojan 出站（TLS/WS/httpupgrade/http/grpc + UDP 数据面）
- [x] DNS-021 DNS over QUIC（DoQ，RFC 9250）—— 已实现并 e2e
- [x] DNS-023 DNS over HTTP/3（DoH3，RFC 9250）—— 已实现（h3/h3-quinn + quinn，ALPN h3，POST application/dns-message，连接复用+失效重建），真实 h3 server e2e 验证
- [x] ROUTE-001 路由引擎接线：rule → outbound 选择，DNS 规则与网络规则解耦
- [x] REC-001 Recovery Engine（失败分类、退避、熔断、冷却、执行+验证、事件历史）
- [x] REC-002 把 Recovery 引擎接入 runtime：DNS/出站故障上报与动作执行器（SwitchOutbound/SwitchDnsServer/Restart/ResetPool/FlushCache/Reload 真实执行）
- [x] PLAT-001 Linux iptables/nftables DNS 接管（事务式 + 备份 + 回滚 + simulate）

## P2 - Medium
- [x] PROBE-004 历史记录与聚合统计（ProbeEngine.history()/last_report() + ProbeStats.success_rate/avg_p50_ms/avg_jitter_ms，task.finalize 的 P50/P95/丢包/抖动）
- [x] DNS-022 DNS 请求合并指标（coalesced 计数）与 per-server 统计（engine.rs coalesced 单飞合并 + audit.rs UpstreamStat per-upstream queries/failures/cache_hits/latency）
- [x] MATCH-001 规则集 SRS(binary) 格式解析 —— 已实现（magic/zlib/varbin/succinct trie/IPSet），启动装配进 RuleSetTable，e2e 验证路由生效
- [x] MATCH-002a legacy geosite.dat / geoip.dat（v2ray protobuf → IpMatcher/DomainMatcher，规则 geoip/geosite/source_geoip 字段，e2e）
- [x] MATCH-002b ~~MRS~~ 已撤销：核实 sing-box 权威源码（`constant/rule.go`）仅定义 `source`/`binary` 两种规则集格式，**MRS 不存在于参考项目**，属早期文档误记。ANOVEX 已完整实现 source(JSON)+binary(SRS)，对齐参考项目全部格式；不实现伪需求。
- [x] MATCH-003 进程/用户匹配器数据源（Linux `/proc` socket inode → pid → comm/exe/uid）—— 已实现并 e2e
- [x] PLAT-001 Linux nftables/iptables DNS 接管（事务式 + 备份 + 回滚）

## P3 - Low
- [x] QUIC 系：hysteria2（已实现并 e2e：quinn+h3 认证 status 233 + TCP 0x401 + UDP datagram）
- [x] QUIC 系：tuic v5 —— 已实现（quinn，TLS exporter 认证 label=UUID/context=password/32B，TCP `[05 01 ADDR]` bi stream，UDP native datagram + Dissociate，心跳，cubic/new_reno/bbr），真实 QUIC server TCP+UDP e2e 验证
- [x] QUIC 系：tuic `udp_relay_mode=quic`（UoT）—— 已实现（每包一条 client-initiated uni stream，server 回复走 server-initiated uni stream，packet 线格式与 native 一致复用 build/parse_packet_bytes，按 ASSOC_ID 分流，Dissociate 走 uni stream），真实 UoT server UDP e2e 验证
- [x] 代理传输：`http2`（h2 裸流 CONNECT）—— 已实现（anovex-protocol/http2.rs：h2 CONNECT authority-form + 原始字节桥接；trojan/vless 入出站 with_http2；build.rs/validate 接线；真实 TLS h2 e2e 验证）
- [x] 代理传输：`quic`（v2rayquic）—— 已实现（anovex-protocol/quic.rs：纯 QUIC 双向流，UDP endpoint + TLS1.3 默认 ALPN h3，QuicClient 连接复用+open_bi，QuicStream AsyncRead/Write；spawn_quic_listener 服务端 accept_bi；trojan/vless 入出站 with_quic；build.rs/validate 全接线），真实 QUIC server + VLESS/Trojan over QUIC 全链路 e2e 验证
- [x] 协议：shadowtls v3（ClientHello session_id HMAC 握手 + ServerHello server_random 提取 + SHA256 KDF/XOR + HMAC-SHA1 链记录层；真实 ShadowTLS v3 server e2e；option/validate/build 全接线）—— 已实现并 e2e
- [x] 协议：ssh 出站 —— 已实现（anovex-protocol/ssh.rs：russh 0.65，password/private-key 认证、host key 固定校验、client_version；direct-tcpip channel 复用；UDP 显式不支持对齐 sing-box；build/option/validate 全接线，真 SSH server e2e）
- [x] 协议：tor / wireguard / REALITY / uTLS（tor SocksPort 隧道 + .onion 透传；wireguard Noise_IKpsk2+ChaCha20-Poly1305 纯 Rust，SHA-256 变体；REALITY/uTLS 手写 TLS1.3 三指纹 + 握手认证 + 密钥调度）
- [x] API：Clash 兼容 API + 内置 FlClash WebUI（`/flclash/`，REST+WS，连接级观测/强关，X-FlClash-Secret 鉴权，浏览器实测）
- [x] API：v2ray StatsService gRPC API（`experimental.v2ray_api`，GetStats/QueryStats/ListStats，手写 protobuf over h2，按 inbound/outbound tag 统计真实流量，reset 语义，e2e）—— 已实现并 e2e
- [x] API：鉴权刷新（POST /auth/refresh 轮换 secret，旧 token 失效）+ 系统管理端点真语义（/configs/backup 导出配置、/mixin 覆盖合并、/core 报告唯一核心并校验切换、PATCH /config 改 mode、/profiles CRUD、/acl 规则强关活连接）
- [x] PLAT：TUN 数据面（tun2socks userspace 栈 + LinuxTunDevice/MemoryTunDevice，真 IPv4/TCP 握手与出站桥接 e2e；redirect/tproxy 需内核 netfilter + CAP_NET_ADMIN，特权环境可用）
- [x] 文档补全：docs/ARCHITECTURE.md（Mermaid 模块分层/连接流/DNS detour 流/协议矩阵/客观受限项/性能基准命令），README 同步，FEATURE_MATRIX hysteria v1 上游弃用说明
- [x] benches：criterion 三基准（anovex-dns/benches/dns_cache.rs 插入/热查/乐观过期/LRU/disable_expire；anovex-match/benches/rule_match.rs 大域名集/正则/规则集；anovex-probe/benches/probe_sched.rs 报告聚合 P50/P95/抖动/调度辅助），cargo bench 实测通过

## P3 - Low（2026-12-03 接手补充）
- [x] CFG-002 Mihomo/Clash YAML → TOML 转换器（`anovex-option/src/mihomo.rs`）：端口/TUN、10 类代理、4 类代理组、13 类规则、DNS 段、merge key；不支持项逐条 warning
- [x] CFG-003 CLI 配置迁移：`convert --format auto|singbox|mihomo` + `import <url|file>`（http(s) 订阅 UA、base64 解码、强制校验后写盘）
- [x] UI-001 内置 WebUI 高位端口：`DEFAULT_WEBUI_CONTROLLER = 127.0.0.1:9090`，clash_api 未配地址时默认绑定，`/flclash/` 静态页 + API e2e
- [x] CFG-004 配置字段诚实边界：`reject_ignored_fields` 拒绝已解析未实现的出站/入站/route/TUN 字段；loadbalance 仅 round-robin；出站 network 仅 tcp
- [x] PLAT-003 Windows/Android 交叉编译：CI cross-compile 矩阵；ICMP/进程反查 cfg 扩至 Android；本机两目标 `cargo check` 通过
- [x] DNS-032 AtomDNS 能力对齐 + 内置 WebUI 接线：`[dns.prewarm]` 预热接线 runtime、`[dns.optimistic] interval` 配置化、审计 top_domains 域名排名、Clash API `/dns/upstreams`、`/dns/queries` 视图形状对齐、WebUI「DNS 引擎」视图、按客户端分流 e2e（source_ip_cidr）—— 已实现并 e2e
- [x] DNS-031 节点域名解析 `dns.proxy_server_nameserver`（Mihomo proxy-server-nameserver 语义）：专用仅直连引擎 + 出站 dialer/resolve_server 注入 + 国内 DoH 回退 + Mihomo URL/表格双格式 + e2e（隔离/仅节点域名/禁 detour/回退）—— 已实现并 e2e
- [x] PLAT-002 跨平台编译：Linux 专属 TUN/geteuid/ICMP 按 `cfg(target_os="linux")` 隔离，非 Linux 返回显式 Unsupported；CI 新增 `windows-portability`（Windows clippy `-D warnings`）
- [x] TUN-002 TUN userspace 栈 IPv4/IPv6 UDP：每本地 socket 一条 `OutboundUdp` session，逐包绝对目标；新增 IPv6 TCP/UDP e2e、UDP 校验和单测；smoltcp 开 `proto-ipv6`
- [x] PROTO-004 WireGuard 标准线格式：BLAKE2s/HMAC-BLAKE2s KDF、148B/92B 报文、MAC1（keyed BLAKE2s-128）、MAC2/cookie reply 消费、零 psk2；独立实现字节级握手向量全匹配
- [x] TEST-001 direct 入站 + HTTP CONNECT 出站 runtime e2e；selector/loadbalance 单测
- [x] PROTO-005 入站 hysteria2（QUIC + h3 认证 status 233 + TCP 0x401 + UDP datagram）
- [x] PROTO-006 入站 tuic v5（TLS exporter 认证 + TCP bi stream + UDP native/UoT）
- [x] DNS-030 DNS detour quic/h3（`quinn::AsyncUdpSocket` 适配 `DatagramConnector`，DoQ/DoH3 经出站隧道 e2e）
