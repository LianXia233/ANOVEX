# Feature Matrix

状态：NOT_ANALYZED / ANALYZED / PLANNED / IN_PROGRESS / IMPLEMENTED / TESTED / COMPATIBLE / STABLE / BLOCKED / NOT_SUPPORTED
代码存在 ≠ 实现 ≠ 测试 ≠ 兼容 ≠ 稳定。

## 基础设施

| 功能 | sing-box 参考 | Rust 位置 | 实现 | 测试 | 兼容 | 备注 |
|---|---|---|---|---|---|---|
| 配置解析/校验 | option/*, common/json | crates/anovex-option/src/config.rs, validate.rs | IMPLEMENTED | TESTED | 部分 | TOML 为主格式，JSON 仅用于规则集/转换 |
| 环境变量覆盖 | 无（sing-box 用 -c） | config.rs (`ANOVEX_SECTION__FIELD`) | IMPLEMENTED | TESTED | N/A | 自研扩展 |
| 配置热加载 | experimental/cache_file? 实际需重启 | load.rs（diff）+ runtime/recovery.rs | IMPLEMENTED | TESTED(diff) | 部分 | 运行时没有组件级重建：任何真实变更（inbound/outbound/DNS/route/testing/recovery）都标记为 `requires_restart` 并明确报错；仅无变更时 ReloadConfig 成功。不再宣称“软应用成功” |
| 跨平台构建 | — | `cfg(any(target_os = "linux", target_os = "android"))` 隔离（进程/ICMP）/`cfg(target_os = "linux")`（TUN/接管） | IMPLEMENTED | TESTED（Linux CI + Windows 原生 clippy + CI `cross-compile` 矩阵：x86_64-pc-windows-gnu / aarch64-linux-android `cargo check --workspace`） | Linux/Android/Windows 全量编译验证；Android 上 TUN/DNS 接管为显式 Unsupported（需 VpnService/特权），进程与 ICMP 可用；非 Linux 运行时返回明确 `Unsupported`，不静默降级 |
| 规则集 inline/local/remote | option/rule_set + rule/rule_set | anovex-match/ruleset.rs | IMPLEMENTED | TESTED(local/inline/remote 缓存) | 完整 | 启动时经 RuleSetLoader 装配进 RuleSetTable |
| 规则集 binary(SRS) | rule/rule_set/binary format | anovex-match/srs.rs | IMPLEMENTED | TESTED（真 SRS 字节 + 路由 e2e） | 完整 | sing-box SRS：magic+zlib+varbin；domain succinct trie/IPSet/port/string items。sing-box 权威源码（`constant/rule.go`）仅定义 source/binary，无 MRS 格式（早期文档误记已撤销） |
| mihomo/Clash YAML 转换 | MetaCubeX/mihomo | anovex-option/mihomo.rs + CLI `convert --format mihomo` | IMPLEMENTED | TESTED（单测：ss/vmess/vless/trojan/hysteria2/tuic、分组、规则、rule-providers、AND/OR/NOT、DNS、fake-ip、TUN、merge key、订阅 geo 分流替换；e2e：YAML→TOML→运行→隧道打通） | 监听端口、代理、分组、`rule-providers`（`http`/`file`/`inline`，`yaml`/`text`/`srs`）、`RULE-SET`、`AND`/`OR`/`NOT`（含嵌套）、DOMAIN*/IP-CIDR/PROCESS-NAME/MATCH 规则、nameserver/proxy-server-nameserver/nameserver-policy/fake-ip、TUN 基础字段；订阅 `GEOIP`/`GEOSITE`（含嵌套逻辑规则）国内外分流默认忽略并告警，固定注入 anovex 本地 `GeoIP.dat`/`GeoSite.dat` 内核分流规则；ssr/snell/hysteria v1/.mrs 明确告警跳过 |
| 订阅导入 | 自研 | CLI `anovex import <url\|file>` | IMPLEMENTED | TESTED（转换 + 生成配置校验；base64 订阅自动解码） | 支持 http(s) 订阅与本地文件；输出前强制 `Config::validate`，不写无效配置 |
| 配置字段诚实边界 | sing-box option 全字段 | anovex-option/validate.rs `reject_ignored_fields` | IMPLEMENTED | TESTED（单测覆盖未知/未实现字段拒绝） | 按协议分别拒绝：`domain_strategy`、代理出站 `bind_interface`、`udp_over_tcp`、`global_padding`、`authenticated_length` 等未接线字段在校验期报错；VLESS 的 `packet_encoding = "xudp"` 已实现（其它值拒绝），`direct.bind_interface` 已接入 SO_BINDTODEVICE，TUIC 的 `udp_over_stream` 有独立字段；`tcp_fast_open`、`route.auto_detect_interface`、`default_interface`、`default_mark` 仍拒绝；TUN `auto_route`/`route_table`/`route_mark`/`route_rule_priority` 已实现并默认开启策略路由自编程；入站 `sniff`/`sniff_override_destination` 已实现并接受（TUN 数据面除外，仍显式拒绝） |
| 入站 sniff（TLS SNI / HTTP Host） | option/inbound sniff | anovex-protocol/inbound/sniff.rs + open_tcp_sniffed | IMPLEMENTED | TESTED（9 单测 + 2 runtime e2e：real-IP 目标 + SNI → domain_suffix 规则命中；sniff=false 对照） | 明文/透明入站（socks/mixed/direct/redirect/tproxy）默认开启 sniff；peek 首包解析 TLS ClientHello SNI 与 HTTP Host/CONNECT；默认仍拨原 real-IP（`sniff_override_destination=true` 时拨 sniff 域名）；未收到应用数据时 **250ms** 回退（不是 30ms）；HTTP 入站自身仍走 `open_tcp`（其 `sniff` 字段无效），TUN userspace 栈暂不 peek（显式不支持） |

## DNS 默认策略

| 项 | 参考 | 实现 | 状态 | 测试 | 边界 |
|---|---|---|---|---|---|
| 默认 Real-IP DNS（fake-ip 已退役） | sing-box/mihomo redir-host | anovex-dns/engine.rs + router.rs + runtime/build.rs | IMPLEMENTED | TESTED（DNS 引擎对齐 e2e；mihomo fake-ip 转换测试断言不生成 fakeip 服务器） | DNS 始终返回真实上游 A/AAAA；legacy `type = "fakeip"` 服务器与 `server = "fakeip"` 规则仅兼容识别，运行时跳过并告警；配合入站 sniff 恢复域名做域名规则匹配 |

## DNS

| 功能 | 参考 | Rust 位置 | 实现 | 测试 | 备注 |
|---|---|---|---|---|---|
| 报文编解码 | dns/message | anovex-dns/{name,record,message}.rs | IMPLEMENTED | TESTED | 含压缩指针、EDNS、EDNS Client Subnet、扩展 rcode |
| DNS Cache/负缓存 | dns/cache | cache.rs | IMPLEMENTED | TESTED | LRU + TTL clamp + stale-while-revalidate + disable_expire 永不过期 |
| DNS detour | dns.servers[].detour | anovex-common/dial.rs + anovex-route/dns_detour.rs + anovex-dns/client/quic_detour.rs + build.rs | IMPLEMENTED | TESTED（udp/tcp/tls/https/quic/h3 全部 6 种传输经出站 e2e） | tcp/tls 经 StreamConnector；udp 经 DatagramConnector；https 经 HttpsDetourTransport；quic/h3 经 quinn::AsyncUdpSocket 适配 DatagramConnector；**节点专用 `proxy_server_nameserver` 例外**：配置与运行期均拒绝 detour，仅直连 |
| 节点域名解析 proxy_server_nameserver | （Mihomo）proxy-server-nameserver | anovex-option/dns.rs + anovex-dns/resolver.rs + anovex-runtime/build.rs（build_proxy_server_resolver + 出站 dialer 注入） | IMPLEMENTED | TESTED（DoH 表格形式与 Mihomo URL 字符串形式 e2e：节点域名仅经专用解析器、其余流量零查询、detour 校验拒绝、回退列表单测） | 订阅/配置下发的 DoH/DoT/DoQ/DoH3/UDP/TCP 上游专用于解析出站节点服务器域名；专用引擎仅直连（detour 校验拒绝，杜绝环回）、独立缓存、无规则；各配置实例互相独立；未下发时回退内置国内 DoH（223.5.5.5 / 120.53.53.53，IP 形式免 bootstrap），`proxy_server_nameserver_fallback = false` 可关闭；TCP 系与 QUIC 系（hysteria2/tuic/quic/ssh）出站全部接线 |
| 节点域名严格解析器（profile 隔离） | proxy-server-nameserver | anovex-common/dial.rs `DirectDialer::new_strict` + runtime/build.rs `build_proxy_server_resolver` | IMPLEMENTED | TESTED（跨配置零查询 + 无解析器 fail-closed + detour 运行期拒绝） | 每个配置实例独立私有引擎，仅解析当前配置的节点域名；配置/订阅下发时独占，未下发时默认启用内置国内 DoH 回退（`proxy_server_nameserver_fallback = false` 可关闭）；无可用解析器或解析失败时出站域名拨号直接失败，绝不回落系统解析器 |
| Geo 数据库自动供给 | 自研 | anovex-runtime/geo.rs + build.rs `geo_rules_exist` | IMPLEMENTED | TESTED（单测覆盖镜像优先级、路径解析、本地 HTTP 源 404 回退与 protobuf 校验；全仓单测全绿，外置 sing-vmess 参考服务未启动的互通测试除外） | 缺库时按 `download_url` → `download_urls` → 内置 gh-proxy 加速镜像 → ghfast → jsDelivr/raw → v2fly 上游 releases 顺序直连下载，校验后原子落盘并逐源告警；`update_interval` 默认 24h 刷新磁盘；全部失败时规则不命中并落入 `final`，启动告警 |
| DNS 组级 strategy | dns.groups.strategy | anovex-dns/group.rs | IMPLEMENTED | TESTED（真 UDP 双栈上游 e2e） | prefer_* 排序答案，*_only 过滤地址族并回退其它成员；未指定回退全局 strategy |
| DNS reverse_mapping | dns.reverse_mapping | anovex-dns/reverse.rs + engine.rs | IMPLEMENTED | TESTED（真 UDP 上游 E2E） | TTL 有界 IP→domain 表；DnsEngine 记录；Clash 连接 host 补全 |
| 缓存文件持久化 | experimental/cache_file | anovex-dns/cache_file.rs + cache.rs | IMPLEMENTED | TESTED（runtime 重启恢复 + cache_id 失效 e2e） | 统一 JSON 容器（DNS 缓存；legacy `store_fakeip` 字段仅兼容保留）+ cache_id 校验 + 原子落盘 + 定时/关闭 flush；snapshot/restore 保留剩余 TTL 并钳制 |
| 请求合并 | dns/router? (singleflight 自研) | engine.rs broadcast | IMPLEMENTED | TESTED | |
| DNS 服务端默认监听 | dns.auto_listen | anovex-option/dns.rs + anovex-runtime/build.rs + anovex-api (/dns/config, /status) | IMPLEMENTED | TESTED（本地实例启动即监听 127.0.0.1:1053，/dns/config.listening 与 /status.dnsListen 一致） | `listen_port` 显式配置时优先；`auto_listen=false` 关闭。监听状态取自运行时真实 bind 地址，不猜配置文件 |
| 局域网 DNS 接管 | /dns/lan | anovex-api/clash/lan_dns.rs + WebUI「DNS 进阶 → 局域网 DNS」 | IMPLEMENTED | TESTED（实机开启后 dnsmasq 上游指向引擎，内网查询进入审计环；失败自动回滚） | 仅 OpenWrt dnsmasq：`server=127.0.0.1#1053` + `strictorder=1`，保留原上游兜底；改动前备份 /etc/config/dhcp，改后实查验证，失败还原并 reload |
| 查询审计 + 上游统计 + 域名排名 | （AtomDNS）审计/统计/排名 | audit.rs（环形 + UpstreamStat + top_domains）+ engine.rs + anovex-api /dns/audit、Clash /dns/queries、/dns/upstreams | IMPLEMENTED | TESTED（dns_engine_align_e2e：真实查询后 stats/排名/查询日志命中） | WebUI「DNS 引擎」视图接线（上游延迟/成功率/缓存命中/热门域名排名/查询日志/清缓存）；不记录客户端 IP |
| requery 缓存预热 | （AtomDNS）requery | anovex-option/dns.rs PrewarmOptions + engine.rs spawn_prewarm + runtime 生命周期接线 | IMPLEMENTED | TESTED（dns_engine_align_e2e：interval 触发上游重查，无客户端流量） | `[dns.prewarm] domains/interval`（默认 300s），随 runtime token 取消 |
| 乐观缓存窗口配置化 | （AtomDNS）乐观缓存 | engine.rs DnsEngineConfig.optimistic_window + build.rs `[dns.optimistic] interval` 接线 | IMPLEMENTED | TESTED（配置解析单测 + 既有乐观 e2e） | 默认 300s，section 存在即覆盖 |
| 按客户端分流 | （AtomDNS）client → 组映射 | match 层 source_ip_cidr/source_ip_is_private + DnsQueryMeta.source_ip（UDP/TCP/DoT/DoH 服务端填充） | IMPLEMENTED | TESTED（dns_engine_align_e2e：source_ip_cidr 127.0.0.0/8 → up-a，up-b 零查询；DoH 经 axum `ConnectInfo` 填 source_ip） | DNS 服务端入站查询按客户端 IP 分流；查询审计环本身仍不记录客户端 IP（观测视图不展示） |
| UDP/TCP 传输 | dns/transport/udp,tcp | client/udp.rs, stream.rs | IMPLEMENTED | TESTED（单元 + 真 UDP/TCP 上游 e2e：client_subnet/reverse_mapping/组 strategy/detour 等 e2e 均走真实上游） | |
| DoT | transport/tls | client/stream.rs + tls_client.rs | IMPLEMENTED | TESTED（单元 + mock TLS 上游/服务端 e2e：dot_e2e） | |
| DoH | transport/https | client/https.rs | IMPLEMENTED | TESTED（单元 RFC8484 POST/GET + 服务端 e2e：doh_e2e + detour e2e） | |
| DoQ (DNS over QUIC) | transport/quic | client/quic.rs | IMPLEMENTED | TESTED（quinn server e2e + runtime 引擎 e2e） | RFC 9250，ALPN doq，2 字节长度前缀，连接复用 |
| DoH3 | transport/h3 | client/h3.rs | IMPLEMENTED | TESTED（h3 server e2e + runtime 引擎 e2e，含连接复用） | RFC 9250，ALPN h3，HTTP/3 POST application/dns-message，连接复用+失效重建 |
| hosts | transport/hosts | hosts.rs | IMPLEMENTED | TESTED | |
| fakeip | transport/fakeip | — | RETIRED | — | 已退役：不再有 fakeip 引擎/池；legacy 配置被跳过并告警，DNS 固定 Real-IP |
| local(mDNS/DHCP 等) | transport/local,mdns,dhcp | — | NOT_SUPPORTED | — | 平台相关 |
| DNS 规则路由 | dns/router | router.rs | IMPLEMENTED | TESTED | 首条匹配 |
| DNS 故障切换/健康 | dns/router + 自研 | engine.rs | IMPLEMENTED | TESTED | 3 次失败 5s 冷却 |
| 内置 DNS 服务端 | dns/server + dns/doh | server.rs, doh.rs | IMPLEMENTED | TESTED（UDP/TCP/DoT/DoH） |
| DNS 接管（系统 DNS/防火墙） | daemon/platform | anovex-platform/dns_takeover.rs | IMPLEMENTED | TESTED（事务式 preflight→备份→应用→回读验证→回滚 + simulate；非 root 环境验证权限路径） | Linux-only；nftables/iptables 规则生成；核心出站 socket 打 `SO_MARK=0x1a2b`，接管规则对该 mark 直接 ACCEPT 以避免上游自环；`anovex takeover --simulate/--rollback` |

## 协议

见 `docs/PROTOCOL_MATRIX.md`。

| 功能 | 参考 | Rust 位置 | 实现 | 测试 | 兼容 | 备注 |
|---|---|---|---|---|---|---|
| SOCKS5 入站（CONNECT + UDP ASSOCIATE） | protocol/socks | anovex-protocol/inbound/socks.rs | IMPLEMENTED | TESTED（e2e 隧道 + 链路） |
| HTTP 入站（CONNECT + absolute-form） | protocol/http | anovex-protocol/inbound/http.rs | IMPLEMENTED | TESTED（e2e） |
| mixed 入站（首字节分流） | protocol/mixed | anovex-protocol/inbound/mixed.rs | IMPLEMENTED | TESTED（e2e 双协议） |
| direct 入站（固定目标转发） | protocol/direct | anovex-protocol/inbound/direct.rs | IMPLEMENTED | TESTED（runtime e2e：override_address/override_port 转发到真实 origin） |
| direct 出站（TCP/UDP） | outbound/direct | anovex-protocol/outbound.rs | IMPLEMENTED | TESTED |
| block 出站 | outbound/block | anovex-protocol/outbound.rs | IMPLEMENTED | TESTED（规则拒绝） |
| SOCKS5 出站（TCP + UDP ASSOCIATE） | outbound/socks | anovex-protocol/outbound_clients.rs | IMPLEMENTED | TESTED（链路测试；UDP 编解码单测 3 项 + 双 runtime e2e 2 项） | 支持 | greeting/auth 抽为 `handshake()`；`connect_udp_session()` 建独立 UDP socket + 复用原控制连接，BND.ADDR 为 0.0.0.0 时回落到控制连接 peer IP；FRAG≠0 与畸形包丢弃而不终止关联；monitor 任务监视控制连接 EOF 置 closed |
| HTTP CONNECT 出站 | outbound/http | anovex-protocol/outbound_clients.rs | IMPLEMENTED | TESTED（runtime e2e：SOCKS→HTTP CONNECT 代理→origin，含 Basic 鉴权字段） |
| shadowsocks（AEAD + 2022 + SIP003） | protocol/shadow.rs, shadow2022.rs, sip003.rs | anovex-protocol | IMPLEMENTED | TESTED（经典 AEAD 0-RTT + SS-2022 TCP/UDP + SIP003 单测/e2e） |
| trojan（TLS） | protocol/trojan.rs | anovex-protocol | IMPLEMENTED | TESTED（lib + e2e + UDP/WS/httpupgrade/grpc/http e2e） |
| vless（TLS / REALITY / Vision / XUDP） | protocol/vless.rs | anovex-protocol | IMPLEMENTED | TESTED（lib + e2e + Vision/XUDP/REALITY+uTLS） |
| vmess（AEAD：`aes-128-gcm`/`chacha20-poly1305`/`none`，`alter_id=0`） | protocol/vmess.rs | anovex-protocol | IMPLEMENTED | TESTED（lib + e2e + UDP e2e + sing-vmess 官方服务端对拍；chunk masking/global padding 参考向量单测） | 请求头指令布局/ATYP `1/2/3`、嵌套 HMAC KDF、chunk 长度含 tag、响应头惰性读取与持久化 pending 状态；入站接受 `0x01/0x05/0x09/0x0d`，`0x04`（SHAKE128 长度掩码）与 `0x08`（global padding）已实现 |
| 传输：WebSocket(RFC6455) | transport/v2raywebsocket | transport.rs | IMPLEMENTED | TESTED（VLESS/Trojan e2e） |
| 传输：HTTP Upgrade | transport/v2rayhttpupgrade | transport.rs | IMPLEMENTED | TESTED（VLESS/Trojan e2e） |
| 传输：HTTP/1.1 streaming | transport/v2rayhttp | transport.rs | IMPLEMENTED | TESTED（VLESS/Trojan e2e） |
| 传输：HTTP/2 CONNECT (h2 裸流) | transport/http2 | anovex-protocol/http2.rs | IMPLEMENTED | TESTED（真 TLS h2 隧道 e2e，trojan/vless） | authority-form CONNECT + 原始字节桥接，ALPN h2 |
| 传输：gRPC(Hunk over h2) | transport/v2raygrpc | grpc.rs | IMPLEMENTED | TESTED（lib + VLESS/Trojan e2e） |
| 传输：http2 | transport/http2 | anovex-protocol/http2.rs | IMPLEMENTED | TESTED（真 TLS h2 CONNECT e2e） | h2 CONNECT authority-form + 原始字节桥接；trojan/vless 入出站 with_http2 |
| 传输：quic (v2rayquic) | transport/quic | anovex-protocol/quic.rs | IMPLEMENTED | TESTED（真 QUIC server + VLESS/Trojan over QUIC 全链路 e2e） | 纯 QUIC 双向流，UDP endpoint + TLS1.3（默认 ALPN h3），连接复用+open_bi，无自定义认证头；trojan/vless 入出站 with_quic |
| naive（HTTP/2 CONNECT over TLS + padding） | protocol/naive.rs | anovex-protocol | IMPLEMENTED | TESTED（padding 4 单测 + 隧道 e2e + 无 padding 400 / 错密码 407 e2e） |
| anytls（TLS + 多路复用） | protocol/anytls.rs | anovex-protocol | IMPLEMENTED | TESTED（lib + e2e + 3 项会话复用 e2e；padding scheme 5 项单测含上游 md5 常量比对） | 双向多路复用 | 完整 padding scheme：`stop=8 / 0=30-30 / 1=100-400 / 2=400-500,c,500-1000×4 / 3=9-9,500-1000 / 4..7=500-1000`，md5 `75cff2ad89aadf5e257059ee571ebe11`；设置帧携带 `padding-md5`，服务端不一致则下发 `CMD_UPDATE_PADDING`(6)。出站 `SessionPool`：单 TLS 会话承载多条 stream、优先复用最新健康会话（含忙碌会话）、首次握手串行化、空闲 30s 过期、上限 8、池内会话失效时自动重连一次。**隔离与上限**：每流 512 KiB / 会话 8 MiB 接收预算、并发流 512，超预算只失败该 stream（TD-033 关闭）。**仍缺**：Naive padding（TD-029） |
| hysteria2 | protocol/hysteria2 | anovex-protocol/hysteria2.rs | IMPLEMENTED | TESTED（真 h3 认证 + TCPRequest 隧道 e2e） | 完整 | quinn+h3；ALPN hysteria；POST /auth status 233；TCP 裸 bi stream 0x401；UDP datagram UDPMessage；支持 `server_ports`/`hop_interval` 端口跳跃 |
| tuic v5 | protocol/tuic | anovex-protocol/tuic.rs | IMPLEMENTED | TESTED（真 QUIC server 认证 + TCP bi stream + UDP datagram/native + UoT e2e） | 完整 | TUIC v5 SPEC：QUIC ALPN tuic-v5；TLS exporter 认证（label=UUID, context=password, 32B）；TCP `[05 01 ADDR]` bi stream；UDP native datagram + UoT（`udp_relay_mode=quic` / `udp_over_stream`）；心跳 `[05 04]`；cubic/new_reno/bbr 拥塞控制；支持 `zero_rtt_handshake`（0-RTT） |
| shadowtls v3（出站） | protocol/shadowtls | anovex-protocol/shadowtls.rs | IMPLEMENTED | TESTED（5 单测 + 真实 v3 server e2e：ClientHello HMAC/ServerHello KDF/XOR/HMAC 链回环） | v3 出站 | 手写 TLS1.3 ClientHello（session_id 尾 4B HMAC-SHA1 标签，截断标签走 `ct_eq` 而非 `verify_slice`）；server_random 提取 + strict TLS1.3 检测；SHA256 KDF + XOR 混淆；双向 HMAC-SHA1 链记录层（replay-resistant）；decoy `hmacIgnore` 忽略链已实装（`ignore_armed` + 无后缀链校验，用于还原被重打标签的 decoy 数据）；仅 v3，v1/v2 显式拒绝；出站 `detour` 已打通 |
| shadowtls v3（入站） | protocol/shadowtls | anovex-protocol/{shadowtls.rs,inbound/shadowtls.rs} | IMPLEMENTED | TESTED（7 单测 + 3 e2e：全链路 relay / 错密码必须失败 / 配置校验拒绝） | v3 入站 | 手写 ClientHello 解析与 SNI 提取；`wildcard_sni` off/authed/all 三态；未认证流量 decoy 透传到 `handshake`（含 `detour` loopback 桥，对应 sing-box detour 语义）；认证后按 `S`/`C` 链做记录层 XOR + HMAC；`FrameDecoder` 用 `select!` 保证取消安全；decoy 提前 EOF 不失败而是继续等客户端认证帧；仅允许 v3、users 密码唯一、detour 不得为自身/tun/redirect/tproxy/嵌套 shadowtls |
| ssh（出站） | protocol/ssh | anovex-protocol/ssh.rs | IMPLEMENTED | TESTED（真 SSH server + SOCKS→ssh-out→direct-tcpip→origin e2e） | russh 0.65；password/private-key 认证、host key 固定、client_version；direct-tcpip channel 复用；UDP 显式不支持（对齐 sing-box） |
| tor（出站） | outbound/tor | anovex-protocol/tor.rs | IMPLEMENTED | TESTED（mock Tor SocksPort：.onion 域名逐字透传 + TCP 桥接 + UDP 显式拒绝） | sing-box outbound/tor 语义：SOCKS5 到 Tor SocksPort（默认 9050），域名不在本地解析、交 Tor 端到端处理；executable_path/torrc 等字段配置对齐，进程监管交外部 supervisor |
| wireguard（出站） | outbound/wireguard | anovex-protocol/wireguard.rs | IMPLEMENTED（握手/注册）/ 有限数据面 | TESTED（独立实现生成的字节级握手向量：initiation/response/chain key/transport keys 全匹配；握手回环与 runtime 装配 e2e） | 标准 WireGuard 线格式：BLAKE2s-256/HMAC-BLAKE2s KDF、148B initiation + 92B response、MAC1（keyed BLAKE2s-128）与 MAC2/cookie reply 消费、零 psk2 语义；纯 Rust X25519 + ChaCha20-Poly1305。**数据面把应用字节流直接塞进 transport payload，不做 IP 封装，不能与 wg-quick/Cloudflare 边缘互通（TD-022）**；本端不主动发 cookie reply |
| warp（出站） | outbound/warp | anovex-protocol/warp.rs + wireguard.rs | IMPLEMENTED | TESTED（密钥生成、注册响应解析、账号 0600 往返、端点候选、TOML 脱敏、API 默认值） | Cloudflare WARP 设备注册/密钥轮换 + 端点候选 + 复用标准 WireGuard 数据面；WebUI 工具页接线 `/anovex/api/warp/*`；不支持 AmneziaWG/MASQUE 与注册失败的 relay/tunnel 回退 |
| REALITY + uTLS（出站） | transport/reality | anovex-protocol/{reality,utls}.rs | 部分实现 | 单测（utls/reality 向量）；无真实 Xray 互通 e2e | 手写 TLS1.3 ClientHello 与 x25519 key_share；已修正 TLS1.3 记录 AAD 长度/应用密钥 transcript 顺序与 uTLS `compress_certificate` 编码；`vless.tls.reality` 保留 Xray 临时证书 HMAC 校验；独立 `type = "reality"` 校验期显式拒绝；`firefox/safari` 指纹为近似构造（含 GREASE 差异），未按真实抓包固化 |

## 路由/代理组

| 功能 | 参考 | Rust 位置 | 实现 | 测试 |
|---|---|---|---|---|
| 域名/IP/端口匹配 | route/rule + common | anovex-match | IMPLEMENTED | TESTED |
| 进程/用户匹配（Linux /proc） | route/rule + platform/process | anovex-platform/src/process.rs | IMPLEMENTED | TESTED（真实 /proc 反查 + user_id 规则 e2e） | find_process 开关；socket inode→pid→comm/exe/uid；TCP/UDP 路由注入；接口/网络类型匹配仍 PLANNED |
| GeoIP/GeoSite (legacy .dat) | route/geoip,geosite | anovex-match/geo.rs | IMPLEMENTED | TESTED（真 protobuf .dat + 路由 e2e） | v2ray protobuf wire 解析 → IpMatcher/DomainMatcher；本地 path（相对路径按配置目录解析）+ 内核缺库自动下载；geoip/geosite/source_geoip 规则字段 |
| 路由引擎（rule→outbound + 默认出站） | route/router | anovex-route/router.rs | IMPLEMENTED | TESTED（e2e） |
| selector（手动切换） | outbound/selector | anovex-route/group.rs | IMPLEMENTED | TESTED（单测：切换生效、非法成员拒绝、group_info、UDP session 委托） |
| urltest（延迟选路） | outbound/urltest | anovex-route/group.rs | IMPLEMENTED（按端点延迟） | TESTED（单测：健康成员被选中、失败成员被跳过、group_info、UDP session 委托；through-tunnel 延迟已接线） | `http://` 发 HEAD 并校验 HTTP 状态行；`https://` 目前测量经隧道的 TCP 可达性（不校验 TLS/204），不再静默空转 |
| loadbalance（轮询） | outbound/loadbalance | anovex-route/group.rs | IMPLEMENTED | TESTED（单测：成员按序轮询、UDP round-robin 委托） |
| fallback | outbound/fallback | anovex-route/group.rs（复用 selector） | IMPLEMENTED（仅手动） | — |

## 探针 / 恢复 / 平台 / API

| 功能 | 参考 | 实现 | 测试 | 备注 |
|---|---|---|---|---|
| 原生异步网络测试引擎 | test/（URLTest、ICMP 等） | IMPLEMENTED（DNS/TCP/TLS/HTTP/ICMP + 并发/限流/优先级/合并/历史） | TESTED（6 项真实 socket 集成测试） |
| Recovery Engine | 自研（sing-box 无统一恢复） | IMPLEMENTED（失败分类/指数退避/熔断/冷却/执行+验证/事件历史） | TESTED（5 项） |
| 恢复动作真实接线 | 自研 | SwitchOutbound/SwitchDnsServer/RestartDnsServer/ResetConnectionPool/FlushDnsCache/ReloadConfig 真实执行+验证 | TESTED（7 项 e2e） | 平台动作（ReapplyRoutes/Firewall/RecreateInterface）需内核路由/TUN 写权限，特权环境可用 |
| TUN 数据面（tun2socks） | inbound/tun | anovex-platform/{tun,netlink}.rs + anovex-protocol/tun.rs + inbound/tun.rs | IMPLEMENTED | TESTED（MemoryTunDevice IPv4/IPv6 单测与 e2e + **aarch64 实机 netns 真内核 TUN：IPv4 TCP 请求/回显与 UDP 数据报往返**） | LinuxTunDevice（/dev/net/tun + TUNSETIFF，需 CAP_NET_ADMIN）+ MemoryTunDevice（内存，可测）；gVisor-lite userspace 终止器：TCP 本地握手、UDP 按本地 socket 建 OutboundUdp session（每包带绝对目标）、回包封装为合法 IPv4/IPv6 TCP/UDP（smoltcp wire 校验和）；非阻塞读 + 每帧一次写 + 按 MTU 推导 TCP MSS/UDP 载荷上限（默认 1500 → IPv4 MSS 1460 / IPv6 1440）；进程内 rtnetlink 安装 IPv4/IPv6 地址、策略路由与 `rp_filter`，`auto_route` 默认开启并自愈；非 Linux 编译为显式 Unsupported；真内核 TUN 需特权环境 |
| 透明代理入站（redirect/tproxy） | inbound/redirect + inbound/tproxy | anovex-platform/transparent.rs + anovex-protocol/inbound/transparent.rs | IMPLEMENTED | TESTED（**aarch64 实机 netns nft REDIRECT：TCP 与 UDP 原始目标恢复/转发均通过**；TPROXY 绑定验证；netfilter 规则规划单测） | REDIRECT TCP 用 SO_ORIGINAL_DST 恢复目标；TPROXY 用 IP_TRANSPARENT + IP_RECVORIGDSTADDR（TCP 用本地地址、UDP 用 cmsg）。规则由 `plan_rules` 生成 iptables/nft 命令（外部安装，不自动改防火墙）。边界：TPROXY 需内核 xt_TPROXY 模块；REDIRECT UDP 在部分 nftables 内核下目标恢复不可用，显式报错不静默降级 |
| DNS 接管 CLI | 自研 | `anovex takeover --simulate/--rollback` | TESTED（simulate 实跑输出 iptables 规则） |
| nftables/iptables DNS 接管 | 自研 | IMPLEMENTED（事务式：preflight→备份→应用→验证→提交/回滚，nft+iptables 规则生成，模拟模式） | TESTED（5 项，非 root 环境验证回滚与权限路径） |
| REST API（status/dns resolve/purge/audit） | anovex-api | anovex-api | IMPLEMENTED | TESTED（1 项集成） |
| Clash 兼容 API + 内置 WebUI | adapter/clashapi + luci-app-anovex webui | anovex-api/clash + anovex-common/connection | IMPLEMENTED | TESTED（5 项 e2e：REST/鉴权/selector/连接追踪强关/WS + 系统端点真语义 + 浏览器实测） | 核心监控/控制真实数据；系统端点已赋真语义：POST /auth/refresh 轮换 secret 使旧 token 失效、/configs/backup 导出真配置、/mixin 覆盖合并入 backup、/core 报告唯一 anovex 核心并校验切换、PATCH /config 真实改运行 mode、/profiles CRUD 配置快照、/acl 规则可强关匹配活连接；WS hello/auth/subscribe/traffic/status/proxies/connections；DNS 引擎观测视图「DNS 引擎」接线 /dns/upstreams（上游统计+热门域名排名）与 /dns/queries（查询日志，视图形状对齐） |
| 连接级观测（字节/生命周期/强关） | adapter/trafficcontrol | anovex-common/connection + route/TrackedUdpSession | IMPLEMENTED | TESTED（追踪真实 SOCKS 流量、字节计数、API 强关） | TrackedStream/TrackedUdpSession 统一接入 open_tcp/open_udp_session |
| v2ray StatsService gRPC API | experimental/v2ray_api | anovex-api/v2ray + anovex-common/stats_registry | IMPLEMENTED | TESTED（gRPC client e2e：GetStats/QueryStats/ListStats/reset + 真实流量喂数） | 标准 StatsService（GetStats/QueryStats/ListStats），手写 protobuf over h2（无 tonic/prost/protoc）；按 inbound/outbound tag 累计 `>>>traffic>>>uplink/downlink`；reset/regex 语义 |
| 出站 detour | outbounds[].detour | anovex-runtime/detour.rs + build.rs + anovex-option/validate.rs | IMPLEMENTED | TESTED（SOCKS 出站经 bridge 到本地上游 SOCKS 的真实回环 e2e；允许/拒绝/嵌套/QUIC 校验用例） | 本地 TCP bridge，支持 Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH 的 TCP；UDP 仅 VLESS/Trojan/VMess（UoT/XUDP）可用；单跳；组、QUIC 与 UDP-原生协议显式拒绝 |
| CLI | cmd/ | IMPLEMENTED（run/check/convert/import/probe/takeover） |

## 2026-12-05 审计后的诚实边界（新增/变更）

- `http` / `mixed` 入站的 `tls` 字段被校验接受但数据面没有 TLS acceptor，已改为校验期显式 `Unsupported`；`http` 出站 `tls/path/headers` 同样改为拒绝。
- 出站 `detour` 已实现为本地 TCP bridge：协议拨号器连 `127.0.0.1` 桥，桥用 detour 出站连真实服务器，再由协议完成 TLS/WS/上层握手。支持 Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH 的 TCP；其中 UDP 仅 VLESS/Trojan/VMess（UoT/XUDP 封装在 TCP 流内）可用，Socks/HTTP/Naive/AnyTLS/ShadowTLS/SSH 经 detour 时无 UDP（Socks 出站自身的 UDP ASSOCIATE 走直连，不经 detour）；Shadowsocks/Hysteria2/TUIC/WireGuard/WARP/REALITY/组及 QUIC 传输在校验期显式拒绝；仅单跳，嵌套 detour 拒绝。
- 独立 `type = "reality"` 出站已拒绝；`vless.tls.reality` 的 TLS1.3 记录层 AAD/transcript 已修正，但仍无真实 Xray 服务端互通 e2e，uTLS 指纹为近似。
- WireGuard/WARP 握手与注册为真实实现，但数据面是私有应用字节流隧道，不封装 IP，不能与 wg-quick / Cloudflare 边缘互通（TD-022）。
- 出站 TLS 的 `certificate/certificate_path/client_certificate*/client_key*/min_version/max_version` 未接入协议栈，已改为显式拒绝（REALITY 强制 1.3 时版本字段除外）。
- DNS 上游 `bind_interface/inet4_bind_address/inet6_bind_address/interface/headers`、全局 `independent_cache`、`log.output`、`experimental.clash_api.external_ui` 均显式拒绝。
- `[testing]` 的 `enabled/interval/test_url` 作为 urltest 默认值消费；`test_*`/`degraded_rtt_ms`/`unhealthy_loss_ratio` 无实现，已在校验期显式拒绝（TD-028 已关闭）。
- 配置热加载没有组件级重建：任何真实变更都要求重启，ReloadConfig 不再对“软应用”报告成功。
