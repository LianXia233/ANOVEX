# Changelog

## [0.1.0] - 2026-12-02（开发中，未发布）
### Added
- DNS detour（`dns.servers[].detour`）：TCP/DoT DNS 查询经指定出站代理中转。anovex-common 新增 `StreamConnector`/`BoxedStream` 抽象（`DirectDialer` 与 anovex-route `OutboundConnector` 实现），DNS `StreamTransport` 走 connector，build 顺序调整为出站先于 DNS；registry 查找 + detour 校验；真 TCP DNS 上游经 direct 出站 e2e，未知出站/udp detour 拒绝。udp/quic/h3/https detour 仍显式拒绝（需 UOT/proxied HTTP）。
- DNS 组级 strategy：`[[dns.groups]].strategy` 支持 prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only；prefer_* 对成员响应答案按地址族排序，*_only 过滤异族地址记录并在无匹配时回退其它组成员；未指定时回退全局 `dns.strategy`。真实 UDP 双栈上游 e2e 验证。
- `experimental.cache_file` 缓存持久化：统一版本化 JSON 容器（DNS 响应缓存 + FakeIP 分配表），`cache_id` 校验（不符即丢弃，防止陈旧缓存跨配置复活）、原子落盘（临时文件 + rename）、后台定时 flush（默认 300s，可配 `flush_interval`）与优雅关闭时最终 flush。`DnsCache::snapshot/restore` 按剩余 TTL 序列化并做 TTL 钳制；FakeIP 支持从统一容器恢复。真实 runtime 重启恢复与 cache_id 失效 e2e 验证。
- v2ray StatsService gRPC API（`experimental.v2ray_api`）：标准 `v2ray.core.app.stats.command.StatsService` 的 GetStats/QueryStats/ListStats，手写 protobuf over h2（无 tonic/prost/protoc 依赖）；`anovex-common::StatsRegistry` 按 inbound/outbound tag 累计 `>>>traffic>>>uplink/downlink`，数据面经 ConnectionTracker 自动喂数；reset/regex 语义；配置期预置 tag 计数器；真实 gRPC client e2e 验证实时流量统计。
- TUIC v5 `udp_relay_mode=quic`（UoT）：UDP 包走 client-initiated 单向流（每包一条），server 回复走 server-initiated 单向流，线格式与 native datagram 一致；按 ASSOC_ID 分流 + 分片重组复用；Dissociate 走单向流；真实 UoT server UDP e2e 验证。仍显式拒绝 `udp_over_stream`/`zero_rtt_handshake`。
- ShadowTLS v3 出站：`type = "shadowtls"`。手写 TLS 1.3 ClientHello（session_id 尾部 4B 为 HMAC-SHA1 认证标签）、ServerHello server_random 提取与 TLS1.3 检测（strict_mode）、SHA256 KDF + XOR 混淆、双向 HMAC-SHA1 链记录层（replay-resistant）；`ShadowTlsStream` 同步 poll 状态机 + `ShadowTlsOutbound`（Dialer→decoy→boxed OutboundStream）；parse/validate（仅 v3、非空密码、TLS/detour 校验）/build 装配；5 项单测 + 真实 ShadowTLS v3 server e2e（SOCKS→shadowtls→server 明文回环）。
- Clash 兼容 API + 内置 FlClash WebUI：`experimental.clash_api.external_controller` 启用；`/flclash/api/*` 提供 status/version/memory/proxies/connections(DELETE 强关)/rules/config/proxy/providers/logs/tasks/dns(resolve/flush/queries/config)/proxies(select/delay) 与 `/ws` 订阅协议（带内认证 + hello/subscribe/snapshot）；`X-FlClash-Secret` 鉴权；未实现端点显式 501。连接级观测：`anovex-common::connection` 追踪器经 `TrackedStream`/`TrackedUdpSession` 接入所有入站数据面，记录上下行字节/生命周期/强制关闭。WebUI 静态资源（搬运自 LianXia233/luci-app-flclash）通过 `include_dir` 编译进二进制，`/flclash/` 提供。`Outbound` trait 新增 `group_info`/`select_member` 供代理组控制。浏览器实测 WebUI 首页正常渲染真实状态/内存/连接数据。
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
