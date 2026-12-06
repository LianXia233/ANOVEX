# Protocol Matrix

参考来源：`/tmp/sing-box-ref/include/registry.go`、`constant/proxy.go`（注册表与 type 常量）。

| 类别 | 协议 | 配置类型化 | 数据面 | 状态 |
|---|---|---|---|---|
| 入站 | socks / http / mixed | 是 | TCP；SOCKS/mixed 支持 UDP associate，HTTP 不支持 UDP | IMPLEMENTED / TESTED |
| 入站 | shadowsocks | 是 | 经典 AEAD（`aes-128/256-gcm`、`chacha20-ietf-poly1305`）TCP + UDP（支持 0-RTT 首包粘包保留） | IMPLEMENTED / TESTED |
| 入站 | trojan | 是 | TLS + SHA-224 口令，CONNECT | IMPLEMENTED / TESTED |
| 入站 | vless | 是 | TLS + UUID，CONNECT | IMPLEMENTED / TESTED |
| 入站 | vmess | 是 | AEAD 认证 + `aes-128-gcm` / `chacha20-poly1305` / `none` / `zero` 标准分块（ATYP `1/2/3`、嵌套 HMAC KDF、chunk 长度含 tag、响应头惰性读取），TCP + UDP | IMPLEMENTED / TESTED（sing-vmess 官方服务端对拍） |
| 入站 | hysteria2 | 是 | QUIC + HTTP/3 认证（status 233）+ TCP `0x401` + UDP datagram（分片重组 + 连接内 session 分发） | IMPLEMENTED / TESTED（TCP/UDP/鉴权拒绝 e2e；aarch64 实机并发 UDP） |
| 入站 | tuic | 是 | QUIC v5 + TLS exporter 认证 + TCP bi stream + UDP native/UoT（连接内 assoc 分发 + 分片） | IMPLEMENTED / TESTED（TCP/native UDP/UoT UDP/鉴权拒绝 e2e；aarch64 实机并发 UDP） |
| 入站 | hysteria | — | — | NOT_SUPPORTED（hysteria v1 已被上游移除） |
| 入站 | naive | 是 | HTTP/2 CONNECT over TLS + Basic auth + **naive padding**：强制 `Padding` 头（缺失 400、认证失败 407）、响应回显新头、双向前 8 次写分帧 `[len:u16][pad:u8][data][0…]` | IMPLEMENTED / TESTED（padding 单测 4 项 + 拒绝 400/407 e2e） |
| 入站 | anytls | 是 | TLS + SHA-256 口令 + 多路复用流会话 | IMPLEMENTED / TESTED |
| 入站 | shadowtls v3 | 是 | TLS1.3 服务端（手写 ClientHello 解析 + SNI 提取）：session_id 尾 4B HMAC-SHA1 认证；未认证流量按 decoy 透传到 `handshake`/`detour`（`hmacIgnore` 链重打标签 + XOR 还原）；认证后记录层 HMAC 链（`S`/`C`）+ XOR；`wildcard_sni` off/authed/all | IMPLEMENTED / TESTED（7 单测 + 全链路 relay e2e + 错密码拒绝 + 配置校验拒绝） |
| 入站 | ssh | 否 | 无 | PLANNED（ssh 仅出站实现；上游 sing-box 亦无 ssh 入站，属自研项） |
| 入站 | direct | 是 | 固定目标转发 | IMPLEMENTED |
| 入站 | tun | 是（配置） | tun2socks userspace 栈：IPv4/IPv6 TCP 终止 + UDP OutboundUdp session；LinuxTunDevice/MemoryTunDevice；非阻塞读、逐帧写、按 MTU 推导 TCP MSS 与 UDP 载荷上限（默认 1500 → IPv4 MSS 1460 / IPv6 1440）、进程内 rtnetlink `fwmark` 策略路由（`auto_route` 默认开启） | IMPLEMENTED / TESTED（MemoryTunDevice IPv4/IPv6 TCP 握手 + UDP 往返 e2e；aarch64 实机 IPv4 真内核 TCP/UDP；IPv6 平台地址/路由已有代码与单测，未实机复测；真内核 TUN 需 CAP_NET_ADMIN，非 Linux 显式 Unsupported） |
| 入站 | redirect / tproxy | 是（配置） | 透明代理监听：REDIRECT 用 SO_ORIGINAL_DST 恢复 TCP 目标，TPROXY 用 IP_TRANSPARENT + IP_RECVORIGDSTADDR；转发到 router 后与所有出站一致 | IMPLEMENTED / TESTED（redirect TCP 真 iptables REDIRECT 端到端验证；tproxy IP_TRANSPARENT 绑定验证；netfilter 规则由 `anovex_platform::transparent::plan_rules` 生成且单测覆盖。边界：TPROXY 需内核 xt_TPROXY 模块，REDIRECT UDP 在部分内核/nftables 组合下目标恢复不可用） |
| 出站 | direct / block | 是 | TCP/UDP、拒绝 | IMPLEMENTED / TESTED |
| 出站 | socks / http | 是 | SOCKS5 / HTTP CONNECT 客户端（TCP）+ **SOCKS5 UDP ASSOCIATE**（`connect_udp_session()`，独立 UDP socket + 复用控制连接，FRAG≠0/畸形包丢弃）；HTTP 出站无 UDP | IMPLEMENTED / TESTED（TCP 链路；UDP 编解码单测 + 双 runtime e2e，含关联内多目标与不可达目标不摧毁关联） |
| 出站 | shadowsocks | 是 | 经典 AEAD + **Shadowsocks-2022**（`2022-blake3-*`）TCP/UDP + **SIP003**（`v2ray-plugin` / `obfs-local`） | IMPLEMENTED / TESTED |
| 出站 | trojan | 是 | TLS + 口令头 + UoT + 多传输层 | IMPLEMENTED / TESTED |
| 出站 | vless | 是 | TLS + UUID 头 + **`xtls-rprx-vision`** + **XUDP（`CMD_MUX`）** + **`tls.reality`（Xray 兼容实现，未实机互通）+ `tls.utls`** | IMPLEMENTED / TESTED |
| 出站 | vmess | 是 | AEAD + `aes-128-gcm` / `chacha20-poly1305` / `none` / `zero`，`alter_id=0`；wire format 对齐 V2Fly/sing-vmess | IMPLEMENTED / TESTED（200000 字节多 chunk 双向回显对拍） |
| 出站 | selector / urltest / fallback / loadbalance | 是 | 手动 / 穿透隧道 HTTP 测速 / 轮询；三类可选组委托成员 `connect_udp_session()` | IMPLEMENTED / TESTED（fallback 仅手动） |
| 出站 | naive | 是 | HTTP/2 CONNECT over TLS + **naive padding**（每连接 `Padding` 头 30–61 字符，前 8 次写 padding 分帧，>65535 自动切块；接收侧按任意 chunk 边界解帧） | IMPLEMENTED / TESTED（padding 单测 + 端到端隧道 e2e） |
| 出站 | anytls | 是 | TLS + 会话帧；`SessionPool` 单会话多 stream（空闲 30s 过期、上限 8、失效重连一次）；每流 512 KiB / 会话 8 MiB 预算、512 流上限，卡死流单独失败 | IMPLEMENTED / TESTED（复用 3 项 e2e + 卡死隔离 e2e：64 MiB 洪水不阻塞同会话其他流） |
| 出站 | hysteria2 | 是 | QUIC + HTTP/3 认证（status 233）+ TCP `0x401` / UDP datagram（分片 + 连接级 demux）+ **Salamander obfs** + **端口跳跃（`server_ports` / `hop_interval`）** | IMPLEMENTED / TESTED（含 obfs 参考向量；aarch64 实机 TCP/UDP） |
| 出站 | tuic | 是 | QUIC v5 + TLS exporter 认证 + TCP bi stream + UDP native / UoT（`udp_relay_mode=quic` / `udp_over_stream`）+ 连接级 assoc demux + 分片 + **`zero_rtt_handshake`** | IMPLEMENTED / TESTED（aarch64 实机 TCP/native/UoT UDP） |
| 出站 | shadowtls | 是 | v3：TLS1.3 ClientHello session_id HMAC + server_random KDF/XOR + HMAC-SHA1 链记录层（仅 v3 出站） | 有限实现：ClientHello 严格可解析；出站 `detour` 已通过本地 TCP bridge 打通，可作 VLESS/Trojan 内层链的传输；decoy `hmacIgnore` 链**未实现**，不能伪装成真实目标站点，生产需自建服务端链路 |
| 出站 | ssh | 是 | russh direct-tcpip channel 复用（password/private-key 认证、host key 固定、client_version），UDP 不支持 | IMPLEMENTED / TESTED（真 SSH server e2e） |
| 出站 | wireguard (endpoint) / warp / tor | 是 | wireguard: 标准 BLAKE2s/MAC1/MAC2/cookie 握手（responder 侧 `cookie_reply` 已实现并有往返测试）+ ChaCha20-Poly1305 **私有单流载荷隧道（非 IP 封装，不与 wg-quick/Cloudflare 边缘互通）**；warp: Cloudflare 设备注册/密钥轮换 + 复用上述数据面；tor: SOCKS5→Tor SocksPort + .onion 透传 | 握手/注册真实实现；数据面为私有语义，**禁止按标准 WireGuard 预期使用**（详见 DEBT TD-022）；tor TCP 实机可用，UDP 显式拒绝 |
| 传输 | tcp / tls / ws / httpupgrade / http(HTTP1.1) / grpc | 配置类型 | VLESS/Trojan | IMPLEMENTED / TESTED（各自 e2e） |
| 传输 | http2 | 配置类型 | HTTP/2 CONNECT 原始字节隧道（trojan/vless） | IMPLEMENTED / TESTED |
| 传输 | quic (v2rayquic) | 配置类型 | 纯 QUIC 双向流（UDP endpoint + TLS1.3 默认 ALPN h3，连接复用；trojan/vless 入出站） | IMPLEMENTED / TESTED（真 QUIC server + VLESS/Trojan over QUIC e2e） |
| 传输 | reality / utls | 是 | `chrome` / `firefox` / `safari` ClientHello 构造 + TLS 1.3；`vless.tls.reality` 支持 Xray 临时证书 HMAC 验证 | 部分实现：TLS1.3 记录层 AAD/transcript 已修正、uTLS `compress_certificate` 已修正；独立 `type = "reality"` 已在校验期显式拒绝；尚无与 Xray 真实服务端的互通 e2e，指纹为近似而非抓包固化 |
| 已移除（参考项目不再支持） | shadowsocksr、dns outbound | — | — | NOT_SUPPORTED（对齐参考） |

说明：sing-box 已移除 shadowsocksr / dns outbound，本项目的转换工具会对其给出明确错误或警告，不静默丢弃。WireGuard 出站仍受支持，采用标准 BLAKE2s/MAC1/cookie 线格式（见上表）。出站 `detour` 为本地 TCP bridge：Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH 的 TCP 可用；其中 UDP 仅 VLESS/Trojan/VMess 经 TCP 隧道可用。
