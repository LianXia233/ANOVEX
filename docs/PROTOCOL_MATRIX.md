# Protocol Matrix

参考来源：`/tmp/sing-box-ref/include/registry.go`、`constant/proxy.go`（注册表与 type 常量）。

| 类别 | 协议 | 配置类型化 | 数据面 | 状态 |
|---|---|---|---|---|
| 入站 | socks / http / mixed | 是 | TCP + UDP associate | IMPLEMENTED / TESTED |
| 入站 | shadowsocks | 是 | 经典 AEAD（`aes-128/256-gcm`、`chacha20-ietf-poly1305`）TCP + UDP（支持 0-RTT 首包粘包保留） | IMPLEMENTED / TESTED |
| 入站 | trojan | 是 | TLS + SHA-224 口令，CONNECT | IMPLEMENTED / TESTED |
| 入站 | vless | 是 | TLS + UUID，CONNECT | IMPLEMENTED / TESTED |
| 入站 | vmess | 是 | AEAD 认证 + `aes-128-gcm` / `chacha20-poly1305` / `none` / `zero` 标准分块（ATYP `1/2/3`、嵌套 HMAC KDF、chunk 长度含 tag、响应头惰性读取），TCP + UDP | IMPLEMENTED / TESTED（sing-vmess 官方服务端对拍） |
| 入站 | hysteria2 | 是 | QUIC + HTTP/3 认证（status 233）+ TCP `0x401` + UDP datagram | IMPLEMENTED / TESTED（TCP/UDP/鉴权拒绝 e2e） |
| 入站 | tuic | 是 | QUIC v5 + TLS exporter 认证 + TCP bi stream + UDP native/UoT | IMPLEMENTED / TESTED（TCP/native UDP/UoT UDP/鉴权拒绝 e2e） |
| 入站 | hysteria | — | — | NOT_SUPPORTED（hysteria v1 已被上游移除） |
| 入站 | naive | 是 | HTTP/2 CONNECT over TLS + Basic auth | IMPLEMENTED / TESTED |
| 入站 | anytls | 是 | TLS + SHA-256 口令 + 多路复用流会话 | IMPLEMENTED / TESTED |
| 入站 | shadowtls / ssh | 否 | 无 | PLANNED（shadowtls v3 / ssh 仅出站已实现） |
| 入站 | direct | 是 | 固定目标转发 | IMPLEMENTED |
| 入站 | tun | 是（配置） | tun2socks userspace 栈：IPv4/IPv6 TCP 终止 + UDP OutboundUdp session；LinuxTunDevice/MemoryTunDevice；非阻塞读、逐帧写、TCP 1460 字节分段 / UDP 1472 上限、进程内 rtnetlink `fwmark` 策略路由（`auto_route` 默认开启） | IMPLEMENTED / TESTED（真 IPv4/IPv6 TCP 握手 + UDP 往返 e2e；真内核 TUN 需 CAP_NET_ADMIN，非 Linux 显式 Unsupported） |
| 入站 | redirect / tproxy | 是（配置） | 透明代理监听：REDIRECT 用 SO_ORIGINAL_DST 恢复 TCP 目标，TPROXY 用 IP_TRANSPARENT + IP_RECVORIGDSTADDR；转发到 router 后与所有出站一致 | IMPLEMENTED / TESTED（redirect TCP 真 iptables REDIRECT 端到端验证；tproxy IP_TRANSPARENT 绑定验证；netfilter 规则由 `anovex_platform::transparent::plan_rules` 生成且单测覆盖。边界：TPROXY 需内核 xt_TPROXY 模块，REDIRECT UDP 在部分内核/nftables 组合下目标恢复不可用） |
| 出站 | direct / block | 是 | TCP/UDP、拒绝 | IMPLEMENTED / TESTED |
| 出站 | socks / http | 是 | SOCKS5 / CONNECT 客户端 | IMPLEMENTED / TESTED（socks 链路） |
| 出站 | shadowsocks | 是 | 经典 AEAD + **Shadowsocks-2022**（`2022-blake3-*`）TCP/UDP + **SIP003**（`v2ray-plugin` / `obfs-local`） | IMPLEMENTED / TESTED |
| 出站 | trojan | 是 | TLS + 口令头 + UoT + 多传输层 | IMPLEMENTED / TESTED |
| 出站 | vless | 是 | TLS + UUID 头 + **`xtls-rprx-vision`** + **XUDP（`CMD_MUX`）** + **`tls.reality`（Xray 互通）+ `tls.utls`** | IMPLEMENTED / TESTED |
| 出站 | vmess | 是 | AEAD + `aes-128-gcm` / `chacha20-poly1305` / `none` / `zero`，`alter_id=0`；wire format 对齐 V2Fly/sing-vmess | IMPLEMENTED / TESTED（200000 字节多 chunk 双向回显对拍） |
| 出站 | selector / urltest / fallback / loadbalance | 是 | 手动 / 穿透隧道 HTTP 测速 / 轮询；三类可选组委托成员 `connect_udp_session()` | IMPLEMENTED / TESTED（fallback 仅手动） |
| 出站 | naive | 是 | HTTP/2 CONNECT over TLS | IMPLEMENTED / TESTED |
| 出站 | anytls | 是 | TLS + 会话帧（单流/连接） | IMPLEMENTED / TESTED |
| 出站 | hysteria2 | 是 | QUIC + HTTP/3 认证（status 233）+ TCP `0x401` / UDP datagram + **端口跳跃（`server_ports` / `hop_interval`）** | IMPLEMENTED / TESTED |
| 出站 | tuic | 是 | QUIC v5 + TLS exporter 认证 + TCP bi stream + UDP native / UoT（`udp_relay_mode=quic` / `udp_over_stream`）+ **`zero_rtt_handshake`** | IMPLEMENTED / TESTED |
| 出站 | shadowtls | 是 | v3：TLS1.3 ClientHello session_id HMAC + server_random KDF/XOR + HMAC-SHA1 链记录层（仅 v3 出站） | IMPLEMENTED / TESTED |
| 出站 | ssh | 是 | russh direct-tcpip channel 复用（password/private-key 认证、host key 固定、client_version），UDP 不支持 | IMPLEMENTED / TESTED（真 SSH server e2e） |
| 出站 | wireguard (endpoint) / warp / tor | 是 | wireguard: 标准 BLAKE2s/MAC1/cookie + ChaCha20-Poly1305 单流隧道；warp: Cloudflare 设备注册/密钥轮换 + 复用 wireguard 数据面；tor: SOCKS5→Tor SocksPort + .onion 透传 | IMPLEMENTED / TESTED（wireguard 独立实现字节级握手向量 + mock peer e2e；warp 注册/账号/端点/配置单测 + WebUI API；tor mock SocksPort e2e；UDP 显式拒绝） |
| 传输 | tcp / tls / ws / httpupgrade / http(HTTP1.1) / grpc | 配置类型 | VLESS/Trojan | IMPLEMENTED / TESTED（各自 e2e） |
| 传输 | http2 | 配置类型 | HTTP/2 CONNECT 原始字节隧道（trojan/vless） | IMPLEMENTED / TESTED |
| 传输 | quic (v2rayquic) | 配置类型 | 纯 QUIC 双向流（UDP endpoint + TLS1.3 默认 ALPN h3，连接复用；trojan/vless 入出站） | IMPLEMENTED / TESTED（真 QUIC server + VLESS/Trojan over QUIC e2e） |
| 传输 | reality / utls | 是 | `chrome` / `firefox` / `safari` 指纹 + TLS 1.3；`vless.tls.reality` 支持 Xray 临时证书 HMAC 验证；独立 `type = "reality"` 保留兼容 | IMPLEMENTED / TESTED |
| 已移除（参考项目不再支持） | shadowsocksr、dns outbound | — | — | NOT_SUPPORTED（对齐参考） |

说明：sing-box 已移除 shadowsocksr / dns outbound，本项目的转换工具会对其给出明确错误或警告，不静默丢弃。WireGuard 出站仍受支持，采用标准 BLAKE2s/MAC1/cookie 线格式（见上表）。
