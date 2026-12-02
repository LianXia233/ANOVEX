# Blockers

- BLK-001 ~~DNS over QUIC / DoH3~~ 全部解决：DoQ 基于 quinn 0.11 实现；DoH3 基于 h3 0.0.8 + h3-quinn 0.0.10 + quinn 0.11 实现（ALPN h3，HTTP/3 POST），两者均 e2e 验证。
- BLK-002 DNS 接管需要 root 与 nftables/iptables；云主机容器内无 NET_ADMIN，只能在受限环境验证规则生成与回滚逻辑（干跑测试）。
- BLK-003 TUN 需要 /dev/net/tun 与 CAP_NET_ADMIN；云主机不可用，平台层先实现“能力探测 + 明确报错 + 干跑”，真实数据面留待有权限环境。
- BLK-004 ~~REALITY/uTLS~~ 已解决：utls.rs 手写 TLS1.3 ClientHello 三指纹（Chrome/Firefox/Safari）+ reality.rs 握手认证与密钥调度，10 单测 + runtime 装配 e2e；与 Xray 原生 AES-GCM 封口不完全互通（诚实限制）。
- BLK-005 真内核 TUN 数据面：LinuxTunDevice 已实现（/dev/net/tun + TUNSETIFF），但沙箱无 CAP_NET_ADMIN 无法真实打开设备；数据面以 MemoryTunDevice 完成真 IPv4/TCP 握手与桥接 e2e，特权环境可用真设备。
- BLK-006 WireGuard 标准互通：wireguard.rs 用 SHA-256 派生而非标准 BLAKE2s，noise 协议自洽可 e2e，但与原生 WireGuard 服务端不互通（如需互通需替换为 BLAKE2s KDF）。
