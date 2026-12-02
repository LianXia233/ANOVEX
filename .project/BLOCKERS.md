# Blockers

- BLK-001 ~~DNS over QUIC / DoH3~~ 全部解决：DoQ 基于 quinn 0.11 实现；DoH3 基于 h3 0.0.8 + h3-quinn 0.0.10 + quinn 0.11 实现（ALPN h3，HTTP/3 POST），两者均 e2e 验证。
- BLK-002 DNS 接管需要 root 与 nftables/iptables；云主机容器内无 NET_ADMIN，只能在受限环境验证规则生成与回滚逻辑（干跑测试）。
- BLK-003 TUN 需要 /dev/net/tun 与 CAP_NET_ADMIN；云主机不可用，平台层先实现“能力探测 + 明确报错 + 干跑”，真实数据面留待有权限环境。
- BLK-004 REALITY/uTLS：需要自研 TLS 指纹与 REALITY 握手，工程量在协议阶段评估；当前校验层报 Unsupported。
