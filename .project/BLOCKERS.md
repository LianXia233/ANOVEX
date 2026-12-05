# 🚧 Blockers & Environment Constraints

> 记录影响功能验证或运行时的环境阻塞项与已解决的历史阻塞。

---

## 📋 阻塞状态总览

| ID | 领域 | 当前状态 | 说明与边界 |
| :--- | :--- | :---: | :--- |
| `BLK-001` | DNS over QUIC / DoH3 | ✅ 已解决 | DoQ 基于 `quinn 0.11` 实现；DoH3 基于 `h3 0.0.8` + `h3-quinn 0.0.10` + `quinn 0.11`（ALPN `h3`，HTTP/3 POST），均已 E2E 验证 |
| `BLK-002` | Linux DNS 系统接管 | ⚠️ 环境受限 | 需要 `root` 与 `nftables`/`iptables`；无 `NET_ADMIN` 的容器/沙箱仅能验证规则生成与回滚干跑逻辑 |
| `BLK-003` | 内核 TUN / Redirect / TProxy | ⚠️ 环境受限 | 需要 `/dev/net/tun` 与 `CAP_NET_ADMIN`；非特权环境通过能力探测明确报错并支持干跑，真实内核数据面需在特权环境运行 |
| `BLK-004` | VLESS REALITY / uTLS | ⚠️ 部分实现 | 已实现 `tls.utls`（Chrome/Firefox/Safari 近似指纹）及 `vless.tls.reality`（X25519 + HKDF + Ed25519 伪造证书 + HMAC-SHA512 校验）；认证 tag 为自定义 HMAC 扩展（仅 SHA-256 套件），尚无真实 Xray 服务端互通 e2e，独立 `type = "reality"` 校验期拒绝 |
| `BLK-005` | 真内核 TUN 数据面测试 | ⚠️ 环境受限 | `LinuxTunDevice`（`/dev/net/tun` + `TUNSETIFF`）已实现并在特权路由环境完成端到端验证；沙箱无 `CAP_NET_ADMIN` 无法打开真设备，CI/本地通过 `MemoryTunDevice` 完成 IPv4/IPv6 TCP + UDP 真实 E2E 验证，非 Linux 显式返回 `Unsupported` |
| `BLK-006` | WireGuard 标准互通 | ⚠️ 部分实现 | 握手/加密报文采用标准 BLAKE2s-256 / HMAC-BLAKE2s KDF、148B/92B 报文、MAC1 与 cookie reply 消费，独立参考实现字节级握手向量匹配；但数据面把应用字节流直接作为 transport payload，**不封装 IP，不能与 wg-quick / Cloudflare WARP 边缘互通**（TD-022） |
| `BLK-007` | Geo 分流数据库 | ✅ 已解决 | 内核在缺库时按 `download_url` / `download_urls` → 内置加速镜像/CDN 与上游 releases 直连下载并校验落盘，默认 24h 刷新；全部源失败才告警并落入 `final` |
