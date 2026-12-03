# 📌 Current Phase

> 记录当前工程所处阶段、已完成能力、真实限制与下一步计划。

---

## 🎯 阶段概览

| 维度 | 内容 |
| :--- | :--- |
| **当前阶段** | 核心协议全特性、WebUI 托管与文档对齐已完成；剩余零散 `PLANNED` 项按需推进 |
| **阶段目标** | 保持全工作区零警告与真实 E2E 覆盖，逐步补齐剩余入站协议与路由匹配数据源 |
| **当前阻塞/限制** | Linux 特权能力（内核 TUN / Redirect / TProxy / 系统 DNS 接管）需 `CAP_NET_ADMIN` / `root`；`quic`/`h3` DNS detour 不经 TCP 出站隧道（显式拒绝） |
| **验收标准** | `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings` 及全套 E2E / 单元测试全部通过 |

---

## ✅ 已完成的核心能力

- **跨平台构建与配置转换**
  - Windows / Linux 双平台编译与 CI 验证（`windows-portability`、`cross-compile`）；Android (`aarch64-linux-android`) 交叉编译验证
  - Mihomo/Clash YAML → TOML 转换与 CLI `convert` / `import`（支持本地文件、订阅 URL 与 base64 分享链接，解析 `Subscription-Userinfo`）
  - 配置诚实边界校验 `reject_ignored_fields`（显式拒绝未接线的 TUN `sniff` 等字段）
- **全协议与扩展特性**
  - **入站**：`socks` / `http` / `mixed` / `direct` / `tun`（双栈 IPv4/IPv6 TCP+UDP）/ `shadowsocks`（含 SS-2022 + 0-RTT）/ `trojan` / `vless`（含 `xtls-rprx-vision` + XUDP + REALITY）/ `vmess` / `naive` / `anytls` / `hysteria2` / `tuic` v5
  - **出站**：`direct` / `block` / `socks` / `http` / `shadowsocks`（含 `2022-blake3-*` + SIP003 `v2ray-plugin`/`obfs-local`）/ `trojan` / `vless`（含 `xtls-rprx-vision` + XUDP + Xray 原生兼容 `vless.tls.reality` + `tls.utls`）/ `vmess`（含 `chacha20-poly1305` / `none` / `zero`）/ `naive` / `anytls` / `hysteria2`（含端口跳跃 `server_ports` / `hop_interval`）/ `tuic` v5（含 `0-RTT` + `udp_over_stream`）/ `shadowtls` v3 / `ssh` / `tor` / `wireguard`
  - **传输层**：`tcp` / `ws` / `httpupgrade` / `http` / `grpc` / `http2` / `quic`
- **DNS、路由与代理组**
  - 全链路 DNS 引擎（UDP / TCP / DoT / DoH / DoQ / DoH3，支持 6 种传输 detour 与 `proxy_server_nameserver` 节点域名直连解析）
  - 路由规则、SRS/Geo 数据、`SelectorGroup` / `LoadBalanceGroup` / `UrlTestGroup`（真实隧道 HTTP 测速）
- **Runtime、API 与内置 WebUI**
  - 内置 WebUI（默认监听 `127.0.0.1:9090` `/anovex/`），支持配置热重载、订阅导入/更新、节点切换与测速、`allowInsecure` 开关及真实 DNS/TUN/Mode 状态展示
  - REST / Clash / v2ray API 与优雅退出、Recovery 自愈

---

## ⏳ 尚待完成（PLANNED）

1. **入站 `shadowtls` v3**：镜像出站 v3 状态机（`session_id` HMAC 认证 + KDF/XOR + HMAC 链记录层）与 E2E 验证
2. **入站 `ssh`**：基于 `russh` server 实现 `direct-tcpip` / session 转发
3. **接口 / 网络类型匹配数据源**：路由规则中的物理接口名与网络类型（Wi-Fi / Cellular）匹配
4. **Mihomo 转换扩展**：补齐 `rule-providers` 与逻辑规则（`AND` / `OR` / `NOT`）转换（当前显式输出 warning）
