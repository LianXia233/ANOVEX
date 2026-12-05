# 📌 Current Phase

> 记录当前工程所处阶段、已完成能力、真实限制与下一步计划。

---

## 🎯 阶段概览

| 维度 | 内容 |
| :--- | :--- |
| **当前阶段** | 核心协议全特性、WebUI 托管与运行时链路修复已完成；已对照 sing-box 上游补齐 SOCKS5 出站 UDP ASSOCIATE、ShadowTLS v3 入站与 decoy `hmacIgnore`、AnyTLS padding scheme 与客户端会话复用；剩余零散 `PLANNED` 项按需推进 |
| **阶段目标** | 保持全工作区零警告与真实 E2E 覆盖，逐步补齐剩余入站协议（ssh）、路由匹配数据源与 AnyTLS 会话复用 |
| **当前阻塞/限制** | Linux 特权能力（内核 TUN / Redirect / TProxy / 系统 DNS 接管）需 `CAP_NET_ADMIN` / `root`；`quic` / `h3` DNS detour 经出站 UDP 会话，不经 TCP 出站隧道；Geo 规则需外部 `.dat` 路径，缺失时告警并落入 `final` |
| **验收标准** | `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings` 及全套 E2E / 单元测试全部通过 |

---

## ✅ 已完成的核心能力

- **跨平台构建与配置转换**
  - Windows / Linux 双平台编译与 CI 验证（`windows-portability`、`cross-compile`）；Android (`aarch64-linux-android`) 交叉编译验证
  - Mihomo/Clash YAML → TOML 转换与 CLI `convert` / `import`（支持本地文件、订阅 URL 与 base64 分享链接，解析 `Subscription-Userinfo`，支持 `rule-providers` + `RULE-SET` 与 `AND`/`OR`/`NOT` 逻辑规则）
  - 配置诚实边界校验 `reject_ignored_fields`（未接线字段显式拒绝；TUN `auto_route` / `route_table` / `route_mark` / `route_rule_priority` 已实现并接受，TUN `sniff` 仍拒绝）
- **全协议与扩展特性**
  - **入站**：`socks` / `http` / `mixed` / `direct` / `tun`（双栈 IPv4/IPv6 TCP+UDP）/ `shadowsocks`（含 SS-2022 + 0-RTT）/ `trojan` / `vless`（含 `xtls-rprx-vision` + XUDP + REALITY）/ `vmess` / `naive` / `anytls` / `shadowtls` v3（含 `wildcard_sni` + `handshake`/`detour`）/ `hysteria2` / `tuic` v5
  - **出站**：`direct` / `block` / `socks`（TCP + UDP ASSOCIATE）/ `http` / `shadowsocks`（含 `2022-blake3-*` + SIP003 `v2ray-plugin`/`obfs-local`）/ `trojan` / `vless`（含 `xtls-rprx-vision` + XUDP + `vless.tls.reality` 兼容实现 + `tls.utls`）/ `vmess`（含 `chacha20-poly1305` / `none` / `zero`）/ `naive` / `anytls`（多 stream 共享 TLS 会话 + 空闲池，padding scheme 完整）/ `hysteria2`（含端口跳跃 `server_ports` / `hop_interval`）/ `tuic` v5（含 `0-RTT` + `udp_over_stream`）/ `shadowtls` v3 / `ssh` / `tor` / `wireguard`（握手标准，数据面不封装 IP）；出站 `detour` 经本地 TCP bridge 支持 TCP 承载协议
  - **传输层**：`tcp` / `ws` / `httpupgrade` / `http` / `grpc` / `http2` / `quic`
  - **运行时链路修复**：VMess 请求头/KDF/分块长度对齐 V2Fly 与 sing-vmess；TUN 非阻塞读、逐帧写、TCP MSS/UDP MTU 上界与进程内 rtnetlink 策略路由自愈；代理组 UDP session 委托；Geo 规则缺库告警 + 内核多源自动下载与 24h 刷新
- **DNS、路由与代理组**
  - 全链路 DNS 引擎（UDP / TCP / DoT / DoH / DoQ / DoH3，Real-IP DNS 且 fake-IP 已退役；6 种传输 detour；节点域名专用解析器按 profile 隔离、禁 detour、配置/订阅独占，未下发时默认直连 DoH 回退且可关闭，严格拨号不回退系统解析器）
  - 路由规则、SRS/Geo 数据、Geo 缺库告警与内核自动下载/周期刷新、`SelectorGroup` / `LoadBalanceGroup` / `UrlTestGroup`（真实隧道 HTTP 测速）与 UDP session 委托
- **Runtime、API 与内置 WebUI**
  - 内置 WebUI（默认监听 `127.0.0.1:9090` `/anovex/`），支持配置热重载、订阅导入/更新、节点切换与测速、`allowInsecure` 开关及真实 DNS/TUN/Mode 状态展示
  - REST / Clash / v2ray API 与优雅退出、Recovery 自愈

---

## ⏳ 尚待完成（PLANNED）

1. **入站 `ssh`**：基于 `russh` server 实现 `direct-tcpip` / session 转发（上游 sing-box 亦无 ssh 入站，属自研项）
2. **接口 / 网络类型匹配数据源**：路由规则中的物理接口名与网络类型（Wi-Fi / Cellular）匹配
3. **WireGuard/WARP IP 封装数据面**（TD-022）：smoltcp 封装或永久保持自有对端定位
4. **Naive padding** 与 **AnyTLS 每流独立缓冲**（TD-029 剩余 / TD-033）

## 2026-12-06 审计收口

- 已完成：全量代码/协议审查、P0 修复批次、未实现能力显式拒绝、文档矩阵同步、本地门禁全绿、aarch64 实机端到端验证与清理。
- 本轮补齐（2026-12-06 对照 sing-box）：SOCKS5 出站 UDP ASSOCIATE（TD-011 关闭）、ShadowTLS v3 入站 + decoy `hmacIgnore`（PROTO-011/TD-014/TD-023 关闭）、AnyTLS padding scheme + 客户端会话复用（TD-029 仅余 Naive padding）。
- 剩余 PLANNED / 部分实现：入站 `ssh`；接口/网络类型匹配数据源；WireGuard/WARP IP 封装数据面（TD-022）；Naive padding（TD-029 剩余）；AnyTLS 每流独立缓冲（TD-033）；ShadowTLS 与真实 sing-box 客户端互通实测。TUN IPv6 平台接线代码与 MemoryTunDevice e2e 已有，但未做 aarch64 实机 IPv6 复测。
