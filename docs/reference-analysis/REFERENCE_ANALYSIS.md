# Reference Analysis（sing-box）

- 仓库：SagerNet/sing-box，GPL-3.0，Copyright (C) 2022 nekohasekai
- 规模：1235 个 Go 文件，约 201708 行；go.mod go 1.26.11
- 顶层目录：adapter / clients / cmd / common / constant / daemon / dns / experimental / include / log / option / protocol / route / schema / service / transport / test
- 注册表：`include/registry.go` 注册 inbound / outbound / dns transport / service / certificate
- 关键常量：`constant/proxy.go`（type 常量）、`constant/rule.go`（规则与动作）
- 规则字段：`option/rule.go`、`option/rule_dns.go`（已全量纳入 anovex-option::rule::Rule）
- DNS 选项：`option/dns.go`（servers/rules/final/strategy/cache/independent_cache/fakeip；anovex 中 fakeip 仅兼容识别，运行时已退役）
- 路由：`option/route.go`（rules/rule_set/final/auto_detect_interface/strict_route）
- QUIC：`include/quic.go`（hysteria/tuic/hysteria2 等注册）
- DNS 传输样例：`dns/transport/udp.go`

## 与我们实现的映射

| sing-box | anovex |
|---|---|
| option/* + common/json | anovex-option（TOML 替代 JSON 作为主格式；未接线字段显式拒绝） |
| route/rule + common/domain/ip | anovex-match（规则编译、SRS/Geo 数据、进程/用户匹配已实现） |
| dns/* | anovex-dns（自研报文/缓存/多传输/Real-IP DNS，fake-IP 已退役） |
| protocol/* | anovex-protocol（主流协议与传输已实现；入站 `shadowtls`/`ssh` 仍为 PLANNED） |
| route/* | anovex-route（selector/urltest/fallback/loadbalance、UDP session 委托已实现） |
| test/* | anovex-probe（探针、延迟/丢包/吞吐与聚合统计已实现） |
| daemon/* + platform | anovex-runtime + anovex-platform（TUN userspace 栈、策略路由自编程、透明入站规则规划） |
| experimental/* | anovex-api + anovex-recovery（Clash API、WebUI、配置热重载与恢复动作） |

## 下一步深入项

- `protocol/vmess`、`protocol/vless`、`transport/reality` 的互通回归：以 V2Fly / sing-vmess / Xray 参考服务做握手与分块级对拍；VMess 请求头/KDF/分块长度已按标准修正。
- `route/rule/action` 与 `dns/router` 的优先级/回退语义：重点核对 Geo 缺库告警、Real-IP DNS 与入站 sniff 的组合行为。
- `daemon` 的平台 DNS 接管与 TUN 路由方式：Linux 用 nftables/iptables 的具体规则链，以及 `fwmark` 策略路由与外部脚本接管的边界。
- DNS detour 的 QUIC/HTTP3 路径：与 sing-box 的 UDP 出站语义做行为对照；当前经 `quinn::AsyncUdpSocket` 适配，不经 TCP 出站隧道。
