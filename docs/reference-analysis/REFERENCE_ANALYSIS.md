# Reference Analysis（sing-box）

- 仓库：SagerNet/sing-box，GPL-3.0，Copyright (C) 2022 nekohasekai
- 规模：1235 个 Go 文件，约 201708 行；go.mod go 1.26.11
- 顶层目录：adapter / clients / cmd / common / constant / daemon / dns / experimental / include / log / option / protocol / route / schema / service / transport / test
- 注册表：`include/registry.go` 注册 inbound / outbound / dns transport / service / certificate
- 关键常量：`constant/proxy.go`（type 常量）、`constant/rule.go`（规则与动作）
- 规则字段：`option/rule.go`、`option/rule_dns.go`（已全量纳入 anovex-option::rule::Rule）
- DNS 选项：`option/dns.go`（servers/rules/final/strategy/cache/independent_cache/fakeip）
- 路由：`option/route.go`（rules/rule_set/final/auto_detect_interface/strict_route）
- QUIC：`include/quic.go`（hysteria/tuic/hysteria2 等注册）
- DNS 传输样例：`dns/transport/udp.go`

## 与我们实现的映射

| sing-box | anovex |
|---|---|
| option/* + common/json | anovex-option（TOML 替代 JSON 作为主格式） |
| route/rule + common/domain/ip | anovex-match |
| dns/* | anovex-dns |
| protocol/* | anovex-protocol（待实现） |
| route/* | anovex-route（待实现） |
| test/* | anovex-probe（待实现） |
| daemon/* + platform | anovex-runtime + anovex-platform |
| experimental/* | anovex-api + anovex-recovery |

## 下一步深入项

- `protocol/vmess`、`protocol/vless`、`transport/reality` 的握手细节
- `route/rule/action` 与 `dns/router` 的优先级/回退语义
- `daemon` 的平台 DNS 接管方式（Linux 用 nftables 的具体规则链）
