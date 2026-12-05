# AtomDNS 参考分析（DNS 基准）

> **2026-12-04 对齐进度更新**：下表多数差距已关闭——多实例缓存（`[[dns.groups]]` 独立缓存）、缓存落盘/恢复（`experimental.cache_file`）、requery 预热（`[dns.prewarm]` 接线 runtime）、乐观窗口配置化（`[dns.optimistic] interval`）、审计/上游统计/热门域名排名接入 API 与内置 WebUI「DNS 引擎」视图、DoQ/DoH3、ECS、按客户端分流（DNS 规则 `source_ip_cidr` + 服务端填充 client IP，e2e）、组级 strategy、节点域名专用解析器与 DNS profile 隔离。DNS 固定 Real-IP，fake-IP 已退役，legacy 配置仅兼容识别并跳过告警。剩余：路由学习（TD-017）、DoT/TCP keep-alive 池（TD-017）、AdGuard/DDNS/重定向插件语义（按需逐项评估）。DoH 服务端 client IP 已补齐（TD-016/026 关闭）。

## 1. 基本信息

| 项目 | 值 |
| --- | --- |
| 仓库 | https://github.com/jasonxtt/atomdns |
| 本地只读副本 | `/tmp/atomdns-ref`（浅克隆，仅作分析，不参与编译） |
| 许可证 | GNU GPL-3.0 |
| 定位 | MosDNS 的纯 Rust 重写：家庭网络 / 旁路网关 DNS 分流器，带 WebUI |
| 代码规模 | Rust 源文件 206 个；另有 19 个 Go 遗留文件 |
| 配置 | YAML（MosDNS `sequence` / 插件语义），本项目保持 TOML 主配置 |

**许可证结论**：AtomDNS 为 GPL-3.0，anovex 亦为 GPL-3.0-or-later，方向兼容。anovex 代码独立编写、未直接复制 AtomDNS 源码；本分析的参考集中在缓存落盘、预热、乐观刷新与观测维度等工程能力层面，对 AtomDNS 的贡献在此致谢。若后续直接移植具体算法，必须在 `docs/LICENSE_NOTES.md` 的「直接移植清单」登记来源与版权并保留声明。

## 2. Crate 结构（workspace 拆分）

| Crate | 职责 | 关键模块 |
| --- | --- | --- |
| `dns-core` | 报文与解析 | `header`、`edns`、`query`、`response`、`resolver` |
| `upstream-core` | 上游传输 | `udp`、`tcp`、`quic`（含 `quic_reuse`）、`secure`（DoT/DoH）、`socks5`、`reuse`、`composite` |
| `cache-core` | 缓存 | `lib`（多实例缓存）、`wire`（落盘序列化） |
| `matcher-core` | 规则匹配 | `full`、`compact`、`trie`、`keyword`、`regex`、`ipnet`、`mix` / `mix_set`、`valued`、`srs`（sing-box 规则集）、`normalize` |
| `sequence-core` | 插件序列执行 | `engine`、`program`、`state`、`shared_str` |
| `native-host` | 宿主/运维 | `cache`、`cache_dump`、`cache_placement`、`capture`、`api`、`assembly`、`bind`、`compile_thread`、`cli` |

对照 anovex：`anovex-dns` 承担 `dns-core` + `upstream-core` + `cache-core`；`anovex-match` 承担 `matcher-core`（已有 `srs` 之外的文本/域名/IP 匹配）；`anovex-runtime` 承担 `sequence-core` 的装配职责；`anovex-api` 对应 `native-host/api`。

## 3. 功能对照与差距（以 AtomDNS 为 DNS 基准）

| AtomDNS 能力 | anovex 现状 | 差距 / 处理 |
| --- | --- | --- |
| 多实例缓存（按分流组独立缓存） | **已实现** `[[dns.groups]]` 独立缓存与组级 `strategy` | 已关闭 |
| 乐观缓存（过期先答再刷新） | **已实现** `DnsCache::get_optimistic` + 引擎后台刷新 | `[dns.optimistic] interval` 可配，已关闭 |
| 缓存落盘/恢复（`cache_dump`、`wire`） | **已实现** `experimental.cache_file`：版本化 JSON 容器、`cache_id` 校验、原子落盘、定时/关闭 flush | 已关闭；legacy `store_fakeip` 字段仅兼容保留 |
| 缓存/分流定时预热（requery） | **已实现** `DnsEngine::spawn_prewarm` 并接线 runtime `[dns.prewarm]` | 已关闭 |
| 查询审计（结果/上游/延迟/应答） | **已实现** `AuditLog`，并通过 `/dns/queries` 与 WebUI「DNS 引擎」视图暴露 | 已关闭 |
| 上游延迟与成功率统计 | **已实现** `UpstreamStat`，并通过 `/dns/upstreams` 暴露 | 已关闭 |
| UDP/TCP/DoT/DoH 上游 + 连接复用 | UDP/TCP/DoT/DoH 已实现；DoQ/DoH3/DoH(reqwest) 已连接复用 | DoT/TCP keep-alive 池仍未实现（TD-017） |
| DoQ / DoH3（QUIC） | **已实现**（`quinn` / `h3`，RFC 9250） | 已关闭 |
| ECS（EDNS Client Subnet） | **已实现** `dns.client_subnet`，真 UDP 上游 E2E | 已关闭 |
| 按客户端分流 | **已实现** DNS 规则 `source_ip_cidr` + UDP/TCP/DoT/DoH 服务端填充 client IP | DoH 已通过 `ConnectInfo` 补齐（TD-016/026 关闭）；审计环仍不记录客户端 IP |
| 专属分流组（组绑定上游+独立缓存） | **已实现** `[[dns.groups]]` 并发择优 + 独立缓存 | 已关闭 |
| 规则订阅多格式（SRS / geosite dat / Clash YAML） | **已实现** SRS 二进制 + legacy geosite/geoip dat + source JSON 文本规则集；Mihomo YAML 转换支持 rule-providers | MRS 非 sing-box 格式，不列入 |
| 路由学习（直连/代理/无 A/无 AAAA 记忆 + TTL） | 无 | TD-017：`anovex-dns` 学习表 + 查询前置判断 |
| AdGuard / Hosts / DDNS / 重定向插件语义 | Hosts 已实现；其余无 | 按 `sequence` 语义逐项评估 |
| WebUI（插件配置、日志、排名） | **已实现** 内置 WebUI「DNS 引擎」视图 + REST/WS | 已关闭 |

## 4. 早期 DNS 增强记录（历史）

1. `crates/anovex-dns/src/audit.rs`：`AuditLog` 有界环形缓冲（默认 4096），记录 `name/qtype/upstream/rcode/latency/cache_hit/stale/failure`；按上游聚合 `UpstreamStat`（含 `avg_latency_ms`、`success_ratio`、`cache_hits`）；`cache_hit_ratio()`、`recent(limit)`、`upstream_stats()`。
2. `DnsCache::get_optimistic(key, window)`：新鲜返回 `stale=false`；过期但在窗口内返回 `stale=true`（TTL 置 1）；超窗即淘汰。
3. `DnsEngine`：命中乐观缓存即刻应答，`stale` 时后台 `tokio::spawn` 刷新（单飞去重仍由 `coalesced` 保证）；每次查询写入审计；`audit_recent`/`upstream_stats`/`spawn_prewarm` 对外暴露。
4. 测试：审计环形与聚合、乐观缓存新鲜/过期等用例纳入 `anovex-dns` 测试集。

## 5. 后续实现顺序（DNS 方向）

1. TD-017：路由学习（直连/代理/无 A/无 AAAA 记忆 + TTL）与 DoT/TCP keep-alive 池。
2. TD-016/026 已完成：DoH 服务端记录客户端 IP，使 DoH 查询参与按客户端分流。
3. AdGuard / DDNS / 重定向插件语义按需逐项评估。
4. fake-IP 兼容字段在下游配置清理完成后移除（TD-021）。

## 6. 明确不做的事

- 不引入 MosDNS 二进制或 YAML 作为运行配置（TOML 为唯一主配置）。
- 不复制 AtomDNS 源码；行为对齐以协议规范与黑盒对照测试为准。
- 不在 DNS 引擎内做 WebUI；UI 只在 API 之上，且不阻塞核心路径。
- 不恢复 fake-IP 数据面；配置兼容识别不等于运行时启用。
