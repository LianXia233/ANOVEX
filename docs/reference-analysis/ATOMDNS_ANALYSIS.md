# AtomDNS 参考分析（DNS 基准）

> **2026-12-03 对齐进度更新**：下表多数差距已关闭——多实例缓存（`[[dns.groups]]` 独立缓存）、缓存落盘/恢复（`experimental.cache_file`）、requery 预热（`[dns.prewarm]` 接线 runtime）、乐观窗口配置化（`[dns.optimistic] interval`）、审计/上游统计/热门域名排名接入 API 与内置 WebUI「DNS 引擎」视图、DoQ/DoH3、ECS、按客户端分流（DNS 规则 `source_ip_cidr` + 服务端填充 client IP，e2e）、组级 strategy。剩余：路由学习（TD-017）、DoT/TCP keep-alive 池（TD-017）、DoH 服务端 client IP（TD-016）、AdGuard/DDNS/重定向插件语义（按需逐项评估）。

## 1. 基本信息

| 项目 | 值 |
| --- | --- |
| 仓库 | https://github.com/jasonxtt/atomdns |
| 本地只读副本 | `/tmp/atomdns-ref`（浅克隆，仅作分析，不参与编译） |
| 许可证 | GNU GPL-3.0 |
| 定位 | MosDNS 的纯 Rust 重写：家庭网络 / 旁路网关 DNS 分流器，带 WebUI |
| 代码规模 | Rust 源文件 206 个；另有 19 个 Go 遗留文件 |
| 配置 | YAML（MosDNS `sequence` / 插件语义），本项目保持 TOML 主配置 |

**许可证结论**：AtomDNS 为 GPL-3.0，anovex 亦为 GPL-3.0-or-later，方向兼容。但 anovex 当前全部为独立重写，**不复制 AtomDNS 源码**；若后续直接移植具体算法，必须在该文件登记来源与版权，并保留声明（见 `docs/LICENSE_NOTES.md`）。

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
| 多实例缓存（按分流组独立缓存） | 单缓存实例（`DnsCache`），`cache_capacity` 可配 | 需按上游/组实例化缓存并挂到路由目标 |
| 乐观缓存（过期先答再刷新） | **已实现** `DnsCache::get_optimistic` + 引擎后台刷新（本会话） | 窗口固定 300s，后续配置化 |
| 缓存落盘/恢复（`cache_dump`、`wire`） | 无 | P2：序列化 + 启动恢复 |
| 缓存/分流定时预热（requery） | **已实现** `DnsEngine::spawn_prewarm` | 尚未接入 TOML 与 runtime |
| 查询审计（结果/上游/延迟/应答） | **已实现** `AuditLog`（环形缓冲 + 记录） | 缺应答体快照与 WebUI/API 暴露 |
| 上游延迟与成功率统计 | **已实现** `UpstreamStat`（queries/failures/cache_hits/avg/max） | 需并入 REST API |
| UDP/TCP/DoT/DoH 上游 + 连接复用 | UDP/TCP/DoT/DoH 已有，TCP/DoH 复用未做 | P1：`upstream` 连接池（keep-alive 复用） |
| DoQ / DoH3（QUIC） | 构建期显式 Unsupported | P1：需 QUIC 栈（quinn） |
| ECS（EDNS Client Subnet） | 报文层支持 EDNS，未按客户端注入 ECS | P2 |
| 按客户端分流 | 规则上下文有 `source`（IP），未做客户端→组映射 | P2 |
| 专属分流组（组绑定上游+独立缓存） | 规则只指定单 server | P1：路由目标扩为 `Group(tag)` |
| 规则订阅多格式（SRS / geosite dat / Clash YAML） | 已实现 SRS 二进制 + legacy geosite/geoip dat（source JSON 文本规则集亦支持） | 已完成 SRS + geosite dat；MRS 非 sing-box 格式，不列入 |
| 路由学习（直连/代理/无 A/无 AAAA 记忆 + TTL） | 无 | P2：`anovex-dns` 学习表 + 查询前置判断 |
| AdGuard / Hosts / DDNS / 重定向插件语义 | Hosts 已有；其余无 | P2，按 `sequence` 语义逐项实现 |
| WebUI（插件配置、日志、排名） | 无 UI；`anovex-api` 为空壳 | 长期：先 REST/WS，其后可选最小 UI |

## 4. 本会话已落地的 DNS 增强（真实代码）

1. `crates/anovex-dns/src/audit.rs`：`AuditLog` 有界环形缓冲（默认 4096），记录 `name/qtype/upstream/rcode/latency/cache_hit/stale/failure`；按上游聚合 `UpstreamStat`（含 `avg_latency_ms`、`success_ratio`、`cache_hits`）；`cache_hit_ratio()`、`recent(limit)`、`upstream_stats()`。
2. `DnsCache::get_optimistic(key, window)`：新鲜返回 `stale=false`；过期但在窗口内返回 `stale=true`（TTL 置 1）；超窗即淘汰。
3. `DnsEngine`：命中乐观缓存即刻应答，`stale` 时后台 `tokio::spawn` 刷新（单飞去重仍由 `coalesced` 保证）；每次查询写入审计；`audit_recent`/`upstream_stats`/`spawn_prewarm` 对外暴露。
4. 测试：+4（审计环形与聚合 2 项、乐观缓存新鲜/过期 2 项），`anovex-dns` 共 25 项通过。

## 5. 后续实现顺序（DNS 方向）

1. 路由目标扩展 `Group(tag)`：组 = 上游集合 + 独立缓存 + 策略，组内并发查询与择优。
2. TCP/DoH 上游连接复用（keep-alive 池 + 空闲超时），减少握手开销。
3. SRS（sing-box 二进制规则集）解析接入 `anovex-match`，与文本规则共用 `RuleSetTable`。
4. 缓存落盘与启动恢复（原子写入 + 校验，损坏即丢弃不阻塞启动）。
5. requery 配置化（`[dns.prewarm] domains/interval`）并接入 runtime 生命周期。
6. ECS 与按客户端分流：`DnsQueryMeta` 增 `client_subnet`，规则支持 `client_ip` 匹配。
7. 查询审计接入 `anovex-api`（`GET /dns/queries`、`GET /dns/upstreams`），脱敏处理客户端 IP。

## 6. 明确不做的事

- 不引入 MosDNS 二进制或 YAML 作为运行配置（TOML 为唯一主配置）。
- 不复制 AtomDNS 源码；行为对齐以协议规范与黑盒对照测试为准。
- 不在 DNS 引擎内做 WebUI；UI 只在 API 之上，且不阻塞核心路径。
