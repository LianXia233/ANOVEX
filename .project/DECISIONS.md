# 🏛️ Architecture Decisions

> 记录关键架构决策（ADR）的背景、方案、取舍与变更约束。

---

## 📋 决策索引

| ID | 日期 | 主题 | 允许变更 |
| :--- | :--- | :--- | :---: |
| `D-0001` | 2026-12-02 | Cargo Workspace 拆分 12 个 crate | 是 |
| `D-0002` | 2026-12-02 | 匹配与规则集独立为 `anovex-match` | 否 |
| `D-0003` | 2026-12-02 | 拨号抽象为 `anovex-common::dial::Dialer` | 否 |
| `D-0004` | 2026-12-02 | DNS 报文层自研，不依赖 `hickory` | 是 |
| `D-0005` | 2026-12-02 | DNS 缓存：LRU + TTL clamp + 负缓存 + 单飞 | 否 |
| `D-0006` | 2026-12-02 | 不静默降级：未支持配置在构建期报错 | 否 |
| `D-0007` | 2026-12-03 | 非 Linux 目标用 `cfg` 隔离 + 显式 `Unsupported` | 是 |
| `D-0008` | 2026-12-03 | WireGuard 采用标准线格式而非自洽变体 | 是 |
| `D-0009` | 2026-12-03 | 提交身份固定为 `LianXia233` | 否 |
| `D-0010` | 2026-12-04 | WebUI 托管与安全边界（Supervisor + `allowInsecure` + `OnceLock`） | 是 |
| `D-0011` | 2026-12-04 | 协议全特性对齐策略（Xray REALITY + SS-2022 + Vision/XUDP） | 是 |

---

## D-0001 用 Cargo Workspace 拆分 12 个 crate（2026-12-02）
- **背景**：sing-box 单模块巨型包，Rust 侧需要清晰依赖方向避免循环。
- **方案**：`common` / `option` / `match` / `dns` / `runtime` / `route` / `protocol` / `probe` / `recovery` / `platform` / `api` / `cli`。
- **原因**：`dns` 与 `route` 都需要域名/IP 匹配；`protocol` 与 `dns` 都需要拨号。
- **影响**：编译并行度提升；跨 crate 接口需要稳定。
- **允许变更**：是，条件是新 crate 能消除真实循环依赖。

## D-0002 匹配与规则集独立为 `anovex-match`（2026-12-02）
- **背景**：若 `route` 拥有匹配器，则 `dns → route → protocol → dns` 形成依赖环。
- **方案**：`domain`/`ip`/`port`/`rule`/`ruleset` 下沉到 `anovex-match`，`dns` 与 `route` 共用。
- **影响**：DNS 规则与路由规则共享编译产物，行为一致。
- **允许变更**：否（除非出现更底层的共享层重构）。

## D-0003 拨号抽象为 `anovex-common::dial::Dialer`（2026-12-02）
- **背景**：DNS 传输需要经代理出站拨号，而出站在 `protocol` crate。
- **方案**：`trait Dialer` + `DirectDialer` 默认实现，`protocol` 实现 `ProxyDialer` 后注入。
- **影响**：避免 `dns ↔ protocol` 直接依赖；测试可注入 fake dialer。
- **允许变更**：否。

## D-0004 DNS 报文层自研，不依赖 `hickory`（2026-12-02）
- **背景**：需要精确控制压缩指针、EDNS、截断、负缓存 TTL，且要与 sing-box 行为对齐。
- **方案**：`name`/`record`/`message` 自研编解码 + 显式 `ParseError`。
- **影响**：可控性强，需自行维护记录类型。
- **允许变更**：是，若 DNSSEC 验证成本过高可引入验证库（仅验证，不接管编解码）。

## D-0005 DNS 缓存：LRU + TTL clamp + 负缓存 + 单飞（2026-12-02）
- **背景**：并发同名查询会击穿上游。
- **方案**：`cache` 层 LRU，`engine` 层 broadcast 合并同 key 查询；`SERVFAIL` 不缓存。
- **影响**：命中率与上游压力可控。
- **允许变更**：否。

## D-0006 不静默降级：不支持的配置在构建期报错（2026-12-02）
- **背景**：严格禁止“解析成功但运行时忽略”。
- **方案**：未接入数据面的配置字段（如 TUN `sniff`、未支持的选项）在 `validate`/`build` 阶段返回明确错误。
- **演进备注（2026-12-04）**：早期列入此表的 `quic`/`h3`/binary ruleset/`uTLS`/`REALITY` 均已补齐实现并移除拒绝限制；“未接线字段必须显式报错”原则继续保持。
- **影响**：兼容性差距可见，可被 `FEATURE_MATRIX.md` 追踪。
- **允许变更**：否。

## D-0007 非 Linux 目标用 `cfg` 隔离 + 显式 `Unsupported`（2026-12-03）
- **背景**：TUN/`geteuid`/ICMP/`libc` 代码无条件编译，导致 Windows 上整个 workspace 无法构建。
- **方案**：平台专属代码用 `#[cfg(target_os = "linux")]` 隔离；非 Linux 暴露同一 API 的 stub，运行期返回明确的 `Unsupported`；CI 增加 Windows clippy job。
- **原因**：跨平台可编译不等于功能可用；显式错误比静默失败或直接编译失败更诚实。
- **影响**：TUN/接管/ICMP 在非 Linux 不可用（符合预期），核心数据面与测试仍可跨平台构建。
- **允许变更**：是，新增平台时扩展 `cfg` 分支与 CI。

## D-0008 WireGuard 采用标准线格式而非自洽变体（2026-12-03）
- **背景**：早期实现缺少标准 BLAKE2s KDF 与 MAC1/cookie，无法与原生 WireGuard 互通。
- **方案**：严格按 `wireguard-go` 实现 BLAKE2s KDF、148B/92B 报文、MAC1/MAC2；用独立参考向量回归；本端消费 cookie reply。
- **原因**：协议价值在于互通。
- **影响**：与标准 WireGuard 对端可互通。
- **允许变更**：是，若需完整 cookie 生成可补齐。

## D-0009 提交身份固定为 `LianXia233`（2026-12-03）
- **背景**：沙箱环境可能注入工具署名环境变量覆盖 committer。
- **方案**：每次 `git commit` 显式设置 `GIT_AUTHOR_NAME/EMAIL` 与 `GIT_COMMITTER_NAME/EMAIL` 为 `LianXia233 <49828512+LianXia233@users.noreply.github.com>`；提交信息与仓库文档禁止出现 AI 工具署名。
- **原因**：用户硬性要求。
- **影响**：仓库提交历史干净、归属明确。
- **允许变更**：否。

## D-0010 WebUI 托管与安全边界（2026-12-04）
- **背景**：WebUI 需支持热重载、节点测速与订阅导入，同时防止不安全的默认行为与接口假状态。
- **方案**：`RuntimeSupervisor` 托管配置重载；新增 `allowInsecure` 显式开关（默认关闭）；`stats.dns` / `tunStack` / `proxyMode` 接通真实运行时数据；`local_ip()` 使用 `OnceLock` 缓存并带 `socks`/`http` 15s 握手超时；订阅解析支持 `Subscription-Userinfo`。
- **影响**：控制台状态真实可信，避免无界等待与隐式跳过 TLS 校验。
- **允许变更**：是。

## D-0011 协议全特性对齐策略（2026-12-04）
- **背景**：核心代理协议需达到与 sing-box / Xray / Mihomo 生产生态一致的高级特性互通。
- **方案**：
  - `VLESS` 补齐 `xtls-rprx-vision`、XUDP（`CMD_MUX`）与 Xray 原生 `vless.tls.reality`（Ed25519 + HMAC-SHA512）+ `tls.utls` 指纹；
  - `Shadowsocks` 补齐 `2022-blake3-*`（TCP+UDP）、0-RTT `accept` 修复及 SIP003 插件进程管理（`v2ray-plugin`/`obfs-local`）；
  - `VMess` 补齐 `chacha20-poly1305` / `none` / `zero`；
  - `Hysteria2` 补齐端口跳跃（`server_ports` / `hop_interval` / `?mport=`）；
  - `TUIC` 补齐 `0-RTT`（`into_0rtt`）与 `udp_over_stream`；
  - `UrlTestGroup` 接入真实隧道 HTTP 探测。
- **影响**：出站与入站核心能力全部打通且均附 E2E 回归测试。
- **允许变更**：是。
