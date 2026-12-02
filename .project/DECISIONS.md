# Architecture Decisions

## D-0001 用 Cargo Workspace 拆分 12 个 crate（2026-12-02）
- 背景：sing-box 单模块巨型包，Rust 侧需要清晰依赖方向避免循环
- 方案：common / option / match / dns / runtime / route / protocol / probe / recovery / platform / api / cli
- 原因：dns 与 route 都需要域名/IP 匹配；protocol 与 dns 都需要拨号
- 影响：编译并行度提升；跨 crate 接口需要稳定
- 允许变更：是，条件是新 crate 能消除真实循环依赖

## D-0002 匹配与规则集独立为 anovex-match（2026-12-02）
- 背景：若 route 拥有匹配器，则 dns→route→protocol→dns 形成环
- 方案：domain/ip/port/rule/ruleset 下沉到 anovex-match，dns 与 route 共用
- 影响：DNS 规则与路由规则共享编译产物，行为一致
- 允许变更：否（除非出现更底层的共享层重构）

## D-0003 拨号抽象为 anovex-common::dial::Dialer（2026-12-02）
- 背景：DNS 传输需要经代理出站拨号，而出站在 protocol crate
- 方案：trait Dialer + DirectDialer 默认实现，protocol 实现 ProxyDialer 后注入
- 影响：避免 dns↔protocol 直接依赖；测试可注入 fake dialer
- 允许变更：否

## D-0004 DNS 报文层自研，不依赖 hickory（2026-12-02）
- 背景：需要精确控制压缩指针、EDNS、截断、负缓存 TTL，且要与 sing-box 行为对齐
- 方案：name/record/message 自研编解码 + 显式 ParseError
- 影响：可控性强，需自行维护记录类型
- 允许变更：是，若 DNSSEC 验证成本过高可引入验证库（仅验证，不接管编解码）

## D-0005 DNS 缓存：LRU + TTL clamp + 负缓存 + 单飞（2026-12-02）
- 背景：并发同名查询会击穿上游
- 方案：cache 层 LRU，engine 层 broadcast 合并同 key 查询；SERVFAIL 不缓存
- 影响：命中率与上游压力可控
- 允许变更：否

## D-0006 不静默降级：不支持的配置在构建期报错（2026-12-02）
- 背景：用户明确禁止“解析成功但运行时忽略”
- 方案：quic/h3/dhcp/mdns/binary ruleset/uTLS/REALITY 等在 validate/build 阶段返回明确错误
- 影响：兼容性差距可见，可被 FEATURE_MATRIX 追踪
- 允许变更：否

## D-0007 非 Linux 目标用 cfg 隔离 + 显式 Unsupported（2026-12-03）
- 背景：TUN/geteuid/ICMP/libc 代码无条件编译，导致 Windows 上整个 workspace 无法构建，而 CI 只跑 Linux。
- 方案：平台专属代码用 `#[cfg(target_os = "linux")]` 隔离；非 Linux 暴露同一 API 的 stub，运行期返回明确的 `Unsupported`；CI 增加 Windows clippy job。
- 原因：跨平台可编译不等于功能可用；显式错误比静默失败或直接编译失败更诚实。
- 影响：TUN/接管/ICMP 在非 Linux 不可用（符合预期），核心数据面与测试仍可构建。
- 允许变更：是，新增平台时扩展 cfg 分支与 CI。

## D-0008 WireGuard 采用标准线格式而非自洽变体（2026-12-03）
- 背景：旧实现用 SHA-256 替代 BLAKE2s、缺少 MAC1/cookie、报文长度不符，无法与原生 WireGuard 互通。
- 方案：严格按 wireguard-go 的 noise-protocol.go/noise-helpers.go 实现 BLAKE2s KDF、148B/92B 报文、MAC1/MAC2；用独立 Python 实现生成字节级向量做回归；本端只消费 cookie reply、不主动生成。
- 原因：协议价值在于互通；自洽变体只是“能跑通自己的测试”。
- 影响：与标准 WireGuard 对端可互通；cookie 抗 DoS 仅单向实现。
- 允许变更：是，若需完整 cookie 生成可补齐。

## D-0009 提交身份固定为 LianXia233，覆盖沙箱注入的 committer（2026-12-03）
- 背景：Trae 沙箱通过环境变量注入 `GIT_COMMITTER_NAME="trae-solo-agent [origin=mobile]"` / `GIT_COMMITTER_EMAIL=solo-agent@trae.ai`，导致 commit 的 committer 字段带 AI 工具署名（Author 字段不受影响）；用户明确要求推送身份只能是其本人。
- 方案：每次 `git commit` 显式加 `GIT_COMMITTER_NAME=LianXia233 GIT_COMMITTER_EMAIL=49828512+LianXia233@users.noreply.github.com`；仓库 `.git/config` 已持久化 user.name/user.email（对 Author 与未注入环境时的 committer 生效）；提交信息与仓库内容禁止出现 trae-solo-agent 或任何 AI 署名。
- 原因：git 区分 author/committer，环境变量优先级高于 git config，必须逐次覆盖。
- 影响：若漏覆盖已推送，用 `git commit --amend --no-edit`（带正确 committer 环境变量）+ `git push --force-with-lease` 重写（仅限刚推送的自身提交）。
- 允许变更：否（用户硬性要求）。
