# AGENTS.md — 长期研发入口

这是跨会话长期项目。**每次开始工作必须先恢复状态，再写代码。**

## 固定启动流程

1. 读取 `.project/PROJECT_STATE.md`、`CURRENT_PHASE.md`、`NEXT_TASKS.md`、`DECISIONS.md`、`BLOCKERS.md`、`QUALITY_STATUS.md`、`DEBT.md`、`SESSION_LOG.md`
2. 检查 `git status`、最近提交、`cargo build --workspace`、`cargo test --workspace`
3. 以代码为准修正文档（文档与代码不一致时先改文档）
4. 按 P0→P3 选择任务（安全/编译失败/核心失效/阶段关键/阻塞项 > 功能缺失 > 兼容性 > 性能 > 测试 > 文档）
5. 直接改仓库文件并验证，不输出方案报告
6. 结束前更新 `.project/*`（PROJECT_STATE / CURRENT_PHASE / NEXT_TASKS / SESSION_LOG / FEATURE_MATRIX / QUALITY_STATUS / DEBT）

## 硬约束

- Rust stable + Tokio + TOML；核心网络能力必须原生实现
- 禁止以 Go sing-box / Clash / Xray / 其它内核为运行后端，禁止 shell 调外部代理或 dig/nslookup 充当 DNS 引擎
- 禁止空模块占位、TODO 冒充实现、虚假测试、静默忽略不支持配置
- 不覆盖用户未提交修改；不擅自 push / 打 Release
- 推送身份只允许 LianXia233：沙箱会注入 `GIT_COMMITTER_NAME=trae-solo-agent [origin=mobile]` / `GIT_COMMITTER_EMAIL=solo-agent@trae.ai` 环境变量，**每次 git commit 必须显式覆盖为 `GIT_COMMITTER_NAME=LianXia233 GIT_COMMITTER_EMAIL=49828512+LianXia233@users.noreply.github.com`**；提交信息与任何仓库内容中不得出现 trae-solo-agent / AI 工具署名
- 环境：云主机 vm，每次 Bash 需 `export PATH=$HOME/.cargo/bin:$PATH`
- 参考仓库只读副本：`/tmp/sing-box-ref`

## 当前阶段

基准闭环已完成：配置/匹配/DNS/路由/代理组/协议与传输/TUN 数据面/API/WebUI 已按代码可用；运行时链路
（VMess 互通、DNS profile 隔离、TUN 非阻塞与策略路由、Geo 缺库告警与多源自动下载、SOCKS5 出站 UDP、
ShadowTLS v3 入站与 `hmacIgnore`、AnyTLS padding/会话复用/每流缓冲隔离、Naive padding、outbound
detour 本地 TCP bridge、WireGuard responder cookie）已收敛。
剩余 PLANNED/部分实现：入站 `ssh`、接口/网络类型匹配数据源、WireGuard/WARP IP 封装、
ShadowTLS 与真实 sing-box 客户端互通实测、TUN IPv6 实机复测，以及 2026-12-07 复审登记的
TD-060..070（API 默认鉴权/内网阻断等属产品决策项）。详见 `.project/CURRENT_PHASE.md` 与
`.project/DEBT.md`。
