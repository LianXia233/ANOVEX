# Current Phase

- 当前阶段：Phase 3-6 前半（网络基础 → 探针 → DNS → 基础协议）
- 阶段目标：让 DNS 引擎与网络测试引擎成为可被 route / outbound / 代理组 / recovery 复用的底层能力，并以真实单测与集成测试验证
- 当前任务：PROTO-002（shadowsocks/vmess/vless/trojan 数据面）+ DNS-021（DoQ/DoH3）+ PLAT-001（DNS 接管）
- 任务负责人：Agent（MainAgent 直接执行）
- 当前任务状态：探针引擎与基础协议数据面已完成并通过集成测试；加密协议与平台接管未开始
- 已完成内容：DNS 引擎全链路；探针引擎；socks/http/mixed/direct 入站；direct/block/socks/http 出站；路由与代理组；runtime 装配与优雅退出；CLI；Recovery 引擎（退避/熔断/验证）；Linux DNS 接管（事务+回滚+CLI）
- 尚未完成内容：加密代理协议（ss/vmess/vless/trojan/hysteria 系）、DoQ/DoH3、Recovery 与 runtime 接线、REST API、TUN
- 遇到的问题：`udp + detour` 需要代理侧 UDP 支持（UOT），当前在构建期显式报错而非静默直连
- 验收标准：`cargo test --workspace` 全绿；探针引擎对真实公网目标产出分阶段耗时且不阻塞 Tokio worker
- 下一步操作：实现 Shadowsocks AEAD 数据面（含 UDP），再实现 VMess/VLESS/Trojan
