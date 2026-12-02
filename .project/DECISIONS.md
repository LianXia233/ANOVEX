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
