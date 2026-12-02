# Roadmap

状态以 `docs/FEATURE_MATRIX.md` 与真实源码/测试为准，本表为阶段性概览。

| Phase | 内容 | 状态 |
|---|---|---|
| 0 | 参考项目分析（sing-box 注册表/常量/规则字段/DNS 选项；AtomDNS DNS 工程） | 结构级完成，逐模块深入进行中 |
| 1 | Workspace、配置系统、匹配引擎、错误处理 | 完成 |
| 2 | 网络基础（TCP/UDP/socket/接口/连接管理） | 基本完成（direct dial、socket 选项、Dialer 抽象） |
| 3 | 原生异步网络测试引擎 | 完成（DNS/TCP/TLS/HTTP/ICMP 分阶段计时、并发限流、单飞、历史统计） |
| 4 | DNS 引擎（客户端/服务端/缓存/路由/传输） | 完成（UDP/TCP/DoT/DoH/DoQ/DoH3，LRU/负缓存/乐观缓存/单飞、DNS 路由、DoT/DoH 服务端、审计/预热） |
| 5 | DNS 接管（Linux nftables / 备份 / 回滚） | 完成（事务式 + 备份 + 回读验证 + 失败回滚 + simulate + CLI） |
| 6 | 协议系统（入站/出站/传输） | 大部分完成（socks/http/mixed/direct/shadowsocks/trojan/vless/vmess/naive/anytls 入站；direct/block/socks/http/shadowsocks/trojan/vless/vmess/naive/anytls/hysteria2/tuic 出站；tcp/ws/httpupgrade/http/grpc 传输）。剩余 h2 裸流/quic 代理传输、shadowtls/ssh/tor/wireguard/REALITY |
| 7 | 路由与规则引擎接线 | 完成（rule→出站、final、DNS/网络规则解耦、GeoIP/GeoSite/SRS、进程/用户匹配） |
| 8 | 代理组（selector/urltest/fallback/loadbalance） | 基本完成（fallback 仅手动；节点健康/嵌套/延迟链路测试待增强） |
| 9 | 平台适配（TUN/路由/防火墙/睡眠唤醒） | 部分（Linux /proc 进程数据源；DNS 接管已实现；TUN/redirect/tproxy 数据面未开始） |
| 10 | 稳定性（压测/泄漏/故障注入/安全审计） | 部分（恢复引擎 + 退避/熔断/验证；基准测试/Fuzz 未开始） |
| 11 | 与 sing-box 互操作与行为对比 | 部分（配置导入转换、SRS/Geo 数据格式兼容；协议互通测试有限） |
| 12 | 持续维护 | 进行中（CI clippy 严格模式、Dependabot、跨会话状态系统） |
