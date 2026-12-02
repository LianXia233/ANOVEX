# Current Phase

- 当前阶段：Phase 3-6 后段（网络基础 + 探针 + DNS + 多协议数据面 + 多传输 + 恢复接线 + QUIC/进程/SRS 规则集已成型）
- 阶段目标：在已有 DNS 引擎、网络测试引擎与多协议数据面之上，补齐 QUIC 栈与规则集生态，并向 Clash API / TUN 数据面推进
- 当前任务：QUIC 系（hysteria2/tuic）→ MATCH-002b（MRS）→ Clash API → TUN 数据面
- 任务负责人：Agent（MainAgent 直接执行）
- 当前任务状态：DoQ、DoH3、Linux /proc 进程/用户匹配、SRS 二进制规则集、legacy GeoIP/GeoSite 数据库已完成并通过集成/e2e 测试；hysteria2/tuic、MRS 与后续模块未开始
- 已完成内容：DNS 引擎全链路（含 DoQ）；探针引擎；socks/http/mixed/direct/shadowsocks/trojan/vless/vmess/naive/anytls 入站；direct/block/socks/http/shadowsocks/trojan/vless/vmess/naive/anytls 出站；路由与代理组；传输 tcp/ws/httpupgrade/http/grpc；UDP（SS/VLESS/Trojan/VMess UoT）；runtime 装配与优雅退出；CLI；Recovery 引擎真实接线；Linux DNS 接管（事务+回滚+CLI）；REST API；SRS 二进制规则集（启动装配+e2e）
- 尚未完成内容：hysteria2/tuic、h2 裸流/quic 代理传输、shadowtls/ssh/tor/wireguard/REALITY、MRS、Clash API/v2ray API、TUN/redirect/tproxy 数据面、DNS 组 strategy/detour 与持久化
- 遇到的问题：`udp + detour` 需要代理侧 UDP 支持（UOT），当前在构建期显式报错而非静默直连；平台数据面动作因 TUN 缺失诚实失败
- 验收标准：`cargo test --workspace` 全绿；`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo fmt --all --check` 通过；各模块 e2e 真实验证
- 下一步操作：实现 hysteria2 / tuic（QUIC 代理协议），或 MATCH-002（MRS/geosite/geoip 规则集），按依赖优先级推进
