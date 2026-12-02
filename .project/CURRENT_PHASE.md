# Current Phase

- 当前阶段：Phase 3-6 后段（网络基础 + 探针 + DNS + 多协议数据面 + 多传输 + 恢复接线 + QUIC 全栈/进程/SRS 规则集已成型）
- 阶段目标：在已有 DNS 引擎、网络测试引擎与多协议数据面之上，补齐规则集生态，并向 Clash API / TUN 数据面推进
- 当前任务：TUN 数据面 → tor/wireguard/REALITY/uTLS（MRS 已核实为伪需求并撤销；Clash API + WebUI、ShadowTLS v3、tuic UoT、v2ray StatsService、experimental.cache_file 持久化、DNS 组 strategy、DNS detour tcp/tls/udp、http2 CONNECT 传输、QUIC v2rayquic 传输、SSH 出站已完成）
- 任务负责人：Agent（MainAgent 直接执行）
- 当前任务状态：DoQ、DoH3、Linux /proc 进程/用户匹配、SRS 二进制规则集、legacy GeoIP/GeoSite 数据库、Hysteria2、TUIC v5（native + UoT）出站、ShadowTLS v3 出站、Clash 兼容 API + 内置 FlClash WebUI + 连接级观测、v2ray StatsService gRPC API、experimental.cache_file 缓存持久化、DNS 组级 strategy、DNS detour(tcp/tls/udp)、http2 CONNECT 传输、dns.reverse_mapping、QUIC v2rayquic、SSH 出站已完成并通过 e2e（WebUI 浏览器实测）；MRS 经核实为不存在的参考格式（sing-box 仅 source/binary），已撤销；后续模块（TUN/额外协议）未开始
- 已完成内容：DNS 引擎全链路（含 DoQ）；探针引擎；socks/http/mixed/direct/shadowsocks/trojan/vless/vmess/naive/anytls 入站；direct/block/socks/http/shadowsocks/trojan/vless/vmess/naive/anytls 出站；路由与代理组；传输 tcp/ws/httpupgrade/http/grpc；UDP（SS/VLESS/Trojan/VMess UoT）；runtime 装配与优雅退出；CLI；Recovery 引擎真实接线；Linux DNS 接管（事务+回滚+CLI）；REST API；SRS 二进制规则集（启动装配+e2e）
- 尚未完成内容：tor/wireguard/REALITY/uTLS、TUN/redirect/tproxy 数据面、DNS detour 的 HTTPS 扩展（DNS 组级 strategy、experimental.cache_file 持久化、DNS detour tcp/tls/udp、http2 CONNECT 传输、QUIC v2rayquic 传输、SSH 出站已完成并 e2e；MRS 非参考项目格式，不列入）
- 遇到的问题：`quic/h3/https + detour` 需要 QUIC 代理/proxied HTTP，当前在构建期显式拒绝而非静默直连；平台数据面动作因 TUN 缺失诚实失败
- 验收标准：`cargo test --workspace` 全绿；`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo fmt --all --check` 通过；各模块 e2e 真实验证
- 下一步操作：推进 TUN 数据面（tun2socks/redirect/tproxy），按依赖优先级推进
