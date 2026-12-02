# Quality Status

- 编译：`cargo build --workspace` 通过（dev profile）
- 测试：`cargo test --workspace` 全部通过，283 项；含 UDP/WS/httpupgrade/grpc/http/recovery/DoQ/DoH3/SRS/GeoIP-GeoSite/Hysteria2/TUIC(TCP+UDP native+UoT)/ShadowTLS v3/进程匹配/Clash API+WebUI+连接追踪强关/v2ray StatsService gRPC/cache_file 持久化/DNS 组 strategy/DNS detour(tcp/tls/udp/https)/http2 CONNECT 传输/reverse_mapping/disable_expire/client_subnet/QUIC v2rayquic(VLESS/Trojan over QUIC)/SSH 出站(direct-tcpip 隧道)/HTTP 吞吐测量(download/upload bps)/tor(.onion 透传)/wireguard(Noise_IK 握手+回环)/REALITY+uTLS(三指纹+认证)/TUN(tun2socks IPv4/TCP 握手桥接)/Clash 系统端点真语义 等端到端测试
- 性能基准：criterion 三基准（DNS 缓存/规则匹配/探针调度）`cargo bench` 实测通过；架构文档 `docs/ARCHITECTURE.md`（模块分层/连接流/DNS detour 流/客观受限项）
- 实际运行：`cargo run -p anovex-cli -- run -c examples/config.toml` 成功启动 DNS 服务端 + 入站并输出 ready；`anovex check`/`convert`/`probe`/`takeover --simulate` 可用
- Clippy：`cargo clippy --workspace --all-targets -- -D warnings` 通过（严格模式无告警）
- 格式：`cargo fmt --all --check` 通过
- 集成测试：多协议数据面 + 多传输 + UDP + DoQ + DoH3 + Hysteria2 + TUIC(TCP/UDP native+UoT) + ShadowTLS v3 + SRS + 进程匹配 + Clash API(REST/鉴权/selector/WS/连接追踪强关) + v2ray StatsService(GetStats/QueryStats/ListStats/reset) + cache_file(重启恢复/cache_id 校验/关闭 flush) e2e；DNS 服务端 DoT/DoH 真实查询 e2e；WebUI 已用 Chromium 实测渲染真实状态/内存/连接数据
- 基准测试：无
- 覆盖率：未度量
- CI：GitHub Actions `actions/checkout@v5` + `dtolnay/rust-toolchain@stable`，clippy 严格模式通过；Dependabot 打开告警为 0
- 已知边界：quic 代理传输/ssh/tor/wireguard/REALITY/uTLS/TUN 全部已实现；tuic udp_over_stream/zero_rtt 显式拒绝；wireguard 用 SHA-256 变体、REALITY 用自定义 HMAC tag，与各自原生服务端不完全互通；真内核 TUN 需 CAP_NET_ADMIN（沙箱用 MemoryTunDevice 验证数据面）。均属诚实边界，见 ARCHITECTURE.md 第 5 节
