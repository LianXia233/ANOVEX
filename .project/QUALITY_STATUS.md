# Quality Status

- 编译：`cargo build --workspace` 通过（Linux 与 Windows 均可编译；Linux 专属能力用 cfg 隔离并在非 Linux 运行期返回 Unsupported）
- 测试：`cargo test --workspace` 全绿（Linux CI）；Windows 本地 `cargo test --workspace -j 2` 全绿（286 项通过；Linux 专属测试在 Windows 跳过）；新增 WireGuard 字节级参考向量、TUN IPv4/IPv6 TCP+UDP、direct 入站/HTTP 出站/代理组测试；含 UDP/WS/httpupgrade/grpc/http/recovery/DoQ/DoH3/SRS/GeoIP-GeoSite/Hysteria2/TUIC(TCP+UDP native+UoT)/ShadowTLS v3/进程匹配/Clash API+WebUI+连接追踪强关/v2ray StatsService gRPC/cache_file 持久化/DNS 组 strategy/DNS detour(tcp/tls/udp/https/quic/h3 全 6 种)/proxy_server_nameserver(DoH 表格/URL 字符串/隔离/禁 detour/回退)/AtomDNS 对齐(prewarm 预热/乐观窗口/按客户端分流 source_ip_cidr/dns/upstreams 统计与排名/查询日志视图形状)/入站 Hysteria2(TCP/UDP/鉴权拒绝)/入站 TUIC v5(TCP/native UDP/UoT)/http2 CONNECT 传输/reverse_mapping/disable_expire/client_subnet/QUIC v2rayquic(VLESS/Trojan over QUIC)/SSH 出站(direct-tcpip 隧道)/HTTP 吞吐测量(download/upload bps)/tor(.onion 透传)/wireguard(Noise_IK 握手+回环)/REALITY+uTLS(三指纹+认证)/TUN(tun2socks IPv4/IPv6 TCP 握手 + IPv4/IPv6 UDP 往返)/Clash 系统端点真语义 等端到端测试
- 性能基准：criterion 三基准（DNS 缓存/规则匹配/探针调度）`cargo bench` 实测通过；架构文档 `docs/ARCHITECTURE.md`（模块分层/连接流/DNS detour 流/客观受限项）
- 实际运行：`cargo run -p anovex-cli -- run -c examples/config.toml` 成功启动 DNS 服务端 + 入站并输出 ready；`anovex check`/`convert`/`probe`/`takeover --simulate` 可用
- Clippy：`cargo clippy --workspace --all-targets -- -D warnings` 通过（严格模式无告警）
- 格式：`cargo fmt --all --check` 通过
- 集成测试：多协议数据面 + 多传输 + UDP + DoQ + DoH3 + Hysteria2 + TUIC(TCP/UDP native+UoT) + ShadowTLS v3 + SRS + 进程匹配 + Clash API(REST/鉴权/selector/WS/连接追踪强关) + v2ray StatsService(GetStats/QueryStats/ListStats/reset) + cache_file(重启恢复/cache_id 校验/关闭 flush) e2e；DNS 服务端 DoT/DoH 真实查询 e2e；WebUI 已用 Chromium 实测渲染真实状态/内存/连接数据
- 覆盖率：未度量
- CI：GitHub Actions `actions/checkout@v5` + `dtolnay/rust-toolchain@stable`；Linux fmt/clippy/test/release + Windows `cargo clippy --workspace --all-targets -- -D warnings`；Dependabot 打开告警为 0
- 已知边界：quic 代理传输/ssh/tor/wireguard/REALITY/uTLS/TUN 全部已实现；tuic udp_over_stream/zero_rtt 显式拒绝；wireguard 已用标准 BLAKE2s/MAC1 并用独立实现向量验证互通；REALITY 仍用自定义 HMAC tag、与 Xray 原生不完全互通；真内核 TUN 需 CAP_NET_ADMIN（沙箱用 MemoryTunDevice 验证 IPv4/IPv6 TCP+UDP 数据面）。入站 shadowtls/ssh 仍为 PLANNED。均属诚实边界，见 ARCHITECTURE.md 第 5 节
