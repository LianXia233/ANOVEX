# Quality Status

- 编译：`cargo build --workspace` 通过（Linux 与 Windows 均可编译；Linux 专属能力用 cfg 隔离并在非 Linux 运行期返回 Unsupported）；`x86_64-pc-windows-gnu` 与 `aarch64-linux-android` 交叉 `cargo check --workspace` 通过（CI `cross-compile` 矩阵固化）
- 测试：`cargo test --workspace -j 2` 全绿（331+ 项通过，含新增 sniff 9 单测 + 2 e2e + 配置默认单测 2）；Windows 本地此前 `cargo test --workspace -j 2` 286 项通过；含 WireGuard 字节级参考向量、TUN IPv4/IPv6 TCP+UDP、redirect/tproxy 透明入站（bind+路由 e2e + 规则规划 5 单测）、direct 入站/HTTP 出站/代理组、Mihomo YAML 转换单测（5）与导入 runtime e2e（YAML→TOML→隧道→WebUI 9090/API，2）、配置字段拒绝单测（5）、UDP/WS/httpupgrade/grpc/http/recovery/DoQ/DoH3/SRS/GeoIP-GeoSite/Hysteria2/TUIC/ShadowTLS v3/进程匹配/Clash API+WebUI+连接追踪强关/v2ray StatsService/cache_file/DNS 组 strategy/DNS detour 全 6 种/proxy_server_nameserver/AtomDNS 对齐/http2 CONNECT/reverse_mapping/disable_expire/client_subnet/QUIC v2rayquic/SSH/tor/wireguard/REALITY/TUN 等端到端测试
- 性能基准：criterion 三基准（DNS 缓存/规则匹配/探针调度）`cargo bench` 实测通过；架构文档 `docs/ARCHITECTURE.md`（模块分层/连接流/DNS detour 流/客观受限项）
- 实际运行：`anovex run -c examples/config.toml` 成功启动 DNS 服务端 + 入站 + 内置 WebUI（默认 127.0.0.1:9090），`/flclash/` 静态页与 `/flclash/api/version` 可访问；`anovex check`/`convert`/`import`/`probe`/`takeover --simulate` 可用
- Clippy：`cargo clippy --workspace --all-targets -- -D warnings` 通过（严格模式无告警）
- 格式：`cargo fmt --all --check` 通过
- 集成测试：多协议数据面 + 多传输 + UDP + DoQ + DoH3 + Hysteria2 + TUIC + ShadowTLS v3 + SRS + 进程匹配 + Clash API + v2ray StatsService + cache_file e2e；Mihomo 配置导入全链路 e2e；DNS 服务端 DoT/DoH 真实查询 e2e；WebUI 已用 Chromium 实测渲染真实状态/内存/连接数据
- 覆盖率：未度量
- CI：GitHub Actions `actions/checkout@v5` + `dtolnay/rust-toolchain@stable`；Linux fmt/clippy/test/release + Windows clippy + `cross-compile`（Windows GNU / Android aarch64 `cargo check`）；Dependabot 打开告警为 0
- DNS 与 sniff：默认 real-IP DNS（不启用 fake-ip，fake-ip 仅显式配置）；明文/透明入站（socks/mixed/direct/redirect/tproxy）默认开启 sniff（TLS SNI + HTTP Host，恢复域名用于路由匹配，默认仍拨真实 IP），TUN 数据面 sniff 暂不支持且显式拒绝。
- 已知边界：quic 代理传输/ssh/tor/wireguard/REALITY/uTLS/TUN 全部已实现；redirect/tproxy 入站已实现（redirect TCP 真 iptables REDIRECT netns 端到端通过，TPROXY 绑定已验证但本沙箱缺 xt_TPROXY 内核模块无法做完整转发，REDIRECT UDP 在部分 nftables 内核下目标恢复不可用）；tuic udp_over_stream/zero_rtt 显式拒绝；REALITY 仍用自定义 HMAC tag、与 Xray 原生不完全互通；真内核 TUN 需 CAP_NET_ADMIN；入站 shadowtls/ssh 仍为 PLANNED；Mihomo 转换对 SSR/snell/hysteria v1/rule-providers/逻辑规则逐条 warning 跳过。均属诚实边界，见 ARCHITECTURE.md 第 5 节
- 交叉构建：musl 静态二进制 `x86_64-unknown-linux-musl` release 构建通过（修正 `libc::Ioctl` 类型以兼容 musl 的 ioctl request 签名）；适用于 ImmortalWrt/musl 目标
