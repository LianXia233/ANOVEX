# Current Phase

- 当前阶段：基准内可闭环模块完成；跨平台构建与 TUN 双栈 UDP 已补齐
- 阶段目标：在已有 DNS/探针/多协议数据面之上，消除跨平台编译缺口与文档中的“诚实限制”，并补齐矩阵中可验证的 PLANNED 方向
- 当前任务：入站 shadowtls / ssh（矩阵 PLANNED）尚未实现；其余可闭环项已完成
- 任务负责人：Agent（MainAgent 直接执行）
- 当前任务状态：
  - 已完成：Windows/Linux 双平台编译（Linux 专属能力 cfg 隔离 + 显式 `Unsupported`）；**Android 交叉编译验证（aarch64-linux-android，ICMP/进程反查 cfg 扩展）**；**Mihomo/Clash YAML → TOML 转换 + CLI convert/import（本地/URL/base64 分享链接订阅）**；**内置 WebUI 默认监听 127.0.0.1:9090（`/flclash/`）**；**配置字段诚实边界 `reject_ignored_fields`**；TUN userspace 数据面 IPv4/IPv6 TCP + UDP；WireGuard 标准 BLAKE2s + MAC1/cookie 线格式（独立实现字节级握手向量）；direct 入站 / HTTP CONNECT 出站 runtime e2e；selector/loadbalance 单测；CI `windows-portability` + `cross-compile` 任务；入站 hysteria2 / 入站 tuic v5（TCP+UDP native+UoT）；DNS detour quic/h3（全部 6 种传输 detour e2e）；DNS-031 节点域名解析 proxy_server_nameserver（专用直连引擎 + 出站注入 + 国内 DoH 回退 + e2e）
  - 未完成：入站 shadowtls/ssh；urltest through-tunnel；接口/网络类型匹配数据源；REALITY 原生互通；Mihomo rule-providers/逻辑规则转换
- 已完成内容：DNS 引擎全链路（含 DoQ/DoH3）、探针引擎、socks/http/mixed/direct/TUN/shadowsocks/trojan/vless/vmess/naive/anytls 入站；direct/block/socks/http/shadowsocks/trojan/vless/vmess/naive/anytls/hysteria2/tuic/shadowtls/ssh/tor/wireguard 出站；tcp/ws/httpupgrade/http/grpc/http2/quic 传输；路由与代理组；runtime 装配与优雅退出；CLI；Recovery；Linux DNS 接管；REST/Clash/v2ray API；SRS/Geo 数据；TUN tun2socks（IPv4/IPv6 TCP+UDP）
- 遇到的问题：真内核 TUN 与 redirect/tproxy netfilter 需要 CAP_NET_ADMIN/root；QUIC 无法经 TCP 出站 detour 隧道（quic/h3 detour 显式拒绝）；REALITY 与 Xray 原生 AES-GCM 封口不完全互通
- 验收标准：`cargo test --workspace` 全绿；`cargo clippy --workspace --all-targets -- -D warnings`（Linux + Windows）与 `cargo fmt --all --check` 通过；各模块 e2e 真实验证
- 下一步操作：实现入站 shadowtls v3（镜像出站 v3 状态机：session_id HMAC 认证 + KDF/XOR + HMAC 链记录层）并 e2e；随后入站 ssh（russh server direct-tcpip/session）；urltest through-tunnel 延迟评估；Mihomo 转换补齐 rule-providers 与逻辑规则（当前显式 warning）。
