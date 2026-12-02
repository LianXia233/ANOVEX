# anovex

以 [sing-box](https://github.com/SagerNet/sing-box) 为功能基准，用 Rust + Tokio + TOML 原生重构的网络代理与网络管理核心。

## 特性（当前真实状态见 `docs/FEATURE_MATRIX.md`）

- 原生 DNS 引擎：报文编解码、LRU + 负缓存、单飞合并、UDP/TCP/DoT/DoH/DoQ/DoH3、hosts、fakeip、规则路由、故障切换、内置 DNS 服务端、`experimental.cache_file` 缓存持久化（DNS + FakeIP + cache_id 校验）
- 配置系统：TOML、类型化解析、语义校验、环境变量覆盖、热加载 diff、sing-box JSON→TOML 转换
- 匹配引擎：域名（exact/suffix/keyword/regex）、IP CIDR、端口、规则编译、规则集（inline/local/remote）
- 数据面：SOCKS5（CONNECT + UDP ASSOCIATE）、HTTP（CONNECT/absolute-form）、mixed、direct、TUN（tun2socks，IPv4/IPv6 TCP + UDP）入站；direct/block/SOCKS5/HTTP 出站；路由规则与 selector/urltest/loadbalance 代理组
- 原生异步探针引擎：DNS/TCP/TLS/HTTP/ICMP 分阶段耗时、并发限流、优先级队列、单飞合并、P50/P95/丢包/抖动
- CLI：`anovex run|check|convert|probe|takeover`；`examples/config.toml` 可直接启动

> 已实现并端到端验证：Shadowsocks/VMess/VLESS/Trojan/Naive/AnyTLS/Hysteria2/TUIC v5（native datagram + UoT 单向流）/ShadowTLS v3/SSH/WireGuard（标准 BLAKE2s + MAC1/cookie，含独立实现字节级握手向量）/tor 出站，tcp/ws/httpupgrade/http/grpc/http2/quic（v2rayquic）传输，TUN userspace 数据面（IPv4/IPv6 TCP + UDP），DoQ/DoH3 DNS 传输，DNS 接管、Recovery Engine、REST API、Clash 兼容 API + 内置 FlClash WebUI（`/flclash/`，连接级观测与强关）、v2ray StatsService gRPC API、`experimental.cache_file` 缓存持久化、DNS 组级 strategy、DNS detour（tcp/tls/udp/https）、reverse_mapping、disable_expire、client_subnet、SRS/GeoIP/GeoSite 规则数据，以及 DNS 缓存/规则匹配/探针调度性能基准。Linux 专属能力（真内核 TUN、redirect/tproxy netfilter、resolv.conf 接管、`/proc` 进程匹配、ICMP ping socket）在非 Linux 目标返回明确 `Unsupported`，工作区可在 Windows 上完整编译（CI 有 `windows-portability` 任务）。REALITY/uTLS 的认证 tag 仍为自定义 HMAC 扩展（与 Xray 原生 AES-GCM 封口不完全互通）；REALITY 之外的上游协议均已落地。hysteria v1 已被上游移除。详见 `docs/ARCHITECTURE.md` 第 5 节。规则集已对齐 sing-box 全部格式（source/binary SRS）。未实现项在功能矩阵中标记为真实状态，不会伪装完成。

## 构建

```bash
cargo build --workspace
cargo test --workspace
```

## 目录

- `crates/anovex-common` 基础类型、网络工具、缓冲池、拨号抽象
- `crates/anovex-option` TOML 配置与校验
- `crates/anovex-match` 域名/IP/端口匹配与规则集
- `crates/anovex-dns` DNS 引擎
- `.project/` 跨会话研发状态（每次会话必须读写）
- `docs/` 架构说明（`ARCHITECTURE.md`）、参考分析、功能矩阵、协议矩阵

## 许可证

本项目为独立重写实现，参考 sing-box 的架构与行为但未复制其代码。sing-box 为 GPL-3.0；本项目在引入任何直接移植代码前必须评估许可证义务（见 `docs/LICENSE_NOTES.md`）。
