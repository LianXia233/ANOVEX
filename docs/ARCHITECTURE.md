# ANOVEX 架构

ANOVEX 是以 [sing-box](https://github.com/SagerNet/sing-box) 生态为主要功能参照，并参考
[Mihomo](https://github.com/MetaCubeX/mihomo) 与 [Xray-core](https://github.com/XTLS/Xray-core)
配置语义、用 Rust + Tokio 从零构建的网络代理与网络管理核心。代码独立编写、未直接复制上游源码；
上游致谢与来源透明说明见 [docs/LICENSE_NOTES.md](LICENSE_NOTES.md)。本文描述当前真实架构、
数据流、模块依赖与客观受限项。

## 1. 模块分层

```mermaid
flowchart TB
    subgraph Entry["入口层"]
        CLI["anovex-cli<br/>run/check/convert/probe"]
        API["anovex-api<br/>REST + Clash + v2ray gRPC + WebUI"]
    end

    subgraph Control["控制层"]
        OPT["anovex-option<br/>TOML 解析 / 语义校验 / JSON→TOML"]
        RT["anovex-runtime<br/>组件装配 build.rs / 生命周期"]
        REC["anovex-recovery<br/>健康检查 / 动作执行"]
    end

    subgraph Data["数据面"]
        ROUTE["anovex-route<br/>规则路由 / 代理组 / 出站注册表"]
        PROTO["anovex-protocol<br/>入站/出站 / 协议 / 传输"]
        DNS["anovex-dns<br/>Real-IP 引擎 / 缓存 / 多传输 / profile 解析器"]
        MATCH["anovex-match<br/>域名/IP/端口 / 规则集 / GeoIP"]
    end

    subgraph Base["基础层"]
        COMMON["anovex-common<br/>地址 / 拨号抽象 / 连接追踪 / 统计"]
        PROBE["anovex-probe<br/>并发探针 / P50/P95/抖动"]
        PLAT["anovex-platform<br/>DNS 接管 / 进程反查 / TUN 策略路由"]
    end

    CLI --> RT
    API --> RT
    RT --> OPT
    RT --> ROUTE
    RT --> PROTO
    RT --> DNS
    RT --> REC
    ROUTE --> MATCH
    ROUTE --> DNS
    ROUTE --> COMMON
    PROTO --> ROUTE
    PROTO --> DNS
    PROTO --> COMMON
    DNS --> MATCH
    DNS --> COMMON
    PROBE --> DNS
    PLAT --> COMMON
```

依赖方向严格自上而下：`common` 无内部依赖，`route` 不依赖 `protocol`（协议 crate 向注册表
注册出站），从而避免循环依赖。DNS detour 需要 `route` 的 `OutboundConnector`，因此 DNS 侧只
定义 `StreamConnector`/`DatagramConnector` 抽象，具体实现由 route 适配。

## 2. 连接数据流

```mermaid
sequenceDiagram
    participant C as 客户端
    participant IN as 入站 (SOCKS/HTTP/mixed)
    participant R as 路由引擎
    participant G as 代理组 (selector/urltest)
    participant O as 出站 (VMess/TUIC/...)
    participant T as 传输 (TLS/ws/grpc/h2/quic)
    participant D as 目标

    C->>IN: CONNECT / UDP ASSOCIATE
    IN->>R: MatchContext(domain/ip/port/inbound)
    R->>R: 规则集 + GeoIP + 进程匹配
    R->>G: 选择成员
    G->>O: Outbound::connect(target)
    O->>T: 协议头 + 传输封装
    T->>D: TCP / UDP / QUIC
    D-->>C: 双向原始字节流
```

## 3. DNS 查询流与 detour

节点域名解析（`dns.proxy_server_nameserver`，Mihomo `proxy-server-nameserver` 语义）是一条与主
DNS 引擎完全隔离的旁路：runtime 为每个配置实例构建一个仅直连（配置校验与运行期双重拒绝
`detour`）、独立缓存、无规则的私有引擎，只注入到该配置代理出站的拨号器（TCP 系 dialer 与
hysteria2/tuic/quic/ssh 的 `resolve_server`）。它只解析当前配置的节点服务器域名，不参与路由分流、
不服务 DNS 查询流量，因此既不存在跨配置解析泄漏，也不存在"解析节点域名需要走代理、走代理又
需要解析节点域名"的环回。节点拨号器为严格模式：无可用专用解析器或解析失败时域名解析直接失败，
不回退 `tokio::net::lookup_host` 等系统解析器；IP 字面量与 bootstrap 仍直连。配置/订阅下发时独占，
未下发时默认回退内置国内 DoH（IP 形式，免 bootstrap），`proxy_server_nameserver_fallback = false`
可关闭回退。主 DNS 引擎保持 Real-IP 语义，fake-IP 已退役。

```mermaid
sequenceDiagram
    participant E as DnsEngine
    participant RU as DnsRouter
    participant X as Exchange 传输
    participant CN as Connector
    participant OB as 出站代理
    participant U as DNS 上游

    E->>E: hosts / cache 命中? (Real-IP，无 fake-ip)
    E->>RU: 规则 → server 组
    RU->>X: exchange(query)
    alt 无 detour
        X->>U: 直连 (UDP/TCP/DoT/DoH/DoQ/DoH3)
    else 有 detour
        X->>CN: connect(server)
        CN->>OB: StreamConnector(TCP) / DatagramConnector(UDP) / OutboundConnector(DoH)
        OB->>U: 经出站隧道中转
    end
    U-->>E: DNS 响应 → 校验 → 缓存/reverse_mapping
```

## 4. 出站协议矩阵（实现状态与互操作边界）

| 类别 | 已实现 |
| --- | --- |
| 基础 | direct / block / socks / http |
| 加密协议 | shadowsocks / vmess / vless / trojan / naive / anytls |
| QUIC 系 | hysteria2 / tuic v5（native datagram + UoT 单向流） |
| TLS 混淆 | shadowtls v3（入站 + 出站，含 decoy `hmacIgnore` 忽略链、`wildcard_sni`、loopback `detour` 桥） / `vless.tls.reality` + uTLS（Chrome/Firefox/Safari 三指纹 ClientHello + 握手认证，未与 Xray 实机互通验证） |
| 隧道 | ssh（direct-tcpip） / tor（SocksPort + .onion 透传） / wireguard（标准 Noise_IKpsk2 + BLAKE2s/MAC1 握手，但数据面是应用字节流隧道而非 IP 封装） / warp（Cloudflare 设备注册 + 复用未封装 IP 的 wireguard 数据面） |
| 传输 | tcp / ws / httpupgrade / http / grpc / http2 CONNECT / quic（v2rayquic） |
| TUN 数据面 | tun2socks userspace 栈（LinuxTunDevice + MemoryTunDevice），IPv4/IPv6 TCP 终止 + UDP session 桥接 |
| UDP | UoT（VLESS/Trojan/VMess）、SS UDP、SOCKS5 出站 UDP ASSOCIATE、native datagram（Hysteria2/TUIC）；HTTP/Naive/AnyTLS/ShadowTLS/SSH/tor/wireguard 显式不支持 |
| 出站 detour | 本地 TCP bridge（`anovex-runtime/detour.rs`）：Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH 的 TCP；UDP 仅 VLESS/Trojan/VMess；单跳，组/QUIC/UDP-原生协议拒绝 |

### 4.0 出站 `detour` 的本地 TCP bridge

协议拨号器只接受具体 `TcpStream`，无法直接把另一个出站返回的流交给 TLS/WS 栈。因此 `detour`
实现为进程内 loopback bridge（`crates/anovex-runtime/src/detour.rs`）：

1. 构建期先装配无 detour 的普通出站，再为每个带 detour 的出站绑定 `127.0.0.1:0`，用 detour
   出站 `connect(原 server)`；最后把该出站构造参数中的 server 替换为 bridge 地址。
2. TLS `server_name` 始终保留配置值（或原 host 兜底），避免 SNI 变成 `127.0.0.1`。
3. bridge 随 `Runtime::shutdown()`/`Drop` 的 `CancellationToken` 停止；每条连接建立有 10s 超时。

边界：只支持单跳；组、QUIC 传输、Shadowsocks/Hysteria2/TUIC/WireGuard/WARP/独立 REALITY
在校验期拒绝；UDP 仅 VLESS/Trojan/VMess 可用（其 UDP 封装在到服务器的 TCP 流内）。

### 4.1 TUN 数据路径不变量

- `LinuxTunDevice` 以 `O_NONBLOCK` 打开 `/dev/net/tun`；无包可读时立即返回 `None`，否则
  `drain_device` 会占住任务，使 `pump_outbound` / `pump_udp` 永远收不到回包。
- 每次 `write()` 只写一帧。TUN 设备把一次写视为一个 IP 包，多个回包拼接会被内核判为畸形帧并丢弃。
- TCP 按配置 MTU 推导 MSS（IPv4 扣 40、IPv6 扣 60，clamp 536..65535），MSS 选项只在本端
  SYN 段发出；UDP 载荷上限按 MTU 扣除 IP/UDP 头（IPv4 28、IPv6 48），超限直接丢弃，
  避免 DF 帧超过 MTU 后在内核侧静默消失。
- 设备 `open()` 自行设置 MTU、地址、`IFF_UP` 与 `rp_filter=0`，并通过最小 rtnetlink 实现安装
  `default dev <tun> table N` 与 `fwmark → table` 规则；`auto_route` 默认开启，可用
  `route_table` / `route_mark` / `route_rule_priority` 覆盖（默认 105 / `0x163` / 105）。
  `Drop` 时移除规则，因此进程重启或设备重建后数据路径自愈，不依赖外部脚本。

## 5. 客观受限项（诚实边界，非功能缺失）

sing-box 基准内的全部协议/传输/平台模块均已实现并通过编译、单测与 e2e。下列条目是**实现已完成但存在互通/环境边界**的部分，均已在代码与文档中显式标注，不以占位冒充完成：

| 项目 | 实现状态 | 边界说明 |
| --- | --- | --- |
| TUN / redirect / tproxy | tun2socks userspace 栈已实现（IPv4/IPv6 TCP 握手 + UDP session + 出站桥接 e2e）；非阻塞读、逐帧写、MSS/MTU 分段与进程内 rtnetlink 策略路由已接线；redirect/tproxy 透明入站已实现并接线到 router（TCP SO_ORIGINAL_DST / TPROXY 本地地址，UDP IP_RECVORIGDSTADDR） | 真内核 TUN 设备需 `CAP_NET_ADMIN`；沙箱用 MemoryTunDevice 验证数据面。redirect TCP 已在隔离 netns 用真 iptables REDIRECT 端到端验证；TPROXY 绑定已验证但本沙箱缺 `xt_TPROXY` 内核模块无法做完整转发；netfilter 规则由 `anovex_platform::transparent::plan_rules` 生成（需特权安装）。非 Linux 目标编译为显式 `Unsupported` |
| wireguard | 标准 WireGuard 线格式：BLAKE2s-256/HMAC-BLAKE2s KDF、148B initiation/92B response、MAC1 + MAC2/cookie、ChaCha20-Poly1305 传输；**数据面不封装 IP，直接把应用字节流作为 transport payload** | 已用独立实现生成的字节级握手向量验证 initiation/response/chain key/transport keys 完全一致；但无法与 wg-quick / Cloudflare WARP 边缘互通，只能用于自有对端实验（TD-022）；本端不主动发 cookie reply |
| REALITY / uTLS | 手写 TLS1.3 ClientHello 三指纹 + REALITY 握手认证/密钥调度，10 单测 | 认证 tag 为自定义 HMAC 扩展、仅 SHA256 套件 0x1301/0x1302，与 Xray 原生 AES-GCM 封口不完全互通 |
| Geo 分流 | `geoip` / `geosite` 规则与 legacy `.dat` 解析已实现；内核托管缺库下载与周期刷新 | `path` 可省略（相对路径按配置目录解析）；缺库时按 `download_url` → `download_urls` → 内置 gh-proxy 加速镜像 → ghfast → jsDelivr/raw → v2fly 上游 releases 直连下载，protobuf 校验后原子落盘，`update_interval` 默认 24h 刷新磁盘文件；全部源失败时规则不命中并落入 `final`，启动告警（递归检查路由/DNS/嵌套规则） |
| tor | SOCKS5→Tor SocksPort + .onion 域名透传 e2e | Tor 进程监管交外部 supervisor（executable_path/torrc 配置对齐） |
| hysteria v1 | — | 上游 testing 分支已移除该协议目录，非当前基准 |

Clash API 系统管理类端点已赋予 ANOVEX 核心内真实语义（鉴权轮换、配置导出/混合、ACL 强关、profiles 快照、mode 切换、核心信息），不再是 501 占位。

## 5.1 跨平台构建

Linux 专属能力（`LinuxTunDevice`、`/proc` 进程反查、ICMP ping socket、resolv.conf/nftables
接管）均以 `cfg(target_os = "linux")` 隔离；进程反查与 ICMP ping socket 在 Android 同样可用
（`cfg(any(target_os = "linux", target_os = "android"))`），TUN/DNS 接管在 Android 编译为显式
`Unsupported`（需要 VpnService/特权，由宿主 App 提供）。非 Linux 目标编译出同一套 API，运行到
这些能力时返回明确的 `Unsupported`，而不是编译失败或静默直连。CI 同时执行：
`windows-portability`（windows-latest clippy `-D warnings`）与 `cross-compile` 矩阵
（`x86_64-pc-windows-gnu`、`aarch64-linux-android` 的 `cargo check --workspace`）。

## 5.2 配置转换、订阅导入与内置 WebUI

`anovex-option/src/mihomo.rs` 提供 Mihomo/Clash YAML → ANOVEX TOML 的纯 Rust 转换（无外部
二进制依赖），CLI 侧 `anovex convert --format mihomo` 与 `anovex import <url|file>` 复用同一条
管线：读取（HTTP(S) 订阅 / 本地文件）→ 自动识别（YAML 或 sing-box JSON）→ 可选 base64 订阅
解码 → 转换 → `Config::parse_str` 强制校验 → 原子写盘。已支持 `rule-providers`（`http`/`file`/
`inline`，`yaml`/`text`/`srs`）与 `AND`/`OR`/`NOT` 逻辑规则；未实现项（SSR/snell/hysteria v1、
`.mrs` 等）和 legacy `fake-ip` 逐条输出 warning 并跳过，不静默丢弃。

内置 WebUI 由 `experimental.clash_api` 驱动，静态资源通过 `include_dir` 编译进二进制。
未显式配置 `external_controller` 时默认监听 `127.0.0.1:9090`（高位端口，无需 root），
浏览器打开 `http://127.0.0.1:9090/anovex/` 即可；REST/WS API 位于 `/anovex/api/*`。

## 6. 性能基准

探针引擎还支持 HTTP 下载/上传吞吐测量（`Check::Throughput`）：GET body 读取耗时与独立连接
POST payload 写入耗时分别换算为 bytes/sec，写入 `ProbeReport.download_bps/upload_bps`。

`benches/` 下提供 criterion 基准，覆盖 DNS 缓存插入/热查/乐观过期/LRU 压力、`DomainMatcher`
与 `CompiledRuleSet` 规则匹配、探针报告聚合（P50/P95/丢包/抖动）与调度辅助。

```bash
cargo bench -p anovex-dns --bench dns_cache
cargo bench -p anovex-match --bench rule_match
cargo bench -p anovex-probe --bench probe_sched
```
