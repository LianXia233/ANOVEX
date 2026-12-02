# ANOVEX 架构

ANOVEX 是以 [sing-box](https://github.com/SagerNet/sing-box) 为唯一功能基准、用 Rust + Tokio
从底层构建的独立网络代理与网络管理核心。本文描述当前真实架构、数据流、模块依赖与客观受限项。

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
        DNS["anovex-dns<br/>引擎 / 缓存 / 多传输 / fakeip"]
        MATCH["anovex-match<br/>域名/IP/端口 / 规则集 / GeoIP"]
    end

    subgraph Base["基础层"]
        COMMON["anovex-common<br/>地址 / 拨号抽象 / 连接追踪 / 统计"]
        PROBE["anovex-probe<br/>并发探针 / P50/P95/抖动"]
        PLAT["anovex-platform<br/>DNS 接管 / 进程反查"]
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

```mermaid
sequenceDiagram
    participant E as DnsEngine
    participant RU as DnsRouter
    participant X as Exchange 传输
    participant CN as Connector
    participant OB as 出站代理
    participant U as DNS 上游

    E->>E: hosts / cache / fakeip 命中?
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

## 4. 出站协议矩阵（已实现并 e2e）

| 类别 | 已实现 |
| --- | --- |
| 基础 | direct / block / socks / http / mixed |
| 加密协议 | shadowsocks / vmess / vless / trojan / naive / anytls |
| QUIC 系 | hysteria2 / tuic v5（native datagram + UoT 单向流） |
| TLS 混淆 | shadowtls v3 |
| 隧道 | ssh（direct-tcpip） |
| 传输 | tcp / ws / httpupgrade / http / grpc / http2 CONNECT / quic（v2rayquic） |
| UDP | UoT（SS/VLESS/Trojan/VMess）、native datagram（Hysteria2/TUIC）、SSH 显式不支持 |

## 5. 客观受限项（sing-box 有基准但本环境无法完整闭环）

以下项目在 sing-box 中存在基准实现，但依赖重量级外部进程/内核能力或缺失的等价依赖栈，
在沙箱环境无法完成「实现 → 编译 → 真实 e2e」的完整闭环。均已在配置层显式拒绝或标注，
不以占位实现冒充完成。

| 项目 | sing-box 依赖 | 阻塞原因 |
| --- | --- | --- |
| TUN / redirect / tproxy | `sing-tun` + gVisor netstack | 需 `CAP_NET_ADMIN` 与 TUN 设备；沙箱不具备 |
| wireguard | `wireguard-go` + `sing-tun` + gVisor netstack | 需 userspace TCP/IP 栈桥接 SOCKS 流与 WG IP 包；无等价 Rust 栈 |
| tor | `cretz/bine/tor`（外部 Tor 进程）+ SOCKS | 沙箱无 Tor 二进制，无法真实 e2e |
| REALITY / uTLS | TLS 客户端指纹栈 | rustls 无 uTLS 指纹等价实现 |
| hysteria v1 | `transport/hysteria` | 上游 testing 分支已移除该协议目录，非当前基准 |

Clash API 的系统管理类端点（core 切换、订阅 profiles、backup、ACL、mixin）属控制面板特性，
sing-box 核心无对应语义，当前显式 501，不计入协议复刻范围。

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
