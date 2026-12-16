# ANOVEX 交接说明（Handoff）

> 仓库：<https://github.com/LianXia233/ANOVEX>（分支 `master`）
> 许可证：`GPL-3.0-or-later`。代码独立编写、未直接复制上游源码；配置语义与线格式参考 sing-box 等项目，来源与致谢见 `docs/LICENSE_NOTES.md`。

---

## 1. 项目目标与硬约束

以 `SagerNet/sing-box`、`MetaCubeX/mihomo` 与 `XTLS/Xray-core` 生态为功能参照，使用 **Rust + Tokio + TOML** 从零构建一个生产级的网络代理与网络管理核心（代码独立编写、未直接复制上游源码，来源与致谢见 `docs/LICENSE_NOTES.md`）：

1. **原生 DNS 引擎**：报文编解码、缓存/乐观刷新/持久化、Real-IP 分流、全 6 种传输（UDP/TCP/DoT/DoH/DoQ/DoH3）及其 `detour`、按配置隔离并严格直连的节点专用 `proxy_server_nameserver`；legacy fake-ip 已退役。
2. **平台 DNS 接管**：Linux `nftables` / `iptables` 事务式接管（权限/后端探测、字节级备份、回读验证、失败回滚、`--simulate`）。
3. **原生异步网络探针**：DNS / TCP / TLS / HTTP / ICMP 分阶段计时、HTTP 吞吐测量、并发限流、单飞合并与统计。
4. **完整协议栈、路由与自愈**：主流入站/出站/传输层、规则与规则集（JSON/SRS/GeoIP/GeoSite）、代理组与自愈引擎。
5. **诚实边界**：禁止 TODO 占位、假数据、静默忽略未实现字段；未实现项在校验期或 API 显式报错。
6. **工程门禁**：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、GitHub Actions（`actions/checkout@v7`、`upload-artifact@v7`、`download-artifact@v8`）全绿。

---

## 2. 技术形态与工作区

- **Cargo Workspace（12 Crates）**：`anovex-common`、`anovex-option`、`anovex-match`、`anovex-dns`、`anovex-probe`、`anovex-route`、`anovex-protocol`、`anovex-runtime`、`anovex-recovery`、`anovex-platform`、`anovex-api`、`anovex-cli`。
- **CLI 入口（`anovex`）**：`run`（支持 `--supervise` 监管自动重启）、`check`、`convert`（`auto` / `singbox` / `mihomo`）、`import`（本地/订阅 URL/base64）、`probe`、`takeover`。
- **配置与装配**：TOML 严格类型化解析与语义校验（`anovex-option`），`Runtime::start(&Config)` 在 `anovex-runtime` 完成全组件装配与生命周期管理。

---

## 3. 已完成并验证的能力

### 3.1 配置、路由与匹配
- TOML 全量结构校验、环境变量覆盖（`ANOVEX_SECTION__FIELD`）、热加载 diff（`load.rs`）+ `ReloadConfig` 恢复动作。
- Mihomo/Clash YAML 转换器（`mihomo.rs`）与 `anovex import` 订阅导入（强制校验后落盘，不支持项逐条 warning）；订阅中的 `GEOIP`/`GEOSITE` 国内外分流默认忽略，固定使用 anovex 本地 `GeoIP.dat`/`GeoSite.dat` 内核分流规则。
- 域名 / IP / CIDR / 端口 / 网络 / 入站 / Linux `/proc` 进程与 UID（`process_name` / `process_path` / `user_id`）匹配。
- 规则集支持 `inline` / `local` / `remote`（JSON source + sing-box 二进制 **SRS**）与 legacy `geoip.dat` / `geosite.dat`；`[route.geoip]` / `[route.geosite]` 的 `path` 可省略（相对路径按配置文件目录解析），内核在缺库时按 `download_url` → `download_urls` → 内置 gh-proxy 加速镜像 → ghfast → jsDelivr/raw → v2fly 上游 releases 顺序直连下载、protobuf 校验后原子落盘，默认每 24h 刷新；全部源失败时规则不命中并落入 `final`，启动日志告警。
- 代理组：`selector`、`urltest`（支持真实穿透隧道 HTTP 测速）、`fallback`（手动）、`loadbalance`（轮询）；三类可选组均委托成员 `connect_udp_session()`，UDP 不再报 `does not support UDP sessions`。

### 3.2 DNS 引擎
- 报文编解码、压缩指针、EDNS0、EDNS Client Subnet（RFC 7871）、截断。
- LRU + 负缓存 + 乐观刷新（可配 `optimistic.interval`）+ 单飞合并 + `disable_expire` + `reverse_mapping` + `experimental.cache_file` 原子持久化；默认 Real-IP DNS，legacy `fakeip` 配置跳过并告警。
- 客户端与服务端：UDP / TCP / DoT / DoH（RFC 8484 GET/POST）/ DoQ / DoH3；**全部 6 种上游传输支持 `detour`**，但节点专用解析器禁止 detour。
- `dns.proxy_server_nameserver`：专用于解析当前配置出站节点域名的直连隔离解析器，支持 Mihomo URL 字符串与表格双格式；配置/订阅下发时独占，未下发时默认回退内置国内 DoH，`proxy_server_nameserver_fallback = false` 可关闭。节点拨号器严格模式，无可用解析器或解析失败时域名解析直接失败，不回退系统解析器。
- 审计环 + 上游统计 + 热门域名排名 + `[dns.prewarm]` 预热任务 + 按客户端 IP（`source_ip_cidr`）分流。

### 3.3 协议与传输栈
- **入站**：`socks`（TCP + UDP associate，15s 握手超时）、`http`（CONNECT + absolute-form，15s 握手超时）、`mixed`、`direct`、`shadowsocks`（经典 AEAD + 0-RTT 首包粘包保留 + UDP）、`trojan`、`vless`、`vmess`（AEAD：`aes-128-gcm` / `chacha20-poly1305` / `none` / `zero`，与 sing-vmess 对拍）、`naive`、`anytls`、`hysteria2`、`tuic` v5、`tun`（Linux `smoltcp` IPv4/IPv6 TCP + UDP，非阻塞读/逐帧写/MSS 分段，进程内 rtnetlink 策略路由自愈）、`redirect` / `tproxy`（Linux）。
- **出站**：`direct`、`block`、`socks5`（仅 TCP，UDP ASSOCIATE 未实现）、`http`、`shadowsocks`（经典 AEAD + **Shadowsocks-2022 `2022-blake3-*` TCP/UDP** + 原生 **SIP003 `v2ray-plugin` / `obfs-local`**）、`trojan`、`vless`（**`xtls-rprx-vision`** + **XUDP `CMD_MUX`** + **`tls.reality` 兼容实现（未实机互通）** + **`tls.utls`**）、`vmess`（`aes-128-gcm` / `chacha20-poly1305` / `none` / `zero`）、`naive`、`anytls`（每连接单流，未复用会话）、`hysteria2`（含 **`server_ports` / `hop_interval` 端口跳跃**）、`tuic` v5（native / UoT / **`udp_over_stream`** / **`zero_rtt_handshake`**）、`shadowtls` v3、`ssh`、`tor`、`wireguard`（标准 BLAKE2s/MAC1/cookie 握手；数据面不封装 IP）、`warp`（设备注册 + 复用上述数据面）；独立 `reality` 出站校验期拒绝。出站 `detour` 由本地 TCP bridge 实现（Socks/HTTP/VLESS/Trojan/VMess/Naive/AnyTLS/ShadowTLS/SSH，单跳）。
- **传输层**：`tcp`、`tls`、`ws`（RFC 6455）、`httpupgrade`、`http`（HTTP/1.1 streaming）、`grpc`、`http2`（CONNECT）、`quic`（v2rayquic）、`reality` + `utls`（`chrome` / `firefox` / `safari`）。

### 3.4 API、WebUI 与自愈
- **REST API**：`/status`、`/dns/resolve`、`/dns/purge`、`/dns/audit`（Bearer 鉴权）。
- **Clash 兼容 API + 内置 ANOVEX WebUI**：默认监听 `127.0.0.1:9090`，`/anovex/` 静态页面 + `/anovex/api/*` + `/ws`；支持连接级字节观测与强关、`/auth/refresh` 密钥轮换、订阅导入/后台定时自动更新与 `Subscription-Userinfo` 流量解析、配置备份恢复（路径遍历隔离）、设置页「允许不安全连接（`allowInsecure`）」全局开关、DNS 引擎观测视图、WARP 工具页与 `--supervise` 自动重启。
- **v2ray StatsService gRPC API**：`experimental.v2ray_api`（`GetStats` / `QueryStats` / `ListStats`）；可选 `secret`（非环回 `listen` 必填，RPC 需 `authorization: Bearer <secret>` 或 `x-anovex-secret`）。
- **控制面访问策略**：Clash API 要求 `Host` 为 IP 字面量或 `localhost`（域名 Host 需携带有效 secret），`Origin` 主机须与 `Host` 一致（跨端口放行）；`clash_api` 绑非环回且未配 `secret` 时首次启动自动生成并持久化到配置目录旁 `anovex-api.secret`（0600），`/auth/refresh` 轮换同样落盘。订阅导入默认拒绝内网/保留地址（`ANOVEX_ALLOW_PRIVATE_SUBSCRIPTION=1` 可放行内网自建源）。
- **自愈引擎（`anovex-recovery`）**：`SwitchOutbound` / `SwitchDnsServer` / `RestartDnsServer` / `ResetConnectionPool` / `FlushDnsCache` / `ReloadConfig` 真实接线执行。

---

## 4. 当前已知边界（诚实清单）

| 模块 | 当前边界 / 未实现项 | 处理方式 |
|---|---|---|
| 入站协议 | `shadowtls` / `ssh` 入站 | 矩阵标记 `PLANNED`（仅出站已实现） |
| 历史协议 | `hysteria` v1、`shadowsocksr` | 上游已移除，`NOT_SUPPORTED` |
| 平台能力 | Linux `TUN` / `redirect` / `tproxy` / DNS 接管 | 需 Linux + 特权/内核模块，非 Linux 显式返回 `Unsupported` |
| TUN 数据面 | TUN `sniff` | 暂不支持，校验期显式拒绝（明文/透明入站默认支持 sniff） |
| Geo 分流 | 所有镜像/内置源均无法下载或校验 `.dat` | `geoip` / `geosite` 规则不命中，流量落入 `final`；启动日志逐源告警，内核不阻断启动 |
| DNS | legacy `fakeip` | 引擎已退役假 IP；配置中的 fakeip 服务器/规则仅兼容识别，运行时跳过并告警 |
| 匹配数据源 | 网络接口 / 网络类型匹配器 | 缺平台数据源，仍为 `PLANNED` |
| Mihomo 转换 | `SSR` / `snell` / `hysteria` v1 / `.mrs` | 逐条 warning 跳过，不静默丢弃（`rule-providers` `yaml`/`text`/`srs` 与 `AND`/`OR`/`NOT` 已支持） |
| WireGuard | IP 封装数据面 | 仅握手/加密报文为标准实现，应用字节流直接作为 transport payload；不能与 wg-quick/Cloudflare 边缘互通（TD-022） |
| WireGuard | Cookie reply 主动签发 | 仅消费对端 cookie reply，普通握手不受影响 |
| SOCKS5 出站 | UDP ASSOCIATE | 未实现（`NotSupported`）；Shadowsocks/VLESS/Trojan/VMess 的 UDP 与 Hysteria2/TUIC native UDP 可用 |

---

## 5. 关键实现约定（接手必读）

- TOML 表顺序：`[[inbounds.users]]` 之后的键都属于该 user；`tls` 等父级字段必须前置。
- 所有代理出站返回 `Box<dyn anovex_route::outbound::OutboundStream>`。
- `OutboundTarget::resolve` 的 DNS 参数是 `Option<Arc<DnsEngine>>`，用 `.as_ref()`，不要 `.as_deref()`。
- `[recovery]` 的退避参数必须 `> 0`。
- TUN：`auto_route` 默认开启，由进程自己安装 `fwmark` 策略路由（默认 table 105 / mark `0x163` / priority 105）；外部脚本接管路由时应显式关闭。
- VMess：请求头 ATYP 用 `IPv4=1 / Domain=2 / IPv6=3`，KDF 为嵌套 HMAC，chunk 长度字段为密文长度（含 16 字节 tag），响应头惰性读取并校验 `V`。
- Geo 分流：优先使用内核注入的 `GeoIP.dat` / `GeoSite.dat` 分流规则；`[route.geoip.path]` / `[route.geosite.path]` 指向实际 `.dat`（可省略，按配置目录解析），缺库时内核自动下载并校验，全部失败才落入 `final`（启动告警）。可配置 `download_urls` 指定稳定加速源，`update_interval` 控制刷新周期。
- `Config::parse_str` 内部已执行语义校验；测试 cwd 为 crate 目录，证书路径写作 `tests/data/cert.pem`。
- 提交身份须为 `LianXia233 <49828512+LianXia233@users.noreply.github.com>`；不提交任何令牌，push 使用临时 token URL。

---

## 6. 验收命令

```bash
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -j 2
./target/debug/anovex check examples/config.toml
./target/debug/anovex takeover --simulate
```

---

## 7. 相关文档索引

- 概览与使用：[README.md](README.md)、[CHANGELOG.md](CHANGELOG.md)、[ROADMAP.md](ROADMAP.md)
- 架构与矩阵：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)、[docs/PROTOCOL_MATRIX.md](docs/PROTOCOL_MATRIX.md)、[docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md)、[docs/LICENSE_NOTES.md](docs/LICENSE_NOTES.md)
- 状态系统：[`.project/PROJECT_STATE.md`](.project/PROJECT_STATE.md)、[`.project/QUALITY_STATUS.md`](.project/QUALITY_STATUS.md)、[`.project/DEBT.md`](.project/DEBT.md)、[`.project/SESSION_LOG.md`](.project/SESSION_LOG.md)
