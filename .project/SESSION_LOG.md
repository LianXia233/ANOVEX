# Development Session Log

## 2026-12-02

### 本次目标
搭建 workspace 与持久化状态系统；实现 common/option/match；实现 DNS 引擎首版并编译测试通过。

### 实际完成
- 克隆并结构级分析 sing-box（1235 Go 文件 / 201708 行 / GPL-3.0），提取注册表、type 常量、规则字段、DNS 选项
- 建立 Cargo workspace（12 crate）与目录结构
- anovex-common：SocksAddr、consts、net（resolve/order_addrs/dial_tcp/bind_udp）、bufpool、stats、Dialer/DirectDialer
- anovex-option：duration/tls/transport/rule/inbound/outbound/dns/route/config/validate/load/convert
- anovex-match：domain/ip/port/rule/ruleset（含 remote 下载缓存）
- anovex-dns：name/record/message/cache/tls_client/hosts/fakeip/router/engine/server + client{udp,stream,https}
- 修复 8 个编译错误（serde_json 依赖、UdpSocket 共享、usize 截断、query 生命周期、rustls 版本切片、TTL clamp 语义、fakeip v6 分配、hosts 测试期望）

### 修改文件
crates/anovex-{common,option,match,dns}/**、Cargo.toml（workspace）

### 测试结果
`cargo build --workspace` OK；`cargo test --workspace` OK（anovex-dns 21、anovex-match 12、anovex-option 9）

### 遗留问题
协议/探针/恢复/平台/API/CLI 未实现；DNS 接管与 DoQ 未实现；无 git 提交

### 续（同一会话）
- 新增 anovex-probe：ProbeRequest/Report 分阶段计时（dns/tcp/tls/ttfb/total）、ICMP ping socket、HTTP/1.1 自研客户端、TLS 校验探测、Semaphore 并发上限、优先级队列 worker、单飞合并、历史与 P50/P95/丢包/抖动
- 新增 anovex-route：Outbound trait + 注册表、规则→出站路由（拒绝/默认）、selector/urltest/loadbalance 组
- 新增 anovex-protocol：socks5（含 UDP associate）、HTTP（CONNECT + absolute-form）、mixed、direct 入站；direct/block/socks/http 出站
- 新增 anovex-runtime：从 TOML 装配 DNS 引擎/探针/路由/入站，启动即绑定，Ctrl-C 优雅退出；修复“所有入站共享空 tag”导致按 inbound 规则失效
- 新增 anovex-cli：run/check/convert/probe；examples/config.toml 可校验并实际启动
- 测试：新增 probe 6 项、runtime e2e 5 项（含 socks 出站链路），全 workspace 62 项通过

### 续 2
- 新增 anovex-recovery：FailureKind→RecoveryAction 映射、指数/线性/固定退避、熔断+冷却、动作执行与验证、事件历史与统计；5 项测试
- 新增 anovex-platform dns_takeover：权限/后端/冲突预检、resolv.conf 字节级备份、nft 与 iptables 规则生成、应用后验证、失败自动回滚、simulate 模式；5 项测试
- CLI 新增 `anovex takeover --simulate/--rollback`，simulate 实跑输出规则

### 续 3
- 推送 GitHub 私有仓库 LianXia233/anovex（原子推送，令牌仅环境变量）
- 原生 Shadowsocks AEAD（aes-128/256-gcm、chacha20-ietf-poly1305）：EVP_BytesToKey + HKDF-SHA1、帧读写、入站/出站、e2e 测试
- OutboundStream 装箱化，代理型出站可自持分帧
- 新增 AtomDNS 参考分析（docs/reference-analysis/ATOMDNS_ANALYSIS.md）
- DNS 增强：乐观缓存 + 后台刷新、查询审计环、上游成功率统计、spawn_prewarm

### 下一步
路由目标扩展 Group(tag) + 组独立缓存；TCP/DoH 连接复用；SRS 规则集；VMess/VLESS/Trojan

## 2026-12-02 VMess 落地
- `crates/anovex-protocol/src/vmess.rs`：V2Fly AEAD 头（EAuID/ALength/AHeader、KDF 链、FNV1a、响应头）与 aes-128-gcm 标准分块读写；入站/出站与 TOML 类型化、校验、runtime 装配、TLS e2e。
- 修复响应头长度字段（写入内容总长 4，而非 0），否则客户端截断密文认证失败。
- workspace 99 项测试通过；clippy 无 error；协议矩阵更新。

## 2026-12-02 Naive 落地
- `crates/anovex-protocol/src/naive.rs` + `inbound/naive.rs`：h2 客户端/服务端、CONNECT、Basic 认证、双向桥接；TOML `type="naive"`（TLS 强制）、校验、runtime 装配、TLS e2e。
- workspace 101 项测试通过，clippy 无 error。

## 2026-12-02 AnyTLS 落地
- `protocol/anytls.rs` + `inbound/anytls.rs`：SHA-256 认证、padding0、settings/SYNACK/PSH/FIN/heartbeat 帧、服务端多流分发、客户端单流会话、TLS e2e。
- workspace 107 项测试通过，clippy 无 error。

## 2026-12-02 REST API 落地
- `anovex-api`：axum 路由 status/dns resolve/purge/audit，Bearer secret，Runtime 同步绑定监听并在 shutdown 时优雅退出；集成测试覆盖 401/200 与字段。
- workspace 108 项测试通过，clippy 无 error。

## 2026-12-02 DoT 服务端
- `anovex-dns::server` 支持 DNS over TLS（独立 TLS 监听、长度帧复用 TCP 处理）；配置 `[dns.tls]` 与校验（需 tcp=true + listen_port）；e2e 用自签证书+本地 mock UDP 上游验证应答。
- workspace 110 项测试通过，clippy 无 error。

## 2026-12-02 DoH 服务端
- `anovex-dns::doh`：RFC 8484 GET（base64url）/POST（application/dns-message），接入 DnsEngine 路由与审计；配置 `dns.doh_listen*`/`doh_path`，Runtime 同步绑定；e2e 覆盖 POST 与 GET。
- workspace 112 项测试通过，clippy 无 error。
