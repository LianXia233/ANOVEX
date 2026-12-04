# Technical Debt

- TD-001 anovex-dns 依赖中 hex/bytes/url/ipnet 部分未使用，需清理（clippy 告警）
- TD-002 Stream 枚举手写 AsyncRead/AsyncWrite，未做 poll_write_vectored 优化
- TD-003 DNS 引擎的失败切换是“主 server + 其它轮询”，未实现 per-server 健康评分
- TD-004 server.rs 截断逻辑未处理 EDNS OPT 记录必须保留的细节（当前保留 header/question 与尽量多 answer）
- TD-005 配置热加载只有 diff，没有“应用+失败回滚”执行器
- TD-006 ~~anovex-recovery / anovex-platform / anovex-api 仍是占位~~ 已解决：recovery 动作真实接线、platform DNS 接管 + /proc 进程数据源、api REST 端点均落地；anovex-route 的 fallback 仍只实现手动选择
- TD-009 代理链无环检测：配置错误（hop 未按 inbound 分流）会导致递归连接，仅靠日志暴露
- TD-010 ~~urltest 只测成员端点 TCP 延迟，未通过代理隧道测真实请求延迟~~ 已解决：`UrlTestGroup` 配置 `url` 后经各成员出站隧道真实发起 HTTP 探测并计算端到端 RTT
- TD-011 ~~socks 出站 UDP associate 未实现~~ 已解决：OutboundUdp 抽象 + SOCKS/SS UDP 关联 + UoT 全链路 e2e；HTTP 出站仍无 UDP
- TD-012 字节统计（bytes_up/down）未接入 relay
- TD-007 规则集 remote 下载无 ETag/If-Modified-Since 条件请求
- TD-008 ~~未实现 process/user 平台相关匹配器的数据源~~ 已解决：Linux `/proc` socket inode → pid → comm/exe/uid 只读反查并注入路由上下文，process_name/process_path/user_id 真实命中 e2e；package/wifi/接口/网络类型数据源仍未落地

- TD-013 WireGuard 仅消费对端 cookie reply，本端不主动生成 cookie reply（抗 DoS 的 cookie 机制未实现）；普通握手与互操作不受影响。
- TD-014 入站 shadowtls / ssh 未实现（PROTOCOL_MATRIX 标为 PLANNED）；入站 hysteria2 / tuic v5 与出站方向均已实现并 e2e。
- TD-015 Windows CI 仅跑 clippy，不跑测试；Windows 下 TUN/ICMP/接管为显式 Unsupported，测试仅在 Linux 覆盖。Windows 本地已用 `cargo test --workspace -j 2` 全量验证（286 项）。
- TD-016 DoH 服务端未记录客户端 IP（axum ConnectInfo 接入），DoH 入站查询暂不参与按客户端分流；UDP/TCP/DoT 已支持。
- TD-017 AtomDNS 路由学习（直连/代理/无 A/无 AAAA 记忆 + TTL）未实现；DoT/TCP 上游 keep-alive 连接池复用未实现（DoQ/DoH3/DoH(reqwest) 已复用）。
- `TD-018` Mihomo 转换未覆盖：`SSR`/`snell`/`hysteria` v1/`.mrs` 二进制 rule-provider/`vless REALITY` 参数 —— 转换时逐条 warning 跳过，不生成无效配置（`rule-providers` `yaml`/`text`/`srs` 与 `AND`/`OR`/`NOT` 逻辑规则已补齐）。
- TD-019 已解析但未实现的配置字段（domain_strategy/bind_interface/udp_over_tcp 等）目前在校验期显式拒绝；实现后需同步移除拒绝并补 e2e。入站 sniff（明文/透明入站）、VLESS `packet_encoding = "xudp"` / `xtls-rprx-vision` / `tls.reality` + `tls.utls`、Shadowsocks-2022 + SIP003、VMess `chacha20-poly1305` / `none` / `zero`、Hysteria2 端口跳跃、TUIC `udp_over_stream` / `zero_rtt_handshake`、TUN `auto_route` / `route_table` / `route_mark` / `route_rule_priority` 均已实现并解除拒绝；TUN 数据面 sniff 仍未实现，保持显式拒绝。
- TD-020（已关闭）GeoIP / GeoSite `.dat` 缺库自动下载已落地：内核按用户镜像 → 内置 CDN/上游顺序直连下载、校验后原子落盘，默认 24h 刷新；`update_interval = "0s"` 可关闭。若全部源失败仍落入 `final` 并告警。
- TD-021 legacy fake-IP 仍保留配置字段兼容识别与跳过告警；待下游配置清理完成后可移除兼容层。
