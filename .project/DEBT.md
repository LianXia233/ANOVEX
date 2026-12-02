# Technical Debt

- TD-001 anovex-dns 依赖中 hex/bytes/url/ipnet 部分未使用，需清理（clippy 告警）
- TD-002 Stream 枚举手写 AsyncRead/AsyncWrite，未做 poll_write_vectored 优化
- TD-003 DNS 引擎的失败切换是“主 server + 其它轮询”，未实现 per-server 健康评分
- TD-004 server.rs 截断逻辑未处理 EDNS OPT 记录必须保留的细节（当前保留 header/question 与尽量多 answer）
- TD-005 配置热加载只有 diff，没有“应用+失败回滚”执行器
- TD-006 anovex-recovery / anovex-platform / anovex-api 仍是占位；anovex-route 的 fallback 只实现手动选择
- TD-009 代理链无环检测：配置错误（hop 未按 inbound 分流）会导致递归连接，仅靠日志暴露
- TD-010 urltest 只测成员端点 TCP 延迟，未通过代理隧道测真实请求延迟
- TD-011 socks 出站 UDP associate 未实现；HTTP 出站无 UDP
- TD-012 字节统计（bytes_up/down）未接入 relay
- TD-007 规则集 remote 下载无 ETag/If-Modified-Since 条件请求
- TD-008 未实现 process/user/package/wifi 等平台相关匹配器的数据源（匹配器本身在 anovex-match 中未落地）
