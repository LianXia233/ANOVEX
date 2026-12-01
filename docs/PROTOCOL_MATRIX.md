# Protocol Matrix

参考来源：`/tmp/sing-box-ref/include/registry.go`、`constant/proxy.go`（注册表与 type 常量）。

| 类别 | 协议 | 配置类型化 | 数据面 | 状态 |
|---|---|---|---|---|
| 入站 | socks / http / mixed | 是 | TCP + UDP associate | IMPLEMENTED / TESTED |
| 入站 | shadowsocks | 是 | 无 | PLANNED |
| 入站 | vmess / vless / trojan | 是 | 无 | PLANNED |
| 入站 | hysteria / hysteria2 / tuic | 是（配置） | 无 | PLANNED（依赖 QUIC） |
| 入站 | anytls / naive / shadowtls / ssh | 是（配置） | 无 | PLANNED |
| 入站 | direct | 是 | 固定目标转发 | IMPLEMENTED |
| 入站 | tun / redirect / tproxy | 是（配置） | 无 | NOT_SUPPORTED（平台权限） |
| 出站 | direct / block | 是 | TCP/UDP、拒绝 | IMPLEMENTED / TESTED |
| 出站 | socks / http | 是 | SOCKS5 / CONNECT 客户端 | IMPLEMENTED / TESTED（socks 链路） |
| 出站 | shadowsocks | 是 | 无 | PLANNED |
| 出站 | vmess / vless / trojan | 是 | 无 | PLANNED |
| 出站 | selector / urltest / fallback / loadbalance | 是 | 手动/延迟/轮询 | IMPLEMENTED（fallback 仅手动） |
| 出站 | wireguard (endpoint) / tor / ssh / shadowtls / anytls | 部分 | 无 | PLANNED |
| 传输 | tcp / tls / ws / http / http2 / grpc / quic / reality | 配置类型 | 无 | PLANNED |
| 已移除（参考项目不再支持） | shadowsocksr、wireguard outbound、dns outbound | — | — | NOT_SUPPORTED（对齐参考） |

说明：sing-box 已移除 shadowsocksr / wireguard outbound / dns outbound，本项目的转换工具会对其给出明确错误或警告，不静默丢弃。
