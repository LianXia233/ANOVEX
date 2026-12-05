# 许可证与来源说明

ANOVEX 的架构设计、配置语义与协议线格式在实现过程中参考了多个优秀的开源项目。为保持来源透明，本章节集中说明本项目的许可立场、参考范围与致谢，避免在各处重复表述。

## 1. 本项目的许可立场

- 本工作区全部代码以 **GPL-3.0-or-later** 分发，根目录附有 GPL-3.0 全文 `LICENSE`。
- 本项目所有代码均为独立编写的实现，**未直接复制上游项目的源代码**。参考集中在公开的设计理念、配置字段语义、行为约定与公开协议规范层面；因此当前状态下不继承上述上游项目的源码版权义务。
- 若后续确需直接移植某段上游代码（例如特定算法或线格式实现），必须：
  1. 在对应源文件保留原版权与许可证声明；
  2. 在本文档「直接移植清单」登记文件、来源与许可证；
  3. 重新评估整体项目的许可证兼容性（含 GPL 家族的传染性条款）。

### 直接移植清单

当前为空。如有新增，按上节三条要求登记。

## 2. 上游致谢

ANOVEX 从下列项目中受益良多，在此致以谢意。下列项目按其各自许可证独立分发，版权归各自作者与组织所有；列出它们不代表本项目复制或使用其源码。

| 上游项目 | 仓库 | 许可证 | 本项目参考范围 |
|---|---|---|---|
| sing-box | [SagerNet/sing-box](https://github.com/SagerNet/sing-box) | GPL-3.0（Copyright © 2022 nekohasekai） | 架构分层、配置字段语义、规则与 DNS 选项约定、线格式行为对照 |
| mihomo（Clash.Meta） | [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) | GPL-3.0 | Clash 配置与 API 兼容语义、`proxy-server-nameserver` 等字段语义 |
| Xray-core | [XTLS/Xray-core](https://github.com/XTLS/Xray-core) | MPL-2.0 | VLESS / REALITY 线格式与互通行为对照 |
| AtomDNS | [jasonxtt/atomdns](https://github.com/jasonxtt/atomdns) | GPL-3.0 | DNS 工程能力集与观测维度对照（缓存落盘、预热、乐观刷新、审计统计） |
| v2ray-core / V2Fly | [v2fly/v2ray-core](https://github.com/v2fly/v2ray-core) | MIT | VMess 请求头、KDF 与分块长度的公开协议规范对照 |

## 3. 公开协议规范

部分实现直接依据公开标准与文档，独立于任何单一项目：

- DNS：RFC 1035 / 3596 / 6891（EDNS0）/ 7858（DoT）/ 8484（DoH）/ 9250（DoQ）/ 7871（EDNS Client Subnet）
- SOCKS5：RFC 1928；HTTP CONNECT：RFC 7231
- Shadowsocks AEAD、SS-2022、WireGuard、TUIC v5、Hysteria2、REALITY 等公开协议文档
