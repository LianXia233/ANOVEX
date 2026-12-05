# 后端能力 ↔ WebUI 对齐审计（2026-12-05）

范围：本仓库 `crates/anovex-api`（REST + WebUI 静态资源）与 `crates/anovex-option`（配置模型）。
方法：逐字段比对 TOML 选项与其读取者、逐个 REST 路由与前端调用点（`webui/js/api.js` 及 `views/*.js`），并对 3 处可疑行为在实机/本地实例上用 curl 复现。

## 结论速览

| 级别 | 数量 | 含义 |
|---|---|---|
| P0 | 5 | 会拒绝合法保存、写入配置却不生效，或能清空既有配置 |
| P1 | 12+ | 后端已有能力但没有任何 UI 入口；端点注册后无人调用 |
| P2 | 6 | UI 只读/半只读，需要走「配置 → 原文编辑」 |

已修复 2 项 P0（见文末提交），其余为待决策项。

## P0 · 已修复

1. **DNS 原生配置无法保存**。页面把未填写的可选项作为 `null` 提交，而 `dns_json_to_toml` 对 `Null` 直接报错，整次保存 400 `null 不能写入 TOML`。实机默认配置里 `client_subnet / doh_listen / tls` 等本就为空，因此"改一项就保存失败"。
   修复：转换时跳过 `null`（`webui_ext.rs` 的 `dns_json_to_toml`），前端 `collectForm` 同时剔除空值。
   验证：`PUT /anovex/api/dns/raw {"dns":{"strategy":"prefer_ipv4","client_subnet":null,…}}` 由 400 变为 `{"ok":true,"restartRequired":true}`。

2. **TUN 协议栈（设置页）是伪控件**。UI 提供 `mixed / gvisor / system`，内核 `validate.rs` 只接受 `gvisor | userspace`；且 `PUT /config` 只校验 `tunStack` 从不落盘，创建 TUN 入站时写死 `stack = "userspace"`，回读默认值又是 `mixed`，于是开关一开该行就是空白。
   修复：值域收敛为 `userspace / gvisor`；`tunStack` 写入现有 TUN 入站（无 TUN 时返回 warning、不触发重启）；新建 TUN 时采用所选栈；后端默认回读改为 `userspace`；前端遇到未知值追加“（内核不支持）”选项而不是留空。
   验证：`{"tunStack":"system"}` → 400 明确拒绝；`{"tunStack":"gvisor"}`（TUN 未启用）→ `warnings:["TUN 未启用…"]`、`restartRequired:false`。

## P0 · 待修

3. **「DNS 进阶 → 启用 DNS 引擎」会删掉原生配置**。关闭时后端删除 `servers / groups / rules / final / listen / listen_port / doh_listen*`（`webui_ext.rs:1743`），原生页辛苦配的上游、分组、分流规则被整体清空；而"是否启用"是从"有没有服务器或监听端口"反推的（`ui_dns` 的 `enable`），关掉后重开页面又会显示为开，属于开关状态与存储语义不一致。
   建议：给 `DnsOptions` 增加真实 `enable` 字段（内核按它决定是否启动监听），关闭只停监听、不动服务器定义；或不提供该开关，用「局域网 DNS 接管」表达同一意图。

4. **「配置混入 (Mixin)」不参与任何生效路径**。后端只把文本存进内存（`system.rs` `mixin_set`），唯一消费者是 `GET /configs/backup` 的导出合并；`profiles.rs` 与 runtime 从不读取，重启即丢。页面文案却写"保存后在下次启用/更新订阅时生效"。
   建议：apply/import 时把 overlay 深合并进订阅文本并持久化到 `mixin.toml`；短期至少改文案为"仅用于导出预览"。

5. **设置页两个字段可能静默无效**。`mixedPort` 只改 `type = "mixed"` 的入站，`allowLan` 只改 `mixed|socks|http`；当前配置若没有这些入站（例如只有 redirect/tproxy），保存仍返回成功并要求重启，实际什么都没变。
   建议：与 `allowInsecure` 一致，改动未命中目标时返回 `warnings`。

## P1 · 后端有能力、UI 无入口

闲置端点（已注册、前端 `api.js` 有封装或完全没有调用）：

| 端点 | 能力 | 现状 |
|---|---|---|
| `GET /auth/status`、`POST /auth/refresh` | 轮换 API 密钥 | 无调用 |
| `GET /configs/backup` | 合并 mixin 后的配置导出 | 无调用（备份页走 `/backup` 归档） |
| `GET /dns/audit` | 缓存命中审计 | 无调用（`/dns/upstreams` 已含同指标） |
| `GET /core/capabilities` | 能力矩阵 | `api.js` 有封装，无视图使用 |
| `GET /probe/capabilities` | 探测能力清单 | 同上 |
| `POST /acl`、`DELETE /acl/{id}` | 连接级 ACL 标注 | 无调用（「访问控制」页用的是另一套 `/proxy/acl` 透明代理 ACL，两者同名不同义） |

无 UI 的已实现配置段（只能改订阅原文/配置文件）：

- `testing.*`：`enabled/interval/test_url` 作为 urltest 默认值真实消费；`test_dns/test_tcp/...`、`degraded_rtt_ms`、`unhealthy_loss_ratio` 无实现，校验期显式拒绝；`parallelism/timeout/history_capacity` 由探针消费。
- `recovery.*`：重试次数、退避、熔断阈值、恢复项（`build.rs:134`）。
- `experimental.cache_file.*`：DNS 缓存持久化、`cache_id`、flush 间隔（`runtime/lib.rs:53`）。
- `experimental.v2ray_api.*`：StatsService gRPC（`runtime/lib.rs:292`）。
- `experimental.clash_api.*`：`external_controller`、`transparent_hook`、`external_ui`（`runtime/lib.rs:189`）。
- `log.*` 除 `level` 外的 `format / output / timestamp / disabled`。
- `route.rule_set`：本地/远程/内联规则集只能读，不能增删改（规则页只列已存在项）。
- 入站/出站全类型编辑（socks/http/ss/trojan/vless/vmess/hysteria2/tuic/naive/anytls/tun/redirect/tproxy）——设计上交给订阅与原文编辑。

说明：`route.auto_detect_interface / default_interface / default_mark / find_process*` 等字段在校验期被显式拒绝（`validate.rs` 诚实边界），不算 UI 缺口。

## P2 · 语义/一致性风险

6. **同一份 DNS 被两个页面双向改写**。「DNS 进阶」用 mihomo 风格字段（`nameserver / direct-nameserver / nameserver-policy`），「DNS 原生配置」用 `DnsOptions`。回读映射靠标签前缀猜（`mod.rs:619`：`fb*`/`*fallback*` 视为回退，`direct*`/`*cn*` 视为国内），自定义标签的服务器在进阶页里会错位或消失。
7. **`ipv6` 与 `ipv6Mode` 语义重叠**：同时提交时 `mode=off` 覆盖 `ipv6=true`，两个控件互相打脸。
8. **设置页勾选 TUN 会顺带切换透明代理模式**：保存 `tun=true` 时后端调用 `save_transparent_mode("tun")`，原本的 `both` 被静默改掉。
9. **规则页只读**：能看到命中计数与 provider，但不能新增/排序/禁用规则（需原文编辑）。
10. **WARP 页只生成 TOML 片段**供复制，不落配置——文案已说明，但和"一键启用"的直觉有落差。
11. **`/proxy/acl` 的执行者是外部 hook 脚本**（`transparent_hook` → `/usr/libexec/anovex/proxy-rules.sh`，脚本确实读取 `/etc/anovex/acl.json`）。但 hook 缺失时接口仍返回 `ok:true, applied:false`，页面只显示"已保存"，不会提示"规则未生效"。

## 验证记录

- 本地 debug 实例（API 19091）：空值保存 400 → 200；`tunStack` 三种取值分别验证 400 / warning / 落盘。
- 实机（ImmortalWrt aarch64，md5 `6d3fa9bd311558e004a16947191a58b7`）：UI 200、`/anovex/api/dns/raw` 正常、内网 `nslookup www.baidu.com 192.168.10.1` 正常、LAN 200、`tunStack` 提示按预期返回；部署前备份 `/tmp/flclash_backup/20261205-145958`。

## 修复提交

- `0a276a8` fix(api,webui): DNS 原生配置保存对 null 报错；TUN 协议栈值域与落盘对齐内核
- `45c91f8` style(webui): DNS 原生配置改为标准表单块布局，修复卡片挤压

---

## 修复结果（2026-12-05 晚）

| 编号 | 状态 | 落地方式 |
|---|---|---|
| 1 DNS 原生保存 | 已修 | 后端跳过 null，前端剔除空值；实机保存成功 |
| 2 TUN 协议栈 | 已修 | 值域 userspace/gvisor，写入 tun 入站，无 TUN 时 warning，回读不再空白 |
| 3 DNS 引擎开关 | 已修 | 关闭只移除监听并 `auto_listen=false`，servers/groups/rules/final 全部保留；`enable` 改由监听状态推导 |
| 4 配置混入 | 已修 | 持久化到 `mixin.yaml`，`profiles/{id}/apply` 时深合并（rules 前置、null 删除）并由内核校验；单测覆盖 |
| 5 混合端口/局域网静默无效 | 已修 | 未命中入站时返回 warnings，页面 toast 明示 |
| 6 DNS 双页映射 | 已修 | 主上游按地址去重、跳过 direct/fb 标签；保存时同地址不再重复建 tag |
| 7 ipv6 与 ipv6Mode | 已修 | 关闭 IPv6 时策略固定 off，开关与策略联动，`mode=off` 时总开关显为关 |
| 8 TUN 静默改模式 | 已修 | 仅当前模式为 off 时才切 tun，否则 warning 提示手动切换 |
| 9 规则只读 | 已修 | 规则页「编辑规则」JSON 编辑器，写 `route.rules`，保存前内核校验 |
| 10 WARP 仅生成片段 | 说明 | 页面文案已注明"复制到出站配置" |
| 11 ACL 依赖 hook | 保留 | `/proxy/acl` 由 `proxy-rules.sh` 读取；接口在无 hook 时返回 applied=false（后续可在 UI 提示） |

P1 中新增覆盖：`testing` / `recovery` / `cache_file` / `log` / `clash_api` / `v2ray_api` 全部有表单（工具 → 内核参数，`GET|PUT /config/sections`，深合并后由核心校验）；备份页新增「导出合并配置」（`GET /configs/backup`）；设置页展示 `/core/capabilities` 能力矩阵；`route.rules` 可在规则页编辑。

仍未提供 UI（有意保留）：`/auth/status|refresh`（轮换密钥会让当前会话立即失效，需要专门的重新登录流程）、连接级 `/acl`（与透明代理 ACL 同名不同义，避免误用）、`/probe/capabilities`（内部能力探测）、`/dns/audit`（指标与 `/dns/upstreams` 重复，保留兼容）。
