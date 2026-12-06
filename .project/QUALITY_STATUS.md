# Quality Status

- 编译：`cargo build --workspace` 通过（Linux 与 Windows 均可编译；Linux 专属能力用 cfg 隔离并在非 Linux 运行期返回 Unsupported）；`x86_64-pc-windows-gnu` 与 `aarch64-linux-android` 交叉 `cargo check --workspace` 通过（CI `cross-compile` 矩阵固化）
- 测试：`cargo test --workspace -j 2` 全绿（`anovex-api` 8 项、`anovex-protocol` 85 单测 + 5 TUN E2E、`anovex-route` 5 项、`anovex-dns` 44+2 项、`anovex-match` 18+5 项、`anovex-runtime` `clash_api_e2e` 3 项 + `clash_system_e2e` 2 项等；Windows 本地单测与 E2E 全绿，TUN/接管受非 Linux 限制显式返回 `Unsupported`）
- Clippy：`cargo clippy --workspace --all-targets -- -D warnings` 通过（严格模式无告警）
- 格式：`cargo fmt --all --check` 通过
- 运行时链路：VMess 与 V2Fly/sing-vmess 线格式对齐；DNS profile 隔离与节点域名严格直连解析器已接线；TUN 非阻塞读、逐帧写、TCP MSS/UDP MTU 上界与 rtnetlink 策略路由已落地；代理组 UDP session 委托、Geo 缺库告警与多源自动下载/24h 刷新已覆盖（含本地 HTTP 源回退与 protobuf 校验单测）
- 已知边界：redirect/tproxy 入站已实现（redirect TCP 真 iptables REDIRECT netns 端到端通过，TPROXY 绑定已验证但无 xt_TPROXY 内核模块无法做完整转发）；真内核 TUN 需 CAP_NET_ADMIN（特权路由环境已端到端验证，CI/sandbox 仅 MemoryTunDevice）；入站 shadowtls/ssh 仍为 PLANNED；Mihomo 转换对 SSR/snell/hysteria v1/.mrs 与 VLESS reality-opts 逐条 warning 跳过；fake-IP 已退役，legacy 配置仅跳过告警；Geo 规则需外部 `.dat` 路径，缺失时告警并落入 final；`vmess_interop` 用例依赖外部 sing-vmess 参考服务，未启动时该用例失败非回归。均属诚实边界，见 ARCHITECTURE.md 第 5 节
- 交叉构建：musl 静态二进制 `x86_64-unknown-linux-musl` release 构建通过（修正 `libc::Ioctl` 类型以兼容 musl 的 ioctl request 签名）；适用于 ImmortalWrt/musl 目标

## 2026-12-06 全量审计门禁

- `cargo fmt --all -- --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过（exit 0）
- `cargo test --workspace --no-fail-fast -j 4 -- --test-threads=4`：通过（exit 0；该次为 432 项，后续批次增至 449 项）
- 实机：aarch64 ImmortalWrt（192.168.88.186）协议 TCP/UDP、DNS 六传输、TUN 真内核、nft REDIRECT 均已实测；测试环境已清理，生产二进制与 nft 表未改
## 2026-12-06 outbound detour 门禁

- `cargo fmt --all -- --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过（4 核串行构建）
- `cargo test --workspace`：全绿，449 项通过（4 核）；本轮新增 7 项（5 项 detour 校验 + 2 项真实回环 e2e）
- 覆盖：`detour_e2e` 验证 SOCKS 出站经本地 bridge 到上游 SOCKS 的 14 字节回显，以及 Trojan TLS 出站经 bridge 时 SNI 仍为配置的 `trojan.test`（证书校验通过）；校验用例覆盖 SS/组/嵌套/QUIC detour 显式拒绝

## 2026-12-06 协议细节对照 sing-box 门禁

- `cargo fmt --all -- --check`：通过
- `cargo check --workspace --all-targets`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过（2 核，串行 4m05s）
- `cargo test --workspace`：全绿，**480 项通过 / 0 失败 / 0 ignored**（2 核 3GB 沙箱）
- 本轮新增：SOCKS5 出站 UDP 3 编解码单测 + 2 双 runtime e2e；ShadowTLS 入站 7 单测 + 3 e2e；AnyTLS padding 5 单测；DNS 缓存并发用例重写为 2 项（无压力 + 有压力）
- 顺带修掉 2 个环境相关假失败：`cache::tests::concurrent_inserts_and_lookups_are_consistent`（断言在 LRU 淘汰下不成立）、`doh3_runtime_e2e`（2 核全量并发时单次 QUIC 握手超过 4s 预算，单跑 0.05s 通过；预算放宽到 20s 仍能捕获真正挂死）
- 已知边界（未因本轮改变）：AnyTLS 客户端会话复用 / Naive padding 未实现（TD-029 剩余）；ShadowTLS 未与真实 sing-box 客户端互通实测；ssh 入站仍 PLANNED；WireGuard 数据面不封装 IP（TD-022）

## 2026-12-06 AnyTLS 会话复用门禁

- `cargo fmt --all -- --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过
- `cargo test --workspace`：全绿，**483 项通过 / 0 失败 / 0 ignored**
- 新增：`anytls_session_reuse_e2e` 3 项（顺序复用 1 条连接 / 并发复用 1 条连接 / 池内会话死亡后快速失败）；反向对照（禁用复用 → 3 条连接）验证断言有效
- 修复：`doh3_runtime_e2e` 真实根因——mock 端点未就绪 + DNS 引擎回退内置公共 DoH；改为先绑定端点、重试助手、`public_dns_fallback = false`，连跑 12 次稳定

## 2026-12-06 AnyTLS 每流缓冲隔离门禁（TD-033）

- `cargo fmt --all -- --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过
- `cargo test --workspace`：全绿，**484 项通过 / 0 失败 / 0 ignored**
- 新增 `anytls_stall_isolation_e2e`：64 MiB 洪水 + 客户端完全不读，同会话第二个请求仍在 8s 内完成，卡死流被单独切断（用户态缓冲 < 8 MiB）；反向对照（预算放大到 1 GiB）该用例失败，卡死流会持续投递 33 MB+
- 顺带修 `clash_api_e2e` 的端口抢占假失败：`start_with_ports` 在 `Address already in use` 时换端口重试（最多 5 次），不再让并发测试二进制的临时端口竞争变成红

## 2026-12-06 Naive padding 门禁（TD-029 收口）

- `cargo fmt --all -- --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过
- `cargo test --workspace`：全绿，**489 项通过 / 0 失败 / 0 ignored**
- 新增 `naive::tests` 4 项：`Padding` 头形状（30–61 字符、前 16 位字符集、其余 `~`）、逐字节喂入的分帧往返、仅前 8 次写分帧且长度前缀等于原始长度、>65535 自动切块（65535 + 1000）
- 新增 e2e `unpadded_connect_is_rejected`：真实 TLS + h2 客户端不带 `Padding` 头 → 400；带 `Padding` 但密码错 → 407（与 upstream `naive` 一致）

## 2026-12-06 技术债清理（TD-004 / TD-007）

- `cargo fmt --all -- --check` / `cargo clippy --workspace --all-targets -- -D warnings`：通过
- `cargo test --workspace`：全绿，**494 项通过 / 0 失败 / 0 ignored**
- DNS 截断 4 单测：不超限原样返回；截断后 OPT 保留 + TC 置位；超尺寸 RRset 整组丢弃（3 条 A 一起留、200 字节 TXT 走）；只剩 question 仍可解析
- 规则集条件请求 1 单测：本地 HTTP 源计数，第二次加载必带 `If-None-Match` 且命中 304，缓存被删后退回无条件重取

## 2026-12-06 WireGuard responder cookie（TD-013）

- `cargo fmt --all -- --check` / `cargo clippy --workspace --all-targets -- -D warnings`：通过
- `cargo test --workspace`：全绿，**496 项通过 / 0 失败 / 0 ignored**
- 新增确定性往返测试（cookie 解密一致、MAC2 绑地址、换端口即失效）与真实 UDP 往返测试（客户端收 cookie reply 后带 MAC2 重发，隧道建立并回显）

## 2026-12-07 全仓复审修复门禁（TD-034..059）

- `cargo fmt --all -- --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过（exit 0）
- `cargo test --workspace --no-fail-fast -j 2 -- --test-threads=2`：**498 项通过 / 0 失败 / 0 ignored**
- 本轮修复 26 项，其中 3 项为远程可触发的进程级崩溃（`panic = "abort"` 放大）：
  TD-034 REALITY 未认证 ServerHello 越界、TD-035 SRS CIDR 展开无界、TD-036 mihomo 逻辑规则栈溢出；
  5 项为数据面静默损坏/挂死：TD-037 REALITY 分片记录错位、TD-038 ShadowTLS 短写永不唤醒、
  TD-039 WebSocket 丢字节并谎报已写、TD-040 VMess AEAD nonce 每 1 GiB 重用、
  TD-045 透明代理 UDP 每包泄漏会话。
- 新增/加强回归证据 2 项带**负对照**：
  `reality::tests::truncated_server_hello_lengths_are_rejected_not_panicking`
  —— 把长度门还原成 `< 43` 后报告 `panicked on a 43-byte ServerHello prefix`（用例确证有效）；
  `validate::tests::listeners_that_resolve_to_the_same_socket_are_rejected`
  —— 把 `register_listener` 还原成按原始字符串建键后该用例失败。
- 环境说明：本沙箱 `/workspace` 配额 10 GB，默认 debug profile 下 56 个 `anovex-runtime` 集成测试
  二进制会撑满配额并在 link 阶段报 `Disk quota exceeded`。验证统一使用
  `RUSTFLAGS="-C debuginfo=0 -C strip=symbols"`（不入库，仅本机环境变量）；
  该 flags 会使命令行走独立 target 子目录，不影响 CI。
