# Quality Status

- 编译：`cargo build --workspace` 通过（dev profile）
- 测试：`cargo test --workspace` 通过，72 项；含 5 项端到端（socks 隧道、HTTP absolute-form、路由拒绝、mixed 双协议、socks 出站链路）
- 实际运行：`cargo run -p anovex-cli -- run -c examples/config.toml` 成功启动 DNS 服务端 + 两个入站并输出 ready
- Clippy：未跑 `-D warnings`（存在未使用依赖告警，需清理）
- 格式：未跑 `cargo fmt --check`
- 集成测试：5 项数据面 e2e；DNS 服务端仅启动验证，未做真实查询 e2e
- 基准测试：无
- 已知告警：anovex-runtime 等骨架 crate 有未使用依赖；anovex-dns 的 hex 未使用
- 覆盖率：未度量
