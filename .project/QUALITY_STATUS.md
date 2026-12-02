# Quality Status

- 编译：`cargo build --workspace` 通过（dev profile）
- 测试：`cargo test --workspace` 全部通过，约 178 项 / 57 组；含 UDP/WS/httpupgrade/grpc/http/recovery/DoQ/DoH3/SRS/GeoIP-GeoSite/Hysteria2/TUIC(TCP+UDP)/进程匹配等端到端测试
- 实际运行：`cargo run -p anovex-cli -- run -c examples/config.toml` 成功启动 DNS 服务端 + 入站并输出 ready；`anovex check`/`convert`/`probe`/`takeover --simulate` 可用
- Clippy：`cargo clippy --workspace --all-targets -- -D warnings` 通过（严格模式无告警）
- 格式：`cargo fmt --all --check` 通过
- 集成测试：多协议数据面 + 多传输 + UDP + DoQ + DoH3 + Hysteria2 + TUIC(TCP/UDP) + SRS + 进程匹配 e2e；DNS 服务端 DoT/DoH 有真实查询 e2e
- 基准测试：无
- 覆盖率：未度量
- CI：GitHub Actions `actions/checkout@v5` + `dtolnay/rust-toolchain@stable`，clippy 严格模式通过；Dependabot 打开告警为 0
- 已知缺口：见 `HANDOFF.md` 第 4 节（h2 裸流/quic 代理传输/REALITY/Clash API/TUN/tuic UoT 等未实现，属功能缺口而非质量回归）
