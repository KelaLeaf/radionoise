# 参与贡献

欢迎提交 issue 和 pull request。开始前先看 README 里的构建与运行方式。

## 开发环境

- Rust 1.101.0，目标 `wasm32-wasip3`。版本写在 `rust-toolchain.toml`。
- JDK 25，用于客户端 mod。
- 拉取依赖或访问 GitHub 时，按所在网络自行配置代理。

## 本地检查

```sh
cargo test -p radionoise-wire -p radionoise-core
cargo build --target wasm32-wasip3 -p radionoise-core --features guest
cargo build --target wasm32-wasip3 -p radionoise-plugin-pumpkin
cargo build --release -p radionoise-host-ffi
cargo build --release --target wasm32-wasip3 -p radionoise-core --features guest
cd mod
./gradlew build
```

核心组件要带 `guest` 特性单独构建；不要和插件放在同一条 cargo 命令里，两者特性会合并，插件加载会失败。

## Pull request

- 一个 PR 聚焦一件事。行为变化要写清楚，并附上本地验证结果。
- 新增或修改协议行为时，同步更新相关测试与文档。
- 不要提交 `target/`、`mod/build/`、`mod/run/`、日志和编译产物。

## 持续集成

推送到 `main` 后，CNB 流水线在 linux-amd64 上运行：

- `cargo test -p radionoise-wire -p radionoise-core`
- 原生宿主、核心组件与 Pumpkin 插件的 release 构建
- `LoopbackSmoke` 与 `SessionSmoke`
- `cd mod && ./gradlew build`
- `cd website && pnpm install --frozen-lockfile && pnpm build`

GitHub 仓库只保存源码与 issue。构建和文档站不经过 GitHub Actions。

## 许可

主仓的贡献按 Apache-2.0 授权。内核补丁在单独的 GPL-3.0 仓库，那份仓库的贡献按 GPL-3.0 授权。
