# RADIONOISE

Minecraft 去中心化联机。玩家互为房主，分担区域 tick 与内容分发；权威失联时本机权威续玩。

## 目录

- `wit/` 宿主与核心之间的接口定义
- `crates/radionoise-core` 分布式核心，编成 WASM 组件
- `crates/radionoise-plugin-pumpkin` Pumpkin 插件入口
- `crates/radionoise-host-probe` 宿主探针与 loopback
- `crates/radionoise-host-ffi` 客户端原生宿主，Java 通过 FFM 调用
- `crates/radionoise-c1` C1 对等通道的帧压缩层（原生）
- `mod/` NeoForge 客户端 mod
- `assets/demo-pack/` 演示资源包源文件，插件构建时逐个文件嵌进 wasm
- `tools/ffi-smoke` Java FFM 冒烟

## 构建

工具链见 `rust-toolchain.toml`（Rust 1.101.0，wasm32-wasip3）。

Pumpkin 插件：

```sh
cargo build --target wasm32-wasip3 -p radionoise-plugin-pumpkin
```

产物复制到服务端 `plugins/radionoise.wasm`。插件依赖 `pumpkin-plugin-api`，固定到 Pumpkin 的提交 `b2e8a2134fb63752a0934a12db7e35839d38e3b6`。

插件申请 `fs.read.data` 与 `fs.write.data`，把权威拉回的 blob 写进插件数据目录的缓存；服务端在 `[plugins]` 的 `allowed_permissions` 放行这两项，或者在控制台批准。

核心组件需要 `guest` 特性。它默认关闭，避免和插件放在同一条 cargo 命令里构建时把 adapter 导出合并进插件组件。

```sh
cargo build --target wasm32-wasip3 -p radionoise-core --features guest
```

宿主探针与 loopback：

```sh
cargo build -p radionoise-host-probe
./target/debug/host-loopback target/wasm32-wasip3/debug/radionoise_core.wasm
```

客户端宿主与 Mod：

```sh
cargo build --release -p radionoise-host-ffi
cargo build --release --target wasm32-wasip3 -p radionoise-core --features guest
cd mod
./gradlew build
```

Mod 的 jar 会把当前平台的原生库与核心组件打进 `radionoise/native/`，首次进服提取到 `config/radionoise/<版本>/`。

再起一个开发客户端时，用 `RADIONOISE_GAME_DIR` 指定独立的游戏目录，用 `RADIONOISE_USERNAME` 指定另一个用户名；`RADIONOISE_QUICKPLAY` 控制自动进入的服务器地址。两个实例分别占用自己的缓存与配置目录。

## 发布包

```sh
sh tools/build-release.sh
```

产物在 `dist/radionoise-<版本>-<平台>/`，包含 `mod/`（客户端 jar）、`plugin/radionoise.wasm`（release 插件）、安装说明 `README.md`、`LICENSE` 与 `SHA256SUMS`。脚本需要 Rust 1.101.0、`wasm32-wasip3` 目标与 JDK 25，按运行平台构建原生库；目前只在 linux-x86_64 上构建和测试过。

## 文档

公开文档在 `docs/`，文档站在 `website/`（Next.js + Fumadocs + Tailwind CSS v4 + HeroUI v3）。本地预览：

```sh
cd website
pnpm install
pnpm dev
```

## 仓库

- GitHub：<https://github.com/KelaLeaf/radionoise>
- CNB 镜像：<https://cnb.cool/cerasusdream/radionoise>
- 可选内核补丁：<https://github.com/KelaLeaf/radionoise-patch>

## 许可

RADIONOISE 以 Apache-2.0 发布，全文见 [LICENSE](LICENSE)。第三方组件与各自的许可说明见 [docs/licensing.mdx](docs/licensing.mdx)。

可选的内核补丁修改 Pumpkin，单独放在 GPL-3.0 的 `radionoise-patch` 仓库，不包含在本仓。
