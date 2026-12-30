# RADIONOISE 客户端 Mod

NeoForge 26.4.1 客户端 mod。资源包文件索引的校验与组装在 `ResourcePackIndex`，`./gradlew test` 有 8 个用例。进服后通过 `radionoise:c0` 自定义载荷与服务端插件握手，内容缓存落在 `config/radionoise/cache`。清单 `assets` 里的资源包文件索引在握手完成后按文件组装到 `resourcepacks/` 并加载；文件 blob 走内容寻址，未变化的文件复用本地缓存。断开连接或重启游戏保留选中，清单变化时才更新。

## 构建

先在仓库根目录构建 release 产物：

```sh
cargo build --release -p radionoise-host-ffi
cargo build --release --target wasm32-wasip3 -p radionoise-core --features guest
```

再构建 Mod：

```sh
cd mod
./gradlew build
```

`build.gradle` 会把当前平台的原生库和核心组件放进 jar。构建机需要与世界格式一致的 Rust 工具链，见仓库根的 `rust-toolchain.toml`。

## 开发

- `./gradlew runClient` 启动开发客户端，首次进服后从 jar 提取原生库与组件。
- `RADIONOISE_QUICKPLAY=127.0.0.1:25565 ./gradlew runClient` 直接进服。
- 非标准路径可用 `-Dradionoise.native.path` 与 `-Dradionoise.wasm.path` 覆盖。
- 客户端进服时需要 `--enable-native-access=ALL-UNNAMED`（`runClient` 已带）。

## 许可

MIT OR Apache-2.0。`TEMPLATE_LICENSE.txt` 是 NeoForge MDK 模板的许可。
