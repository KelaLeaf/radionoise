# RADIONOISE 发布包

由仓库的 `tools/build-release.sh` 生成。包里带构建主机平台的原生库；linux-x86_64 已经构建和测试，其他平台需要在本平台运行脚本后再测试。

## 内容

- `mod/radionoise-<版本>.jar`：NeoForge 26.4.1 客户端 mod，内含本平台的原生宿主与核心组件
- `plugin/radionoise.wasm`：Pumpkin 插件（release 构建）
- `LICENSE`、`SHA256SUMS`

## 服务端

1. 使用与补丁仓库基线一致的 Pumpkin（`radionoise-patch` 仓库 README 里的提交）。把 `plugin/radionoise.wasm` 放到服务端 `plugins/radionoise.wasm`。
2. 在 `pumpkin.toml` 的 `[plugins]` 里给插件放行 `fs.read.data` 与 `fs.write.data`，或在控制台批准。插件数据目录是 `plugins/data/radionoise/`。
3. 区域 tick 门控与真实区域摘要需要可选内核补丁 [radionoise-patch](https://github.com/KelaLeaf/radionoise-patch)（GPL-3.0，单独仓库与许可）。不装补丁时插件仍能握手、发租约与内容，拿不到真实摘要，摘要一致与分歧检测不生效。
4. 当前只在离线模式验证过（`online_mode = false`）；在线模式登录没有测试。
5. 启动日志应出现 `radionoise plugin loaded`。

## 客户端

1. NeoForge 26.4.1，Java 25。把 `mod/radionoise-<版本>.jar` 放进客户端 `mods/`。
2. 启动参数加 `--enable-native-access=ALL-UNNAMED`。
3. 首次进服时，Mod 把原生库与核心组件提取到 `config/radionoise/<版本>/`。日志出现 `client ready` 后完成握手与内容同步。

## 已知限制（0.1.x）

- 配置阶段握手未做；资源包在进入世界后安装，首次或清单变化时重载一次。
- 服务端世界实体的 tick 归属未接内核；实体交接只覆盖客户端就地生成的实体。
- C1 只有一条 TCP 链路，没有 NAT 打洞、观察地址与中继；三人及以上只直连玩家 id 最小的两人。
- 在线模式登录、Windows 与 macOS 未验证。
- 下一版资源包的预取已经可用；安装/下载进度回报未做，加载界面只显示 PLAY 阶段的同步文案。
