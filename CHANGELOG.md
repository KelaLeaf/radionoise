# 变更记录

## 0.1.0（开发中）

- `radionoise-wire`：帧格式、控制消息、租约与 epoch、Zobrist 状态摘要类型。
- `radionoise-core`：加入方与权威状态机、内容缓存、清单差集、租约过期与续期。
- Pumpkin 插件：通过 `radionoise:c0` 自定义载荷握手，下发内容清单与文件级资源包。
- NeoForge 客户端 mod：进服握手、内容缓存、资源包组装与按清单保留更新。
- 资源包安装结果回报（`ASSET_REPORT`）：客户端在 Ready 后告知权威是否装上、对应哪些索引。
- 加载界面显示同步文案；缺失 blob 大小完整时带百分比进度。
- C0 载荷支持连续多帧，按 `BATCH` 能力位协商；清单请求不再携带全量缓存 ID 列表。
- `CHECKPOINT_TIPS`：交换区域检查点 tip，缺的父检查点、tree 与区块 blob 按内容地址拉取，Ready 后的拉取不再依赖握手清单。
- 客户端宿主：WASM 组件、原生宿主与 Java FFM 会话接口。
