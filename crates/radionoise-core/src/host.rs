//! 宿主接口。网络、时钟、随机源都由宿主提供，核心只做决定。
use radionoise_wire::messages::{BlobId, Channel, Message, RegionKey};

pub trait Host {
    /// 发一条消息。`corr_id` 由核心分配，0 表示单向通知。
    fn send(&mut self, channel: Channel, corr_id: u32, message: Message);
    fn now_ms(&mut self) -> u64;
    fn random(&mut self, out: &mut [u8]);
    /// 区域的状态哈希。宿主拿不到（没加载、没实现）时返回 `None`，核心跳过这次上报。
    fn state_hash(&mut self, region: RegionKey) -> Option<[u8; 32]>;
    /// 区域自会话开始累计的摘要计数：方块变化、实体、流体 tick、方块 tick。
    /// 核心在上报摘要时按与上次的累计值相减得到区间计数；宿主不提供时全 0。
    fn digest_counts(&mut self, _region: RegionKey) -> (u64, u64, u64, u64) {
        (0, 0, 0, 0)
    }
    /// 读出本机缓存里已校验过的 blob id。内容校验由宿主读取时做，组件只记元数据。
    fn cache_load(&mut self) -> Vec<BlobId>;
    /// 写入一个已通过校验的 blob。宿主写盘失败只影响下次是否要重拉，不改变协议状态。
    fn cache_store(&mut self, blob: BlobId, data: &[u8]);
    /// 删除一个 blob。
    fn cache_remove(&mut self, blob: BlobId);

    /// 读出一个已缓存的 blob 内容；没有或校验不过时返回空向量。
    fn cache_read(&mut self, _blob: BlobId) -> Vec<u8> {
        Vec::new()
    }

    /// 读出本机 WAL 文件的原始字节；没有文件时返回空向量。
    fn wal_load(&mut self) -> Vec<u8> {
        Vec::new()
    }

    /// 追加一段编码好的 WAL 帧，写入后不立即刷盘；由 `wal_flush` 刷到磁盘。
    fn wal_append(&mut self, _bytes: &[u8]) {}

    /// 把追加到 WAL 的字节刷盘。
    fn wal_flush(&mut self) {}

    /// 整体替换 WAL 文件，用于裁剪与恢复后的重写。
    fn wal_rewrite(&mut self, _bytes: &[u8]) {}

    /// 本机是否存着这个分块。
    fn chunk_has(&mut self, _id: BlobId) -> bool {
        false
    }

    /// 读出分块内容；没有或校验不过时返回空向量。
    fn chunk_load(&mut self, _id: BlobId) -> Vec<u8> {
        Vec::new()
    }

    /// 保存一个已核对哈希的分块。
    fn chunk_store(&mut self, _id: BlobId, _data: &[u8]) {}

    /// 删掉不再被任何缓存 blob 引用的分块。
    fn chunk_prune(&mut self) {}
}
