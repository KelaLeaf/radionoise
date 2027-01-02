//! 客户端宿主的最小平口：Java 通过 FFM 调进来，由 wasmtime 实例化核心组件。
//!
//! 会话接口（`rn_session_*`）是给 NeoForge 用的：创建加入方会话、喂完整帧、
//! 取完整帧束、推进 tick、查状态。帧束格式：
//! `u32 条数 | 每条 [u32 长度 | 完整帧字节]`，全部小端。
#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use radionoise_host_probe::{Role, Session};
use radionoise_wire::frame::MAX_FRAME_LEN;
use radionoise_core::RollbackTarget;
use radionoise_wire::messages::PeerEntry;

static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn sessions() -> &'static Mutex<HashMap<u64, Session>> {
    static SESSIONS: OnceLock<Mutex<HashMap<u64, Session>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("radionoise-ffi")
            .build()
            .expect("build tokio runtime")
    })
}

fn set_error(message: impl Into<String>) {
    let text = message.into().replace('\0', " ");
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new(text).ok();
    });
}

fn result_of<T>(value: Result<T, String>) -> Result<T, String> {
    match value {
        Ok(value) => Ok(value),
        Err(error) => {
            set_error(error.clone());
            Err(error)
        }
    }
}

fn pack(frames: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(frames.len() as u32).to_le_bytes());
    for frame in frames {
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    }
    out
}

/// 把结果写成帧束交给调用方；错误时返回空指针并把原因放进 `rn_last_error`。
fn finish(result: Result<Vec<Vec<u8>>, String>, out_len: *mut u32) -> *mut u8 {
    finish_bytes(result.map(pack), out_len)
}

fn finish_bytes(result: Result<Vec<u8>, String>, out_len: *mut u32) -> *mut u8 {
    if out_len.is_null() {
        set_error("out_len 是空指针");
        return std::ptr::null_mut();
    }
    let result = result_of(result);
    match result {
        Ok(bytes) => {
            let len = bytes.len();
            if let Ok(len) = u32::try_from(len) {
                // SAFETY: out_len 非空，由调用方保证可写。
                unsafe { out_len.write(len) };
                Box::into_raw(bytes.into_boxed_slice()) as *mut u8
            } else {
                set_error("结果超过 4 GiB");
                // SAFETY: 同上。
                unsafe { out_len.write(0) };
                std::ptr::null_mut()
            }
        }
        Err(_) => {
            // SAFETY: out_len 非空，由调用方保证可写。
            unsafe { out_len.write(0) };
            std::ptr::null_mut()
        }
    }
}

fn guard<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(_) => {
            let message = "native 宿主内部 panic".to_string();
            set_error(message.clone());
            Err(message)
        }
    }
}

/// 创建会话。`role`：0 加入方，1 权威演示（自测用）；`cache_dir` 为 NULL 时不落盘，
/// 否则 blob 存在该目录里、WAL 存在同级 `wal` 目录里，下次会话自动带入。返回 0 表示失败。
///
/// # Safety
/// `wasm_path` 与 `cache_dir` 非空时必须指向以 NUL 结尾的路径。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_new(
    wasm_path: *const c_char,
    role: u32,
    cache_dir: *const c_char,
) -> u64 {
    unsafe { open_session(wasm_path, role, cache_dir, std::ptr::null()) }
}

/// 与 `rn_session_new` 相同，并按服务器地址标签分别保存权威公钥 pin；`server` 为 NULL 或空串时用公共的 `authority.key`。
///
/// # Safety
/// `server` 非空时必须指向以 NUL 结尾的字符串。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_new_for_server(
    wasm_path: *const c_char,
    role: u32,
    cache_dir: *const c_char,
    server: *const c_char,
) -> u64 {
    unsafe { open_session(wasm_path, role, cache_dir, server) }
}

unsafe fn open_session(
    wasm_path: *const c_char,
    role: u32,
    cache_dir: *const c_char,
    server: *const c_char,
) -> u64 {
    if wasm_path.is_null() {
        set_error("wasm 路径是空指针");
        return 0;
    }
    let Ok(path) = (unsafe { CStr::from_ptr(wasm_path) }).to_str() else {
        set_error("wasm 路径不是 UTF-8");
        return 0;
    };
    let cache_dir = if cache_dir.is_null() {
        None
    } else {
        let Ok(dir) = (unsafe { CStr::from_ptr(cache_dir) }).to_str() else {
            set_error("缓存目录不是 UTF-8");
            return 0;
        };
        Some(dir.to_owned())
    };
    let server = if server.is_null() {
        None
    } else {
        let Ok(label) = (unsafe { CStr::from_ptr(server) }).to_str() else {
            set_error("服务器地址不是 UTF-8");
            return 0;
        };
        Some(label.to_owned())
    };
    let role = match role {
        0 => Role::Peer,
        1 => Role::Authority,
        other => {
            set_error(format!("未知角色 {other}"));
            return 0;
        }
    };
    let opened = guard(|| {
        runtime()
            .block_on(Session::open(
                path,
                role,
                cache_dir.as_deref().map(std::path::Path::new),
                server.as_deref(),
            ))
            .map_err(|e| e.to_string())
    });
    match opened {
        Ok(session) => match sessions().lock() {
            Ok(mut map) => {
                let id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
                map.insert(id, session);
                id
            }
            Err(_) => {
                set_error("会话表锁坏了");
                0
            }
        },
        Err(_) => 0,
    }
}

/// 启动会话，返回初始出站帧束。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针；返回的缓冲区用 `rn_bytes_free` 释放。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_start(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime().block_on(session.start()).map_err(|e| e.to_string())
    });
    finish(result, out_len)
}

/// 喂一个完整帧（含长度前缀），返回要回给对端的帧束。
///
/// # Safety
/// `frame` 指向 `frame_len` 字节；`out_len` 必须是可写的 u32 指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_handle_frame(
    session: u64,
    frame: *const u8,
    frame_len: u32,
    out_len: *mut u32,
) -> *mut u8 {
    let result = guard(|| {
        if frame.is_null() {
            return Err("帧指针是空的".to_string());
        }
        let len = frame_len as usize;
        if len > MAX_FRAME_LEN {
            return Err(format!("帧长 {len} 超过上限 {MAX_FRAME_LEN}"));
        }
        // SAFETY: 调用方保证 frame 指向 frame_len 字节。
        let bytes = unsafe { std::slice::from_raw_parts(frame, len) };
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.handle_frame(bytes))
            .map_err(|e| e.to_string())
    });
    finish(result, out_len)
}

/// 推进一个 tick，返回这一 tick 的出站帧束。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_tick(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime().block_on(session.tick()).map_err(|e| e.to_string())
    });
    finish(result, out_len)
}

/// 最近一次清单里的资产 blob id，帧束格式，每条 32 字节。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_assets(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        Ok(session.assets().iter().map(|blob| blob.0.to_vec()).collect())
    });
    finish(result, out_len)
}

/// 报告清单里资源包的安装结果，返回要发的帧束。`applied` 为 0 表示没装上，`detail` 写原因，可为 NULL。
///
/// # Safety
/// `detail` 为 NULL 或指向以 NUL 结尾的 UTF-8 字符串；`out_len` 必须可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_report_assets(
    session: u64,
    applied: u32,
    detail: *const c_char,
    out_len: *mut u32,
) -> *mut u8 {
    let result = guard(|| {
        let detail = if detail.is_null() {
            String::new()
        } else {
            // SAFETY: 调用方保证 detail 指向以 NUL 结尾的字符串。
            unsafe { CStr::from_ptr(detail) }
                .to_str()
                .map_err(|_| "资源包状态说明不是 UTF-8".to_string())?
                .to_owned()
        };
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.report_assets(applied != 0, &detail))
            .map_err(|e| e.to_string())
    });
    finish(result, out_len)
}

/// 本轮清单拉取的进度。返回 1 表示总字节完整、可以算百分比；返回 0 表示总字节不完整或调用失败。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_fetch_progress(
    session: u64,
    done: *mut u64,
    total: *mut u64,
) -> u32 {
    if done.is_null() || total.is_null() {
        set_error("进度输出是空指针");
        return 0;
    }
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.fetch_progress())
            .map_err(|e| e.to_string())
    });
    match result {
        Ok((done_bytes, total_bytes, known)) => {
            // SAFETY: 上面检查过两个指针都非空，由调用方保证可写。
            unsafe {
                done.write(done_bytes);
                total.write(total_bytes);
            }
            if known { 1 } else { 0 }
        }
        Err(_) => {
            // SAFETY: 同上。
            unsafe {
                done.write(0);
                total.write(0);
            }
            0
        }
    }
}

/// 设置客户端累计的摘要计数；核心上报 `TICK_DIGEST` 时按与上次的累计值之差填入。
/// 未知会话或锁坏了只记错误，不返回值。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_set_digest_counts(
    session: u64,
    region_x: i32,
    region_z: i32,
    blocks_changed: u64,
    entities: u64,
    fluid_ticks: u64,
    block_ticks: u64,
) {
    let _ = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        session.set_digest_counts(
            region_x,
            region_z,
            blocks_changed,
            entities,
            fluid_ticks,
            block_ticks,
        );
        Ok(())
    });
}

/// 上报客户端算出的某个区域摘要（32 字节）；`hash` 为 NULL 时清掉该区域的摘要。
/// 未知会话或锁坏了只记错误，不返回值。
///
/// # Safety
/// `hash` 为 NULL，或指向 32 字节可读内存。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_set_state_hash(
    session: u64,
    region_x: i32,
    region_z: i32,
    hash: *const u8,
) {
    let _ = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        if hash.is_null() {
            session.clear_state_hash(region_x, region_z);
        } else {
            let mut value = [0u8; 32];
            // SAFETY: 调用方保证 hash 指向 32 字节可读内存。
            value.copy_from_slice(unsafe { std::slice::from_raw_parts(hash, 32) });
            session.set_state_hash(region_x, region_z, value);
        }
        Ok(())
    });
}

/// 把客户端本地区块快照交给核心里的本机权威。`state` 是 32 字节的区块摘要，`blob` 是 `blob_len`
/// 字节的快照。`accepted` 写回是否收下；返回要发的帧束。参数指针为空、未知会话或锁坏了只记错误。
///
/// # Safety
/// `state` 指向 32 字节可读内存，`blob` 指向 `blob_len` 字节可读内存，`accepted` 与 `out_len` 可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_local_chunk(
    session: u64,
    region_x: i32,
    region_z: i32,
    chunk_x: i32,
    chunk_z: i32,
    state: *const u8,
    blob: *const u8,
    blob_len: u32,
    accepted: *mut u8,
    out_len: *mut u32,
) -> *mut u8 {
    if accepted.is_null() {
        set_error("accepted 是空指针");
        return std::ptr::null_mut();
    }
    // SAFETY: 上面检查过 accepted 非空。
    unsafe { accepted.write(0) };
    let result = guard(|| {
        if state.is_null() || blob.is_null() {
            return Err("本地区块快照的参数是空指针".to_string());
        }
        // SAFETY: 调用方保证 state 指向 32 字节，blob 指向 blob_len 字节。
        let state = unsafe { std::slice::from_raw_parts(state, 32) }.to_vec();
        let blob = unsafe { std::slice::from_raw_parts(blob, blob_len as usize) }.to_vec();
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        let (ok, frames) = runtime()
            .block_on(session.local_chunk(region_x, region_z, chunk_x, chunk_z, state, blob))
            .map_err(|e| e.to_string())?;
        // SAFETY: 调用方保证 accepted 可写。
        unsafe { accepted.write(if ok { 1 } else { 0 }) };
        Ok(frames)
    });
    finish(result, out_len)
}

/// 初始区块快照喂完后调用，立刻给这个区域落检查点并把 tip 发出去。`accepted` 写回是否发出。
///
/// # Safety
/// `accepted` 与 `out_len` 必须可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_local_commit(
    session: u64,
    region_x: i32,
    region_z: i32,
    accepted: *mut u8,
    out_len: *mut u32,
) -> *mut u8 {
    if accepted.is_null() {
        set_error("accepted 是空指针");
        return std::ptr::null_mut();
    }
    // SAFETY: 上面检查过 accepted 非空。
    unsafe { accepted.write(0) };
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        let (ok, frames) = runtime()
            .block_on(session.local_commit(region_x, region_z))
            .map_err(|e| e.to_string())?;
        // SAFETY: 调用方保证 accepted 可写。
        unsafe { accepted.write(if ok { 1 } else { 0 }) };
        Ok(frames)
    });
    finish(result, out_len)
}

/// 本机权威当前接管的区域 epoch：返回 1 并把 epoch 写进 `out_epoch`，没有接管返回 0，出错返回 -1。
///
/// # Safety
/// `out_epoch` 必须可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_local_epoch(
    session: u64,
    region_x: i32,
    region_z: i32,
    out_epoch: *mut u64,
) -> i32 {
    if out_epoch.is_null() {
        set_error("out_epoch 是空指针");
        return -1;
    }
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.local_epoch(region_x, region_z))
            .map_err(|e| e.to_string())
    });
    match result {
        Ok(Some(epoch)) => {
            // SAFETY: 上面检查过 out_epoch 非空，由调用方保证可写。
            unsafe { out_epoch.write(epoch) };
            1
        }
        Ok(None) => 0,
        Err(_) => -1,
    }
}

/// 发起边界实体交接：`entity` 是 16 字节实体标识，`state` 是 `state_len` 字节的冻结状态。
/// `accepted` 写回是否发出；返回对等通道（C1）的帧束。指针为空、未知会话或锁坏了只记错误。
///
/// # Safety
/// `entity` 指向 16 字节可读内存，`state` 指向 `state_len` 字节可读内存，`accepted` 与 `out_len` 可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_handover_begin(
    session: u64,
    from_epoch: u64,
    to_epoch: u64,
    entity: *const u8,
    state: *const u8,
    state_len: u32,
    accepted: *mut u8,
    out_len: *mut u32,
) -> *mut u8 {
    if accepted.is_null() {
        set_error("accepted 是空指针");
        return std::ptr::null_mut();
    }
    // SAFETY: 上面检查过 accepted 非空。
    unsafe { accepted.write(0) };
    if entity.is_null() {
        set_error("entity 是空指针");
        return std::ptr::null_mut();
    }
    let result = guard(|| {
        if state_len > 0 && state.is_null() {
            return Err("state 是空指针".to_string());
        }
        // SAFETY: 调用方保证 entity 指向 16 字节可读内存。
        let entity = unsafe { std::slice::from_raw_parts(entity, 16) };
        let state = if state_len == 0 {
            Vec::new()
        } else {
            // SAFETY: 上面检查过 state 非空，调用方保证可读 state_len 字节。
            unsafe { std::slice::from_raw_parts(state, state_len as usize) }.to_vec()
        };
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        let (ok, frames) = runtime()
            .block_on(session.handover_begin(entity, &state, from_epoch, to_epoch))
            .map_err(|e| e.to_string())?;
        // SAFETY: 调用方保证 accepted 可写。
        unsafe { accepted.write(if ok { 1 } else { 0 }) };
        Ok(frames)
    });
    finish(result, out_len)
}

/// 实体是否正因交接被冻结：1 冻结，0 未冻结，-1 出错或会话未知。
///
/// # Safety
/// `entity` 指向 16 字节可读内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_handover_frozen(
    session: u64,
    entity: *const u8,
) -> c_int {
    let result = guard(|| {
        if entity.is_null() {
            return Err("entity 是空指针".to_string());
        }
        // SAFETY: 调用方保证 entity 指向 16 字节可读内存。
        let entity = unsafe { std::slice::from_raw_parts(entity, 16) }.to_vec();
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.handover_frozen(&entity))
            .map_err(|e| e.to_string())
    });
    match result_of(result) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// 取消发端交接并解冻：1 撤销了一笔发端交接，0 没有在途发端交接，-1 出错。
///
/// # Safety
/// `entity` 指向 16 字节可读内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_handover_cancel(
    session: u64,
    entity: *const u8,
) -> c_int {
    let result = guard(|| {
        if entity.is_null() {
            return Err("entity 是空指针".to_string());
        }
        // SAFETY: 调用方保证 entity 指向 16 字节可读内存。
        let entity = unsafe { std::slice::from_raw_parts(entity, 16) }.to_vec();
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.handover_cancel(&entity))
            .map_err(|e| e.to_string())
    });
    match result_of(result) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// 处理一条对等通道（C1）收到的帧，返回对等通道要发出去的帧束。
/// 未知会话、坏帧或锁坏了只记错误。
///
/// # Safety
/// `frame` 指向 `frame_len` 字节可读内存，`out_len` 可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_handle_peer_frame(
    session: u64,
    frame: *const u8,
    frame_len: u32,
    out_len: *mut u32,
) -> *mut u8 {
    let result = guard(|| {
        if frame.is_null() {
            return Err("帧指针是空的".to_string());
        }
        let len = frame_len as usize;
        if len > MAX_FRAME_LEN {
            return Err(format!("帧长 {len} 超过上限 {MAX_FRAME_LEN}"));
        }
        // SAFETY: 调用方保证 frame 指向 frame_len 字节。
        let bytes = unsafe { std::slice::from_raw_parts(frame, len) };
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.handle_peer_frame(bytes))
            .map_err(|e| e.to_string())
    });
    finish(result, out_len)
}

/// 已接管、等适配器补 tick 的实体数量；未知会话或锁坏了返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_adopted_count(session: u64) -> u32 {
    guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.adopted_count())
            .map_err(|e| e.to_string())
    })
    .unwrap_or(0)
}

/// 取走全部接管结果，返回 postcard 编码的 `Vec<Adopted>`；未知会话或锁坏了只记错误。
///
/// # Safety
/// `out_len` 可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_take_adopted(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        let adopted = runtime()
            .block_on(session.take_adopted())
            .map_err(|e| e.to_string())?;
        postcard::to_allocvec(&adopted).map_err(|e| e.to_string())
    });
    finish_bytes(result, out_len)
}

/// 取走本机权威按权威检查点回滚后的回填目标，按 `pack_rollbacks` 的格式返回。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_take_rollback(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        let targets = runtime()
            .block_on(session.take_rollback())
            .map_err(|e| e.to_string())?;
        Ok(pack_rollbacks(&targets))
    });
    finish_bytes(result, out_len)
}

/// 更新玩家所在区块，用来排序区块快照的拉取顺序。未知会话或锁坏了只记错误，不返回值。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_set_focus(session: u64, x: i32, z: i32) {
    let _ = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.set_focus(x, z))
            .map_err(|e| e.to_string())
    });
}

/// 服务端在 HELLO_ACK 里给的能力位；未知会话或锁坏了返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_server_caps(session: u64) -> u32 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.server_caps())
            .map_err(|e| e.to_string())
    });
    result.unwrap_or(0)
}

/// 状态码：加入方 0..7，权威 0..2；未知会话或锁坏了返回 255。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_status(session: u64) -> u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.status())
            .map_err(|e| e.to_string())
    });
    match result {
        Ok(status) => status,
        Err(_) => 255,
    }
}

/// 启动本会话的 C1 监听并让核心上报候选地址，返回要经 C0 发出去的帧束。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针；返回的缓冲区用 `rn_bytes_free` 释放。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_listen(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime().block_on(session.c1_listen()).map_err(|e| e.to_string())
    });
    finish(result, out_len)
}

/// 拨号到一个 C1 对等地址。返回 1 发起，0 已有链路或在连接，-1 失败。
///
/// # Safety
/// `endpoint` 必须指向以 NUL 结尾的字符串。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_connect(session: u64, endpoint: *const c_char) -> c_int {
    let result = guard(|| {
        if endpoint.is_null() {
            return Err("endpoint 是空指针".to_string());
        }
        let Ok(endpoint) = (unsafe { CStr::from_ptr(endpoint) }).to_str() else {
            return Err("endpoint 不是 UTF-8".to_string());
        };
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        runtime()
            .block_on(session.c1_connect(endpoint))
            .map_err(|e| e.to_string())
    });
    match result_of(result) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// 把一条完整帧发到当前 C1 链路。返回 1 已排队，0 没有链路，-1 失败。
///
/// # Safety
/// `frame` 指向 `frame_len` 字节。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_send(
    session: u64,
    frame: *const u8,
    frame_len: u32,
) -> c_int {
    let result = guard(|| {
        if frame.is_null() {
            return Err("帧指针是空的".to_string());
        }
        let len = frame_len as usize;
        if len > MAX_FRAME_LEN {
            return Err(format!("帧长 {len} 超过上限 {MAX_FRAME_LEN}"));
        }
        // SAFETY: 调用方保证 frame 指向 frame_len 字节。
        let bytes = unsafe { std::slice::from_raw_parts(frame, len) }.to_vec();
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        session.c1_send(bytes)
    });
    match result_of(result) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// 只接受这个玩家的 C1 连接；`peer` 为 NULL 时不限。未知会话只记错误。
///
/// # Safety
/// `peer` 非空时指向 16 字节可读内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_target(session: u64, peer: *const u8) {
    let _ = guard(|| {
        let target = if peer.is_null() {
            None
        } else {
            // SAFETY: 调用方保证 peer 指向 16 字节可读内存。
            let bytes = unsafe { std::slice::from_raw_parts(peer, 16) };
            Some(radionoise_wire::messages::PlayerId(bytes.try_into().unwrap()))
        };
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        session.c1_target(target);
        Ok(())
    });
}

/// C1 状态位：bit0 监听中，bit1 已连上；未知会话返回 0。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_c1_status(session: u64) -> c_int {
    let Ok(map) = sessions().lock() else {
        return 0;
    };
    map.get(&session).map_or(0, |session| c_int::from(session.c1_status()))
}

/// 本会话的 C1 监听地址，打包成 `u32 条数 | 每条 [u32 长度 | UTF-8]`。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针；返回的缓冲区用 `rn_bytes_free` 释放。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_endpoints(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        Ok(pack_strings(&session.c1_endpoints()))
    });
    finish_bytes(result, out_len)
}

/// 权威最近一次 PEER_LIST 给的对等方，打包成 `u32 条数 | 每条 [16 字节玩家 | u32 地址数 | 每个 [u32 长度 | UTF-8] | u32 区域数 | 每个 [i32 x | i32 z]]`。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针；返回的缓冲区用 `rn_bytes_free` 释放。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_peers(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get_mut(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        let peers = runtime()
            .block_on(session.c1_peers())
            .map_err(|e| e.to_string())?;
        Ok(pack_peers(&peers))
    });
    finish_bytes(result, out_len)
}

/// 最近一次 C1 链路错误，UTF-8 字节；没有错误时长度 0。
///
/// # Safety
/// `out_len` 必须是可写的 u32 指针；返回的缓冲区用 `rn_bytes_free` 释放。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_session_c1_error(session: u64, out_len: *mut u32) -> *mut u8 {
    let result = guard(|| {
        let map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        let session = map
            .get(&session)
            .ok_or_else(|| format!("未知会话 {session}"))?;
        Ok(session.c1_error().unwrap_or_default().into_bytes())
    });
    finish_bytes(result, out_len)
}

/// 停止 C1 监听并关掉当前链路。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_c1_stop(session: u64) {
    let _ = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        if let Some(session) = map.get_mut(&session) {
            session.c1_stop();
        }
        Ok(())
    });
}

fn pack_strings(values: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(values.len() as u32).to_le_bytes());
    for value in values {
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// 回填目标打包：u32 个数，每个目标 region_x、region_z（i32）、epoch、tick（u64）、u32 条目数，
/// 每条 chunk_x、chunk_z（i32）与 32 字节 blob id。
fn pack_rollbacks(targets: &[RollbackTarget]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(targets.len() as u32).to_le_bytes());
    for target in targets {
        out.extend_from_slice(&target.region.x.to_le_bytes());
        out.extend_from_slice(&target.region.z.to_le_bytes());
        out.extend_from_slice(&target.epoch.to_le_bytes());
        out.extend_from_slice(&target.tick.to_le_bytes());
        out.extend_from_slice(&(target.entries.len() as u32).to_le_bytes());
        for entry in &target.entries {
            out.extend_from_slice(&entry.chunk.x.to_le_bytes());
            out.extend_from_slice(&entry.chunk.z.to_le_bytes());
            out.extend_from_slice(&entry.blob.0);
        }
    }
    out
}

fn pack_peers(peers: &[PeerEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(peers.len() as u32).to_le_bytes());
    for peer in peers {
        out.extend_from_slice(&peer.player.0);
        out.extend_from_slice(&(peer.endpoints.len() as u32).to_le_bytes());
        for endpoint in &peer.endpoints {
            out.extend_from_slice(&(endpoint.len() as u32).to_le_bytes());
            out.extend_from_slice(endpoint.as_bytes());
        }
        out.extend_from_slice(&(peer.regions.len() as u32).to_le_bytes());
        for region in &peer.regions {
            out.extend_from_slice(&region.x.to_le_bytes());
            out.extend_from_slice(&region.z.to_le_bytes());
        }
    }
    out
}

/// 释放会话。
#[unsafe(no_mangle)]
pub extern "C" fn rn_session_free(session: u64) {
    let _ = guard(|| {
        let mut map = sessions()
            .lock()
            .map_err(|_| "会话表锁坏了".to_string())?;
        map.remove(&session);
        Ok(())
    });
}

/// 释放 `rn_session_*` 返回的缓冲区。
///
/// # Safety
/// `ptr` 必须来自本库，`len` 必须是当时写进 `out_len` 的值；同一个缓冲区只能释放一次。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_bytes_free(ptr: *mut u8, len: u32) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: 调用方保证 ptr/len 来自 Box<[u8]> 的 into_raw。
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len as usize)) });
}

/// 最近一次失败的原因；没有时返回空指针。字符串在下一次失败前有效。
#[unsafe(no_mangle)]
pub extern "C" fn rn_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| match slot.borrow().as_ref() {
        Some(text) => text.as_ptr(),
        None => std::ptr::null(),
    })
}

/// 用给出的组件跑一遍加入方 / 权威的握手闭环。0 成功，-1 参数错，-2 运行时起不来，-3 闭环失败。
///
/// # Safety
/// `wasm_path` 必须指向以 NUL 结尾的路径。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rn_loopback_selftest(wasm_path: *const c_char) -> c_int {
    if wasm_path.is_null() {
        return -1;
    }
    let Ok(path) = unsafe { CStr::from_ptr(wasm_path) }.to_str() else {
        return -1;
    };
    match runtime().block_on(radionoise_host_probe::loopback(path)) {
        Ok(()) => 0,
        Err(_) => -3,
    }
}
