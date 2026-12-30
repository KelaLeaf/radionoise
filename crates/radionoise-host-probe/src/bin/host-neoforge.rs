//! 客户端（NeoForge 侧）宿主空壳。
use radionoise_host_probe::{caps, probe};

#[tokio::main(flavor = "current_thread")]
async fn main() -> wasmtime::Result<()> {
    let wasm = std::env::args().nth(1).expect("缺少组件路径");
    probe(&wasm, caps(true), "client").await
}
