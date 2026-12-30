//! Pumpkin 侧宿主空壳。
use radionoise_host_probe::{caps, probe};

#[tokio::main(flavor = "current_thread")]
async fn main() -> wasmtime::Result<()> {
    let wasm = std::env::args().nth(1).expect("缺少组件路径");
    probe(&wasm, caps(false), "pumpkin").await
}
