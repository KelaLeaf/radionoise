//! 两个组件实例（加入方 / 权威）之间的握手闭环。
use radionoise_host_probe::loopback;

#[tokio::main(flavor = "current_thread")]
async fn main() -> wasmtime::Result<()> {
    let wasm = std::env::args().nth(1).expect("缺少组件路径");
    loopback(&wasm).await
}
