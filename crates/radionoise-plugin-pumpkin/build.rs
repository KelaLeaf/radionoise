use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let source = manifest.join("../../assets/demo-pack");
    let mut files = Vec::new();
    collect(&source, &source, &mut files);
    files.sort();
    println!("cargo:rerun-if-changed={}", source.display());

    let mut generated = String::from("pub const DEMO_PACK_FILES: &[(&str, &[u8])] = &[\n");
    for name in &files {
        println!("cargo:rerun-if-changed={}", source.join(name).display());
        generated.push_str(&format!(
            "    ({name:?}, include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../assets/demo-pack/\", {name:?}))),\n"
        ));
    }
    generated.push_str("];\n");
    let destination = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("demo_pack.rs");
    fs::write(destination, generated).expect("write demo pack source");
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<String>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read demo pack directory")
        .map(|entry| entry.expect("read entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(root, &path, files);
        } else {
            files.push(
                path.strip_prefix(root)
                    .expect("relative path")
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
}
