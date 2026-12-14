use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=LACHANSO_PAYLOAD_EXE");
    println!("cargo:rustc-check-cfg=cfg(has_embedded_exe)");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let dest = out_dir.join("payload_exe.bin");

    if let Ok(src_str) = env::var("LACHANSO_PAYLOAD_EXE") {
        let src = PathBuf::from(&src_str);
        if src.is_file() {
            println!("cargo:rerun-if-changed={}", src.display());
            fs::copy(&src, &dest).expect("Failed to copy LACHANSO_PAYLOAD_EXE into OUT_DIR");
            println!("cargo:rustc-cfg=has_embedded_exe");
            return;
        }
    }

    fs::write(&dest, &[]).expect("Failed to write placeholder payload_exe.bin");
}
