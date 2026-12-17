//! The board's memory (`memory.x`) for cortex-m-rt's linker script `link.x`, which the program
//! links with, and the target's name for its report.

use std::{env, fs, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("memory.x"), include_bytes!("memory.x")).expect("memory.x");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!(
        "cargo:rustc-env=QEMU_TARGET={}",
        env::var("TARGET").expect("TARGET")
    );
    println!("cargo:rerun-if-changed=memory.x");
}
