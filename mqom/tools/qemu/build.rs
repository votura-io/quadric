//! The board's memory (`memory.x`) for cortex-m-rt's linker script `link.x`, which the program
//! links with, where the debugging information of discarded code points, and the target's name
//! for its report.

use std::{env, fs, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("memory.x"), include_bytes!("memory.x")).expect("memory.x");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    // The debugging information of the functions that the linker discards points at 0xffffffff,
    // not at lld's 0, where this program's code starts: the repository's tools/sites reads the
    // line tables, which would otherwise give the code at the start of the flash the lines of
    // compiler-builtins' and core's discarded functions. The code is the same.
    for section in [".debug_line", ".debug_info", ".debug_aranges"] {
        println!("cargo:rustc-link-arg-bins=-zdead-reloc-in-nonalloc={section}=0xffffffff");
    }
    println!(
        "cargo:rustc-env=QEMU_TARGET={}",
        env::var("TARGET").expect("TARGET")
    );
    println!("cargo:rerun-if-changed=memory.x");
}
