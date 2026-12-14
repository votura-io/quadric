//! Runs the driver's operations (`lib.rs`), for the x86 audit's program.

fn main() {
    let tag = std::env::args().count() as u8;
    println!("{}", quadric_mayo_doit_driver::run(tag));
}
