//! Probes for side-channel-toolkit's `ct-asmcheck`, which the repository's `tools/sites` runs on
//! the targets without an instruction audit (its README.md, "The probes"), built only with
//! `--cfg quadric_qruov_probes` and off x86 and AArch64. Each `quadric_qruov_probe_` function
//! takes the secrets of a kernel through a pointer and its public values as constants, as the
//! checker assumes, and must have no finding: the reductions and operations of F_q (`field.rs`),
//! the masks of the sampler of secret bytes (`sample.rs`), the differences and sums of
//! key generation's transform (`emi.rs`) and the masks of the elimination of signing (`solve.rs`),
//! in their modules, each the kernel inlined into its probe. The three `quadric_qruov_leaky_`
//! functions here each plant a leak, a branch, a load at an index and a division on a secret, which
//! the checker must find on every target.

use core::hint::black_box;

/// Adds one to `*out` out of line, so that the call stays a call.
#[inline(never)]
fn tick(out: &mut u32) {
    *out = black_box(*out).wrapping_add(1);
}

/// A branch on a secret bit: a call made or not.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_qruov_leaky_branch(secret: &u32, out: &mut u32) {
    if *secret & 1 == 1 {
        tick(out);
    }
}

/// A table of the program's constants.
static TABLE: [u8; 16] = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];

/// A load at an address of a secret: the table at a secret index.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_qruov_leaky_index(secret: &u8, out: &mut u8) {
    *out = TABLE[usize::from(*secret & 15)];
}

/// A division by a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_qruov_leaky_division(secret: &[u32; 2], out: &mut u32) {
    *out = secret[0] / (secret[1] | 1);
}

/// The addresses of every probe, which the programs that link them take (`tools/qemu`, a test of
/// `tests/kat.rs`), so that the linker keeps them.
pub fn keep() -> usize {
    [
        quadric_qruov_leaky_branch as *const (),
        quadric_qruov_leaky_index as *const (),
        quadric_qruov_leaky_division as *const (),
    ]
    .iter()
    .fold(0, |a, &p| a ^ black_box(p as usize))
        ^ crate::field::probes::keep()
        ^ crate::sample::probes::keep()
        ^ crate::emi::probes::keep()
        ^ crate::solve::probes::keep()
}
