//! Probes for side-channel-toolkit's `ct-asmcheck`, compiled only with
//! `--cfg quadric_mayo_probes` (the repository's `tools/sites/README.md`): the kernels on secrets
//! whose code bare-metal 32-bit Arm and riscv64 compile differently from x86 and AArch64 (the
//! forms and barriers of those targets), and three leaks planted on purpose, which the checker
//! must find there.
//!
//! The checker takes every value that a function loads from memory as secret, its own stack and the
//! program's constants aside, and its arguments as public: each probe reads its secrets through a
//! pointer and takes its dimensions as constants. The kernels that allocate (the echelon form, the
//! back substitution) are not probed, since the checker would follow the allocator's code, whose
//! state it takes as secret, nor those that check a slice's bounds out of a probe's sight (the
//! panic handler likewise): the records of `tools/sites` cover them.

use core::hint::black_box;

use crate::gf16::{self, Masks};
use crate::solve;

/// $`a \cdot b`$ in $`\mathbb{F}_{16}`$ ([`gf16::mul`]): the masks of the bits of `a`.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_mul(input: &[u8; 2], output: &mut u8) {
    *output = gf16::mul(input[0] & 0xf, input[1] & 0xf);
}

/// $`a^{-1}`$ ([`gf16::inv`]), four products.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_inv(input: &u8, output: &mut u8) {
    *output = gf16::inv(*input & 0xf);
}

/// `a` times the eight elements of `b` ([`gf16::mul_fx8`]), the product of the back substitution.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_mul_fx8(a: &u8, b: &u64, output: &mut u64) {
    *output = gf16::mul_fx8(*a & 0xf, *b & 0x0f0f_0f0f_0f0f_0f0f);
}

/// `acc += c · e` for an m-vector of four limbs ([`gf16::x_powers`], [`Masks::new`] and
/// [`gf16::madd_masked`]): the masks of a secret scalar and the multiples of a secret m-vector.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_madd_masked(c: &u8, e: &[u64; 4], acc: &mut [u64; 4]) {
    let powers = gf16::x_powers(e);
    gf16::madd_masked(acc, &powers, &Masks::new(*c & 0xf));
}

/// `acc[j] += f_j · e` for four secret scalars ([`gf16::madd_columns`]), the loop of the products
/// of matrices of scalars by matrices of m-vectors.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_madd_columns(
    f: &[u8; 4],
    e: &[u64; 4],
    acc: &mut [[u64; 4]; 4],
) {
    let masks = [
        Masks::new(f[0] & 0xf),
        Masks::new(f[1] & 0xf),
        Masks::new(f[2] & 0xf),
        Masks::new(f[3] & 0xf),
    ];
    gf16::madd_columns::<4, 1>(acc, e, &masks);
}

/// The masks of `y − A r` ([`solve::subtract_a_times_r`]), its form as there: the bits of a word
/// spread over their bytes, times 255 as a shift and a subtraction through
/// [`gf16::opaque_other`], which keeps them from becoming a multiplication by 255 (a call of
/// `__aeabi_lmul` on ARMv6-M). The function itself is not probed: not inlined into a probe, it
/// keeps the checks of its slices' bounds, whose path the checker follows into the panic handler,
/// whose state it takes as secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_opaque_other(input: &u64, output: &mut u64) {
    let bits = *input & 0x0101_0101_0101_0101;
    *output = gf16::opaque_other(bits << 8).wrapping_sub(bits);
}

/// The mask of the leading-one test ([`solve::eq_mask`]): a secret element against zero.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_eq_mask(input: &u8, output: &mut u64) {
    *output = solve::eq_mask(usize::from(*input), 0);
}

/// The mask of the elimination's comparison ([`solve::gt_mask`]) of two secret counts.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_gt_mask(input: &[u8; 2], output: &mut u64) {
    *output = solve::gt_mask(usize::from(input[0]), usize::from(input[1]));
}

/// The OR of the bytes of a row ([`gf16::or_bytes`]), the rank test before its declassification:
/// 41 bytes, a row of MAYO_1's system (`k·o + 1`).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_or_bytes(input: &[u8; 41], output: &mut u8) {
    *output = gf16::or_bytes(input);
}

/// Elements 5 and 37 of a secret m-vector of four limbs ([`gf16::element`]), the indices public.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_probe_element(limbs: &[u64; 4], output: &mut [u8; 2]) {
    output[0] = gf16::element(limbs, 5);
    output[1] = gf16::element(limbs, 37);
}

/// A call of a function that the checker follows, so that the planted branch is one.
#[inline(never)]
fn tick(output: &mut u32) {
    *output = black_box(*output).wrapping_add(1);
}

/// A leak planted on purpose: a call on a secret bit, a conditional branch on a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_leaky_branch(input: &u32, output: &mut u32) {
    if *input & 1 == 1 {
        tick(output);
    }
}

/// The table of [`quadric_mayo_leaky_index`], sixteen bytes of no meaning.
static TABLE: [u8; 16] = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];

/// A leak planted on purpose: a load at a secret index of a static table.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_leaky_index(input: &u8, output: &mut u8) {
    *output = TABLE[usize::from(*input & 15)];
}

/// A leak planted on purpose: a division by a secret (`UDIV`, `__aeabi_uidiv` on ARMv6-M, `divuw`
/// on riscv64).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_leaky_division(input: &[u32; 2], output: &mut u32) {
    *output = input[0] / (input[1] | 1);
}

/// The addresses of every probe, which a program that takes this value links in: the bare-metal
/// program (`tools/qemu`) and the test `kat` take it when built with the cfg.
pub fn keep() -> usize {
    [
        quadric_mayo_probe_mul as *const () as usize,
        quadric_mayo_probe_inv as *const () as usize,
        quadric_mayo_probe_mul_fx8 as *const () as usize,
        quadric_mayo_probe_madd_masked as *const () as usize,
        quadric_mayo_probe_madd_columns as *const () as usize,
        quadric_mayo_probe_opaque_other as *const () as usize,
        quadric_mayo_probe_eq_mask as *const () as usize,
        quadric_mayo_probe_gt_mask as *const () as usize,
        quadric_mayo_probe_or_bytes as *const () as usize,
        quadric_mayo_probe_element as *const () as usize,
        quadric_mayo_leaky_branch as *const () as usize,
        quadric_mayo_leaky_index as *const () as usize,
        quadric_mayo_leaky_division as *const () as usize,
    ]
    .iter()
    .fold(0, |a, &p| a ^ black_box(p))
}
