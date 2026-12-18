//! The probes of the repository's `tools/sites` (its README, "The probes"), compiled only with
//! `--cfg quadric_uov_probes`: functions that side-channel-toolkit's `ct-asmcheck` checks on the
//! targets without an instruction audit for conditional branches, memory addresses and divisions
//! that depend on secrets. Each takes its arguments through pointers, which the checker takes as
//! public, and every value that it loads through them is secret to the checker. Each calls a
//! kernel that the operations apply to secrets on these targets, where the portable code runs:
//! the products and inverses of both fields, which the elimination of signing and its back
//! substitution take, the tables of a scalar, the test of a pivot, the addition of a row under a
//! mask, `subtle`'s comparison, and with the feature `constant-time` the products and scalings of
//! vectors, which the build without it looks up at addresses given by the data, as the README
//! says. The vectors are changed in place: a copy of the input first would be a call of
//! compiler-builtins' `memcpy`, whose path for a source and a destination of different alignments
//! stores at an offset on its stack that the checker does not bound, so that it counts the whole
//! stack secret (its documented limit). `quadric_uov_leaky_*` plant a leak each, which the checker
//! must find on every target.

use core::hint::black_box;

use subtle::ConstantTimeEq;

use crate::gf256::{self, MulTable};
#[cfg(feature = "constant-time")]
use crate::gf256::{Gf16, Gf16Packed, Gf256, portable};

/// The 32 bytes of a table, `lo` then `hi`.
fn table_bytes(table: MulTable) -> [u8; 32] {
    // SAFETY: `MulTable` is `repr(C, align(16))` with two `[u8; 16]`, `lo` then `hi`, so 32 bytes
    // without padding, the size of the array, and every bit pattern is a valid `[u8; 32]`.
    unsafe { core::mem::transmute::<MulTable, [u8; 32]>(table) }
}

/// The product of two elements of GF(256) ([`gf256::mul`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf256_mul(input: &[u8; 2], output: &mut u8) {
    *output = gf256::mul(input[0], input[1]);
}

/// The inverse of an element of GF(256), the pivot's in the elimination ([`gf256::inv`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf256_inv(input: &u8, output: &mut u8) {
    *output = gf256::inv(*input);
}

/// The product of two elements of GF(16) ([`crate::gf16::mul`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_mul(input: &[u8; 2], output: &mut u8) {
    *output = crate::gf16::mul(input[0] & 0x0f, input[1] & 0x0f);
}

/// The inverse of an element of GF(16), the pivot's in the elimination of uov-Is
/// ([`crate::gf16::inv`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_inv(input: &u8, output: &mut u8) {
    *output = crate::gf16::inv(*input & 0x0f);
}

/// The table of a scalar of GF(256) ([`MulTable::new`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf256_table(input: &u8, output: &mut [u8; 32]) {
    *output = table_bytes(MulTable::new(*input));
}

/// The table of a scalar of GF(16) for vectors one element a byte ([`crate::gf16::table`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_table(input: &u8, output: &mut [u8; 32]) {
    *output = table_bytes(crate::gf16::table(*input & 0x0f));
}

/// The table of a scalar of GF(16) for vectors packed two elements a byte
/// ([`crate::gf16::packed_table`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_packed_table(input: &u8, output: &mut [u8; 32]) {
    *output = table_bytes(crate::gf16::packed_table(*input & 0x0f));
}

/// Whether a pivot is nonzero, as 0 or 1 ([`gf256::is_nonzero`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_is_nonzero(input: &u8, output: &mut u8) {
    *output = gf256::is_nonzero(*input);
}

/// `acc += x & mask`, the addition of a row under a mask in the elimination with the feature
/// `constant-time` ([`gf256::add_masked`]).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_add_masked(acc: &mut [u8; 32], x: &[u8; 32], mask: &u8) {
    gf256::add_masked(acc, x, *mask);
}

/// `subtle`'s comparison of two secrets of 32 bytes, the secret keys' with the feature
/// `constant-time`, as the `u8` of its `Choice`.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_ct_eq(input: &[u8; 64], output: &mut u8) {
    *output = input[..32].ct_eq(&input[32..]).unwrap_u8();
}

/// `acc += c · x` over GF(256) by the table of `c`, the product of the portable code that the
/// elimination and the sums of products of signing and key generation run
/// ([`portable::madd_table_in`]): with the feature `constant-time` the scalar of the table times
/// the vector, without lookups. The table comes from memory, as the sums of products take it: the
/// tables themselves are the probes `quadric_uov_probe_*_table`.
#[cfg(feature = "constant-time")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf256_madd(acc: &mut [u8; 32], x: &[u8; 32], table: &MulTable) {
    portable::madd_table_in::<Gf256>(acc, x, table);
}

/// The same over GF(16), one element a byte.
#[cfg(feature = "constant-time")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_madd(acc: &mut [u8; 32], x: &[u8; 32], table: &MulTable) {
    portable::madd_table_in::<Gf16>(acc, x, table);
}

/// The same over GF(16), two elements a byte.
#[cfg(feature = "constant-time")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_packed_madd(
    acc: &mut [u8; 32],
    x: &[u8; 32],
    table: &MulTable,
) {
    portable::madd_table_in::<Gf16Packed>(acc, x, table);
}

/// `x = c · x` over GF(256), the scaling of the pivot's row by its inverse in the elimination
/// ([`gf256::scale_in`]).
#[cfg(feature = "constant-time")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf256_scale(x: &mut [u8; 32], c: &u8) {
    gf256::scale_in::<Gf256>(x, *c);
}

/// The same over GF(16), one element a byte.
#[cfg(feature = "constant-time")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_scale(x: &mut [u8; 32], c: &u8) {
    gf256::scale_in::<Gf16>(x, *c & 0x0f);
}

/// The same over GF(16), two elements a byte.
#[cfg(feature = "constant-time")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_probe_gf16_packed_scale(x: &mut [u8; 32], c: &u8) {
    gf256::scale_in::<Gf16Packed>(x, *c & 0x0f);
}

/// Adds one to `output`, a call that a branch must skip ([`quadric_uov_leaky_branch`]).
#[inline(never)]
fn tick(output: &mut u32) {
    *output = black_box(*output).wrapping_add(1);
}

/// A leak planted on purpose: a branch on a bit of a secret, around a call that no select can
/// replace.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_leaky_branch(input: &u32, output: &mut u32) {
    if *input & 1 == 1 {
        tick(output);
    }
}

/// A table that [`quadric_uov_leaky_index`] reads.
static LEAKY_TABLE: [u8; 16] = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];

/// A leak planted on purpose: a load at an index given by a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_leaky_index(input: &u8, output: &mut u8) {
    *output = LEAKY_TABLE[usize::from(*input & 15)];
}

/// A leak planted on purpose: a division by a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_uov_leaky_division(input: &[u32; 2], output: &mut u32) {
    *output = input[0] / (input[1] | 1);
}

/// The addresses of the probes, folded into one value: a program that takes it links them all,
/// which the checker needs (`tools/qemu`, and `tests/kat.rs` on riscv64).
pub fn keep() -> usize {
    let probes: [*const (); 13] = [
        quadric_uov_probe_gf256_mul as *const (),
        quadric_uov_probe_gf256_inv as *const (),
        quadric_uov_probe_gf16_mul as *const (),
        quadric_uov_probe_gf16_inv as *const (),
        quadric_uov_probe_gf256_table as *const (),
        quadric_uov_probe_gf16_table as *const (),
        quadric_uov_probe_gf16_packed_table as *const (),
        quadric_uov_probe_is_nonzero as *const (),
        quadric_uov_probe_add_masked as *const (),
        quadric_uov_probe_ct_eq as *const (),
        quadric_uov_leaky_branch as *const (),
        quadric_uov_leaky_index as *const (),
        quadric_uov_leaky_division as *const (),
    ];
    #[cfg(feature = "constant-time")]
    let constant_time: [*const (); 6] = [
        quadric_uov_probe_gf256_madd as *const (),
        quadric_uov_probe_gf16_madd as *const (),
        quadric_uov_probe_gf16_packed_madd as *const (),
        quadric_uov_probe_gf256_scale as *const (),
        quadric_uov_probe_gf16_scale as *const (),
        quadric_uov_probe_gf16_packed_scale as *const (),
    ];
    #[cfg(not(feature = "constant-time"))]
    let constant_time: [*const (); 0] = [];
    probes
        .iter()
        .chain(&constant_time)
        .fold(0, |a, &p| a ^ black_box(p).addr())
}
