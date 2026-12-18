//! Probes for side-channel-toolkit's `ct-asmcheck` (the repository's `tools/sites`), compiled only
//! with `--cfg quadric_mqom_probes`: the kernels that take secrets and that 32-bit Arm and
//! RISC-V compile differently, each in a function that reads its secrets through a pointer and
//! takes its public values as constants, as the checker assumes, and three functions with a leak
//! planted on purpose, which the checker must find on every target.
//!
//! - The forms of 0.1.8 on words of secrets: the doubling [`field::xtime_word_rt`], the eight
//!   products of GF(256) in a word [`field::mul_word_rt`], and the broadcast of a byte
//!   [`field::splat_byte_rt`], which [`crate::mq::Lanes::broadcast`] fills its vectors with and the
//!   low-memory mode's products by a scalar take (an allocation, which the checker's model does
//!   not fit, keeps the broadcast itself out).
//! - The lane products of the PIOP ([`LaneDot`]) over GF(256) and GF(2¹⁶), and in the low-memory
//!   mode by a scalar, of one word a vector: the checker takes the whole stack as secret once a
//!   store lands at an index it cannot bound, as the loop over the words of a wider accumulator
//!   is, and then the loops' counters too.
//! - The lift of a nibble of x into the extension ([`Base::lift`]) and the reading of the bits and
//!   nibbles of x ([`Base::get`]).
//! - In the low-memory mode, the masks of the bits of the products `x_j·x_k` of key generation in
//!   words of 64 bits (`mq::product_masks`).
//!
//! The bitsliced cipher has no probe: its block function is not inlined, and it reads λ, the
//! rounds and the round keys from the cipher's state through a pointer, which the checker takes
//! as secret. Its code in the programs is in the records of `tools/sites` (its branches test λ,
//! counts and positions, and its rounds have none).
//!
//! [`probes::keep`](keep) gives their addresses, which the programs that link them take
//! (`tools/qemu` and the test `kat`), so that the linker keeps them.

use core::hint::black_box;

use crate::field::{self, LaneDot};
use crate::params::Base;

/// [`field::xtime_word_rt`] of a word of eight secret elements of GF(256).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_xtime_word(input: &u64, output: &mut u64) {
    *output = field::xtime_word_rt(*input);
}

/// [`field::mul_word_rt`], the eight products of GF(256) of two words of secrets.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_mul_word(input: &[u64; 2], output: &mut u64) {
    *output = field::mul_word_rt(input[0], input[1]);
}

/// [`field::splat_byte_rt`] of a secret byte, the eight copies that a vector of lanes is filled
/// with.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_splat_byte(input: &u8, output: &mut [u64; 2]) {
    output.fill(field::splat_byte_rt(*input));
}

/// The sum of the lane products of GF(256) of two pairs of vectors of secrets, a word each.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_lane_dot256(input: &[[u64; 1]; 4], output: &mut [u64; 1]) {
    let mut dot = LaneDot::<1>::new();
    dot.add256(&input[0], &input[1]);
    dot.add256(&input[2], &input[3]);
    dot.finish256(output);
}

/// The sum of the lane products of GF(2¹⁶) of two vectors of secrets (low and high words), with
/// the five doublings of the sum of the high halves' products.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_lane_dot65536(
    input: &[[u64; 1]; 4],
    output: &mut [[u64; 1]; 2],
) {
    let mut dot = LaneDot::<1>::new();
    dot.add65536(&input[0], &input[1], &input[2], &input[3]);
    let [lo, hi] = output;
    dot.finish65536(lo, hi);
}

/// The low-memory mode's lane products of GF(256) and GF(2¹⁶) of a vector of secrets by a secret
/// element in every lane.
#[cfg(quadric_mqom_memory = "low")]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_lane_dot_scalar(
    input: &([[u64; 1]; 2], u16),
    output: &mut [[u64; 1]; 3],
) {
    let (vector, s) = input;
    let mut dot = LaneDot::<1>::new();
    dot.add256_scalar(&vector[0], s);
    dot.finish256(&mut output[0]);
    let mut dot = LaneDot::<1>::new();
    dot.add65536_scalar(&vector[0], &vector[1], s);
    let [_, lo, hi] = output;
    dot.finish65536(lo, hi);
}

/// The lift of a secret nibble of x into the extension ([`Base::lift`] over GF(16)).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_lift16(input: &u8, output: &mut u16) {
    *output = Base::Gf16.lift(*input & 0xf);
}

/// The bits and the nibbles of four secret bytes of x ([`Base::get`] at public positions).
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_base_get(input: &[u8; 4], output: &mut [u8; 40]) {
    let (bits, nibbles) = output.split_at_mut(32);
    for (j, b) in bits.iter_mut().enumerate() {
        *b = Base::Gf2.get(input, j);
    }
    for (j, v) in nibbles.iter_mut().enumerate() {
        *v = Base::Gf16.get(input, j);
    }
}

/// The masks of the bits of eight products `x_j·x_k` of GF(16), in the bytes of words
/// (`mq::product_masks`, the step of the low-memory mode's key generation in words of 64
/// bits), from the masks of the bits of `x_j` (`input[..4]`) and the words of `ρᵈ·x_k`
/// (`input[4..]`).
#[cfg(all(
    quadric_mqom_memory = "low",
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
))]
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_probe_product_masks(input: &[u64; 8], output: &mut [u64; 4]) {
    let m = [input[0], input[1], input[2], input[3]];
    *output = crate::mq::product_masks(&m, [input[4], input[5], input[6], input[7]]);
}

/// A call, made or not by a bit of a secret: a conditional branch on a secret.
#[inline(never)]
fn tick(output: &mut u32) {
    *output = black_box(*output).wrapping_add(1);
}

/// A leak planted on purpose: a branch on a bit of a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_leaky_branch(input: &u32, output: &mut u32) {
    if *input & 1 == 1 {
        tick(output);
    }
}

/// A table for [`quadric_mqom_leaky_index`].
static TABLE: [u8; 16] = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];

/// A leak planted on purpose: a load at an index of a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_leaky_index(input: &u8, output: &mut u8) {
    *output = TABLE[usize::from(*input & 15)];
}

/// A leak planted on purpose: a division by a secret.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mqom_leaky_division(input: &[u32; 2], output: &mut u32) {
    *output = input[0] / (input[1] | 1);
}

/// The addresses of the probes, which a program takes so that the linker keeps them.
pub fn keep() -> usize {
    let probes: &[*const ()] = &[
        quadric_mqom_probe_xtime_word as *const (),
        quadric_mqom_probe_mul_word as *const (),
        quadric_mqom_probe_splat_byte as *const (),
        quadric_mqom_probe_lane_dot256 as *const (),
        quadric_mqom_probe_lane_dot65536 as *const (),
        quadric_mqom_probe_lift16 as *const (),
        quadric_mqom_probe_base_get as *const (),
        quadric_mqom_leaky_branch as *const (),
        quadric_mqom_leaky_index as *const (),
        quadric_mqom_leaky_division as *const (),
    ];
    #[cfg(quadric_mqom_memory = "low")]
    let extra = black_box(quadric_mqom_probe_lane_dot_scalar as *const ()) as usize;
    #[cfg(not(quadric_mqom_memory = "low"))]
    let extra = 0;
    #[cfg(all(
        quadric_mqom_memory = "low",
        not(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))
    ))]
    let extra = extra ^ black_box(quadric_mqom_probe_product_masks as *const ()) as usize;
    probes.iter().fold(extra, |a, &p| a ^ black_box(p) as usize)
}
