//! Arithmetic in $`\mathbb{F}_{16} = \mathbb{F}_2[x]/(x^4 + x + 1)`$ (`simple_arithmetic.h`,
//! `generic/arithmetic_dynamic.h`) and the encodings of section 2.1.4 of the specification.
//!
//! An element is a nibble whose bit `i` is the coefficient of $`x^i`$ (`EncodeF16`). A vector of
//! `m` elements, an m-vector, lives in `L = ⌈m/16⌉` 64-bit limbs, element `j` in bits
//! `4(j mod 16) .. 4(j mod 16) + 3` of limb `⌊j/16⌋`: the little-endian reading of its byte
//! encoding, which puts element `2i` in the low nibble of byte `i` (`Encode_vec`). Elements past
//! `m` in the last limb are zero. The operations on m-vectors take arrays `[u64; L]`, with `L` a
//! constant of the parameter set ([`crate::params::with_shape`]).
//!
//! No product branches on its operands, indexes memory with them or multiplies them as integers.
//! The product of an m-vector `e` by a scalar `c` sums the multiples `e`, `x·e`, `x²·e` and `x³·e`
//! ([`x_powers`], shifts and XORs) selected by masks of the bits of `c` ([`Masks`],
//! [`madd_masked`]). The multiples serve every scalar that multiplies `e`, so a product costs four
//! masks and XORs a limb, where the reference's `m_vec_mul_add` multiplies four times (its form is
//! kept for the tests, `Mults` and `madd`). The scalar products select with masks too. The masks
//! pass through an optimization barrier, without which the compiler, knowing a mask to be 0 or all
//! ones, may turn a masked select into a branch (the reference XORs a volatile zero into the
//! scalar for the same reason).

use alloc::vec::Vec;
use core::hint::black_box;

use zeroize::Zeroize;

/// The low bit of every nibble.
const LSB: u64 = 0x1111_1111_1111_1111;
/// The high bit of every nibble.
const MSB: u64 = 0x8888_8888_8888_8888;

/// $`a \cdot b`$ (`mul_f`): the carry-less product of the nibbles by masks, then the reduction
/// modulo $`x^4 + x + 1`$.
#[inline]
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    let m = black_box([
        0u8.wrapping_sub(bit(a, 0)),
        0u8.wrapping_sub(bit(a, 1)),
        0u8.wrapping_sub(bit(a, 2)),
        0u8.wrapping_sub(bit(a, 3)),
    ]);
    let p = (m[0] & b) ^ (m[1] & (b << 1)) ^ (m[2] & (b << 2)) ^ (m[3] & (b << 3));
    // x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2 (the high nibble through `opaque`, as `bit`)
    let top = opaque(u64::from(p & 0xf0)) as u8;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f
}

/// Bit `k` of `a`, the shift through [`opaque`]: a shift and a mask of one value become `BEXTR`
/// (BMI1, not on Intel's list) where LLVM tunes for AMD's processors. The bit through
/// [`opaque_avx1`] as well: with AVX but without AVX2 (`bdver2`) LLVM took the masks of the four
/// bits of a scalar together with `VANDPS`.
#[inline(always)]
fn bit(a: u8, k: u32) -> u8 {
    opaque_avx1(opaque(u64::from(a) >> k) & 1) as u8
}

/// $`a^{-1}`$ as $`a^{14}`$, and 0 for 0 (`inverse_f`).
#[inline]
pub(crate) fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    let a6 = mul(a2, a4);
    mul(a8, a6)
}

/// `a` times each of the eight elements that `b` holds in the low nibbles of its bytes
/// (`mul_fx8`).
#[inline]
pub(crate) fn mul_fx8(a: u8, b: u64) -> u64 {
    let m = black_box([
        0u64.wrapping_sub(u64::from(bit(a, 0))),
        0u64.wrapping_sub(u64::from(bit(a, 1))),
        0u64.wrapping_sub(u64::from(bit(a, 2))),
        0u64.wrapping_sub(u64::from(bit(a, 3))),
    ]);
    let p = (m[0] & b) ^ (m[1] & (b << 1)) ^ (m[2] & (b << 2)) ^ (m[3] & (b << 3));
    let top = p & 0xf0f0_f0f0_f0f0_f0f0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f0f_0f0f_0f0f_0f0f
}

/// The bytes `c`, `c·x`, `c·x²` and `c·x³` in the low nibbles of a word, with the overflow of
/// each byte still in its high nibble (`mul_table`).
#[cfg(test)]
#[inline(always)]
fn mul_table(c: u8) -> u32 {
    let x = u32::from(c) * 0x0804_0201;
    let high = x & 0xf0f0_f0f0;
    x ^ (high >> 4) ^ (high >> 3)
}

/// The factors `c`, `c·x`, `c·x²` and `c·x³` of a scalar `c`, by which [`madd`] multiplies the
/// four bit planes of an m-vector: the reference's form of the product, for the tests.
#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Mults([u64; 4]);

#[cfg(test)]
impl Mults {
    /// The factors of `c`, a nibble.
    #[inline(always)]
    pub(crate) fn new(c: u8) -> Self {
        let t = black_box(mul_table(c));
        Self([
            u64::from(t & 0xf),
            u64::from((t >> 8) & 0xf),
            u64::from((t >> 16) & 0xf),
            u64::from((t >> 24) & 0xf),
        ])
    }
}

/// `c · s` for the sixteen elements of a limb: each bit plane times the factor of its power of
/// `x` (no carry crosses a nibble, as each factor is below 16).
#[cfg(test)]
#[inline(always)]
pub(crate) fn mul_limb(s: u64, c: &Mults) -> u64 {
    ((s & LSB) * c.0[0])
        ^ (((s >> 1) & LSB) * c.0[1])
        ^ (((s >> 2) & LSB) * c.0[2])
        ^ (((s >> 3) & LSB) * c.0[3])
}

/// The masks of the bits of a scalar `c`: mask `b` all ones if bit `b` of `c` is set, else zero.
/// With the multiples of an m-vector by $`x^b`$ ([`x_powers`]) they give its product by `c`
/// without multiplications ([`madd_masked`]). The masks pass through an optimization barrier, so
/// that the compiler cannot turn their use into a select or a branch. Transparent: the SSE2
/// kernels read the four masks at offset 0, an element every 32 bytes.
#[derive(Clone, Copy, Default, Zeroize)]
#[repr(transparent)]
pub(crate) struct Masks([u64; 4]);

impl Masks {
    /// [`Masks::new`] with each mask through [`opaque`] in a register, not through memory, where
    /// that barrier is one (x86 and AArch64), for the loops that compute many masks: the masks of
    /// the echelon form's elimination.
    #[cfg_attr(
        not(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2",
            not(quadric_mayo_backend = "portable")
        )),
        allow(dead_code)
    )]
    #[inline(always)]
    pub(crate) fn new_reg(c: u8) -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
        {
            // the shift through `opaque` before the mask, as in `bit`: no `BEXTR`
            let c = u64::from(c);
            Self(core::array::from_fn(|b| {
                opaque(0u64.wrapping_sub(opaque(c >> b) & 1))
            }))
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        {
            Self::new(c)
        }
    }

    /// The masks of `c`, a nibble (each through [`opaque_avx1`], as its bit in [`bit`]).
    #[inline(always)]
    pub(crate) fn new(c: u8) -> Self {
        Self(black_box(core::array::from_fn(|b| {
            opaque_avx1(0u64.wrapping_sub(u64::from(bit(c, b as u32))))
        })))
    }
}

/// `x` through an empty `asm!` on x86 (x86-64, and i686 in two halves) and AArch64, which holds it
/// in general registers at that point. LLVM can then neither vectorize a loop that passes a secret
/// through it nor fuse the shifts and masks around it, so that the code on secrets keeps to
/// instructions of Intel's list (`AND`, `XOR`, `SHL`, `SHR`, `MOV`) in the builds that `tools/doit`
/// audits: without it, the loops of this module and of the portable products became floating-point
/// logic (`ANDPD`, `VXORPS`) in the default build, and gathers, scatters, `VPERMT2B` and `BZHI`
/// built for newer processors. On AArch64 it keeps such loops off NEON, where LLVM moved secrets
/// between vector and general registers with `FMOV`, which DIT does not cover. On other targets
/// `x` itself, their code unchanged.
#[inline(always)]
pub(crate) fn opaque(x: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut x = x;
        // SAFETY: a template of a comment only, which reads and writes the one register and
        // nothing else.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }
    #[cfg(target_arch = "x86")]
    {
        // the two halves, as `inout(reg)` takes no 64-bit value on i686
        let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
        // SAFETY: a template of a comment only, which reads and writes the two registers and
        // nothing else.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(reg) lo,
                inout(reg) hi,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x = x;
        // SAFETY: a template of a comment only, which reads and writes the one register and
        // nothing else.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    x
}

/// [`opaque`] in builds whose target has AVX but not AVX2 (`-C target-cpu` set to Sandy Bridge, Ivy
/// Bridge or AMD's Bulldozer family, `bdver1` to `bdver4`), `x` itself elsewhere. There LLVM
/// vectorizes the portable code's 64-bit logic into AVX's floating-point instructions on 256 bits
/// (`VANDPS`, `VORPS`, `VXORPS`, `VSHUFPS`, `VBLENDPS`, `VMOVLPS`, `VSHUFPD`, `VMOVUPD`), which
/// Intel's list does not name. The audit finds none of them at these places in the other builds,
/// which compile as without this barrier.
#[inline(always)]
pub(crate) fn opaque_avx1(x: u64) -> u64 {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "avx",
        not(target_feature = "avx2")
    ))]
    {
        opaque(x)
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "avx",
        not(target_feature = "avx2")
    )))]
    {
        x
    }
}

/// [`opaque`] where the target has AMD's TBM (`-C target-cpu` set to `bdver2`, `bdver3` or
/// `bdver4`), `x` itself elsewhere: there LLVM fuses `x | (x − 1)` into TBM's `BLSFILL`, which
/// Intel's list does not hold, so the subtraction passes through it.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(always)]
pub(crate) fn opaque_tbm(x: u64) -> u64 {
    #[cfg(all(target_arch = "x86_64", target_feature = "tbm"))]
    {
        opaque(x)
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "tbm")))]
    {
        x
    }
}

/// The OR of `bytes` (the rank test of the linear system: whether the last row of its echelon form
/// is zero), through [`opaque_avx1`] a byte at a time where the target has AVX but not AVX2, where
/// LLVM made it `VORPS` on 256 bits, and as a plain loop elsewhere.
#[inline(always)]
pub(crate) fn or_bytes(bytes: &[u8]) -> u8 {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "avx",
        not(target_feature = "avx2")
    ))]
    {
        let mut acc = 0u64;
        for &b in bytes {
            acc = opaque_avx1(acc | u64::from(b));
        }
        acc as u8
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "avx",
        not(target_feature = "avx2")
    )))]
    {
        let mut acc = 0u8;
        for &b in bytes {
            acc |= b;
        }
        acc
    }
}

/// [`opaque`] on 32-bit x86 (i686), `x` itself elsewhere. There a 64-bit operation takes two
/// instructions, and LLVM packed words from memory and from general registers into SSE2 registers
/// and worked on them with floating-point logic and shuffles (`ANDPS`, `UNPCKLPS`, `MOVLHPS`,
/// `SHUFPS`) where only the result of an operation on secrets went through [`opaque`]: the
/// operands of the solver's products take it too.
#[inline(always)]
pub(crate) fn opaque_x86(x: u64) -> u64 {
    #[cfg(target_arch = "x86")]
    {
        opaque(x)
    }
    #[cfg(not(target_arch = "x86"))]
    x
}

/// `x` through an empty `asm!` on the targets where [`opaque`] is `x` itself: 32-bit Arm and
/// RISC-V (two halves of 32 bits on the 32-bit ones, as `inout(reg)` takes no 64-bit value there),
/// `core::hint::black_box` on any other, and `x` itself on x86 and AArch64. Where a shift and a
/// subtraction or an addition of the same value have the shape of a multiplication by a
/// constant, LLVM makes them one: on ARMv6-M (`thumbv6m-none-eabi`), which has no 64-bit
/// multiply, a call of `__aeabi_lmul`, and on ARMv7-M a `UMULL`, whose time on the Cortex-M3
/// depends on its operands. Through this barrier the shifted value is one LLVM cannot see.
#[inline(always)]
pub(crate) fn opaque_other(x: u64) -> u64 {
    #[cfg(any(target_arch = "arm", target_arch = "riscv32"))]
    {
        let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
        // SAFETY: a template of a comment only, which reads and writes the two registers and
        // nothing else.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(reg) lo,
                inout(reg) hi,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut x = x;
        // SAFETY: a template of a comment only, which reads and writes the one register and
        // nothing else.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv32",
        target_arch = "riscv64"
    )))]
    {
        black_box(x)
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
    {
        x
    }
}

/// x86 with SSE2 (every x86-64 processor, and i686, whose Rust targets enable it), but for
/// `--cfg quadric_mayo_backend="portable"`: the multiples by the powers of `x`, the masked sums of
/// the products and the sums of m-vectors two limbs to a 128-bit register, the odd limb in the low
/// half, the products of one m-vector by many scalars in one loop ([`madd_columns`]), and for the
/// linear system the products of a column by a scalar sixteen rows a register ([`column_madd`]) and
/// the packing and unpacking of elements sixteen to a register. They are written as assembly so
/// that each instruction is one of Intel's list (`MOVDQU`, `MOVDQA`, `MOVQ`, `PSHUFD`,
/// `PUNPCKLQDQ`, `PUNPCKLBW`, `PUNPCKHBW`, `PACKUSWB`, `PAND`, `POR`, `PXOR`, `PSLLQ`, `PSRLQ`,
/// `PSLLW`, `PSRLW`, and `MOV`, `ADD`, `DEC`, `TEST` and jumps on public counts): LLVM vectorized
/// the same loops into floating-point logic (`ANDPD`, `XORPD`, `SHUFPD`, `MOVLHPS`) in 0.2.4, and
/// the barriers of round 3 kept them scalar, at up to twice the time on processors without AVX2.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_mayo_backend = "portable")
))]
mod sse2 {
    use core::arch::asm;

    use super::{MSB, Masks};

    /// One SSE2 instruction of the kernels below, in the legacy encoding (`PAND d, s`), or where
    /// the build enables AVX (`-C target-cpu=haswell` and later, `x86-64-v3`) in the VEX encoding
    /// of the same operation on the same registers (`VPAND d, d, s`), also on Intel's list. With
    /// AVX the compiler's code beside these kernels uses 256-bit registers, and a legacy SSE
    /// instruction after it, with no `VZEROUPPER` between them, pays the SSE/AVX transition on
    /// Intel's processors (a change of state on Haswell and Broadwell, a merge with the upper
    /// halves from Skylake on).
    #[cfg(not(target_feature = "avx"))]
    macro_rules! sse {
        ($op:literal, $d:expr, $s:expr) => {
            concat!($op, " ", $d, ", ", $s, "\n")
        };
        ($op:literal, $d:expr, $s:expr, $i:expr) => {
            concat!($op, " ", $d, ", ", $s, ", ", $i, "\n")
        };
    }

    /// `sse!` with AVX: moves and shuffles take the same operands, the others the destination as
    /// their first source too.
    #[cfg(target_feature = "avx")]
    macro_rules! sse {
        ("movdqu", $d:expr, $s:expr) => {
            concat!("vmovdqu ", $d, ", ", $s, "\n")
        };
        ("movdqa", $d:expr, $s:expr) => {
            concat!("vmovdqa ", $d, ", ", $s, "\n")
        };
        ("movq", $d:expr, $s:expr) => {
            concat!("vmovq ", $d, ", ", $s, "\n")
        };
        ("movd", $d:expr, $s:expr) => {
            concat!("vmovd ", $d, ", ", $s, "\n")
        };
        ("pshufd", $d:expr, $s:expr, $i:expr) => {
            concat!("vpshufd ", $d, ", ", $s, ", ", $i, "\n")
        };
        ($op:literal, $d:expr, $s:expr) => {
            concat!("v", $op, " ", $d, ", ", $d, ", ", $s, "\n")
        };
    }

    /// The high bit of each nibble in both halves of a register.
    static MSB2: [u64; 2] = [MSB, MSB];

    /// `x · s` on the register `{s}`, `{t}` a scratch register: as `super::times_x`.
    macro_rules! times_x {
        () => {
            concat!(
                sse!("movdqa", "{t}", "{s}"),
                sse!("pand", "{t}", "{msb}"),
                sse!("pxor", "{s}", "{t}"),
                sse!("psllq", "{s}", "1"),
                sse!("psrlq", "{t}", "3"),
                sse!("pxor", "{s}", "{t}"),
                sse!("psllq", "{t}", "1"),
                sse!("pxor", "{s}", "{t}"),
            )
        };
    }

    /// `super::madd_masked`.
    #[inline(always)]
    pub(super) fn madd_masked<const L: usize>(
        acc: &mut [u64; L],
        powers: &[[u64; L]; 4],
        c: &Masks,
    ) {
        // SAFETY: the masks are the four words of `c`, and the loop reads the pairs of limbs of
        // the four rows of `powers`, `8 L` bytes apart, and reads and writes those of `acc`, then
        // the last limb of each when `L` is odd.
        unsafe {
            asm!(
                sse!("movq", "{m0}", "qword ptr [{c}]"),
                sse!("pshufd", "{m0}", "{m0}", "0x44"),
                sse!("movq", "{m1}", "qword ptr [{c} + 8]"),
                sse!("pshufd", "{m1}", "{m1}", "0x44"),
                sse!("movq", "{m2}", "qword ptr [{c} + 16]"),
                sse!("pshufd", "{m2}", "{m2}", "0x44"),
                sse!("movq", "{m3}", "qword ptr [{c} + 24]"),
                sse!("pshufd", "{m3}", "{m3}", "0x44"),
                "mov {n}, {pairs}",
                "test {n}, {n}",
                "jz 3f",
                "2:",
                sse!("movdqu", "{t0}", "xmmword ptr [{p}]"),
                sse!("pand", "{t0}", "{m0}"),
                sse!("movdqu", "{t1}", "xmmword ptr [{p} + {s1}]"),
                sse!("pand", "{t1}", "{m1}"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movdqu", "{t1}", "xmmword ptr [{p} + {s2}]"),
                sse!("pand", "{t1}", "{m2}"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movdqu", "{t1}", "xmmword ptr [{p} + {s3}]"),
                sse!("pand", "{t1}", "{m3}"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movdqu", "{t1}", "xmmword ptr [{a}]"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movdqu", "xmmword ptr [{a}]", "{t0}"),
                "add {p}, 16",
                "add {a}, 16",
                "dec {n}",
                "jnz 2b",
                "3:",
                "mov {n}, {odd}",
                "test {n}, {n}",
                "jz 4f",
                sse!("movq", "{t0}", "qword ptr [{p}]"),
                sse!("pand", "{t0}", "{m0}"),
                sse!("movq", "{t1}", "qword ptr [{p} + {s1}]"),
                sse!("pand", "{t1}", "{m1}"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movq", "{t1}", "qword ptr [{p} + {s2}]"),
                sse!("pand", "{t1}", "{m2}"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movq", "{t1}", "qword ptr [{p} + {s3}]"),
                sse!("pand", "{t1}", "{m3}"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movq", "{t1}", "qword ptr [{a}]"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movq", "qword ptr [{a}]", "{t0}"),
                "4:",
                a = inout(reg) acc.as_mut_ptr() => _,
                p = inout(reg) powers.as_ptr().cast::<u64>() => _,
                c = in(reg) c.0.as_ptr(),
                n = out(reg) _,
                m0 = out(xmm_reg) _,
                m1 = out(xmm_reg) _,
                m2 = out(xmm_reg) _,
                m3 = out(xmm_reg) _,
                t0 = out(xmm_reg) _,
                t1 = out(xmm_reg) _,
                pairs = const L / 2,
                odd = const L % 2,
                s1 = const 8 * L,
                s2 = const 16 * L,
                s3 = const 24 * L,
                options(nostack),
            );
        }
    }

    /// `super::add`.
    #[inline(always)]
    pub(super) fn add<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
        // SAFETY: the loop reads the pairs of limbs of `src` and reads and writes those of
        // `acc`, then the last limb of each when `L` is odd.
        unsafe {
            asm!(
                "mov {n}, {pairs}",
                "test {n}, {n}",
                "jz 3f",
                "2:",
                sse!("movdqu", "{t0}", "xmmword ptr [{s}]"),
                sse!("movdqu", "{t1}", "xmmword ptr [{a}]"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movdqu", "xmmword ptr [{a}]", "{t0}"),
                "add {s}, 16",
                "add {a}, 16",
                "dec {n}",
                "jnz 2b",
                "3:",
                "mov {n}, {odd}",
                "test {n}, {n}",
                "jz 4f",
                sse!("movq", "{t0}", "qword ptr [{s}]"),
                sse!("movq", "{t1}", "qword ptr [{a}]"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movq", "qword ptr [{a}]", "{t0}"),
                "4:",
                a = inout(reg) acc.as_mut_ptr() => _,
                s = inout(reg) src.as_ptr() => _,
                n = out(reg) _,
                t0 = out(xmm_reg) _,
                t1 = out(xmm_reg) _,
                pairs = const L / 2,
                odd = const L % 2,
                options(nostack),
            );
        }
    }

    /// `x · {r}` in place, the masks of the high bits in `{m01}`, `{t}` a scratch register.
    macro_rules! times_x_of {
        ($r:literal) => {
            concat!(
                sse!("movdqa", "{t}", concat!("{", $r, "}")),
                sse!("pand", "{t}", "{m01}"),
                sse!("pxor", concat!("{", $r, "}"), "{t}"),
                sse!("psllq", concat!("{", $r, "}"), "1"),
                sse!("psrlq", "{t}", "3"),
                sse!("pxor", concat!("{", $r, "}"), "{t}"),
                sse!("psllq", "{t}", "1"),
                sse!("pxor", concat!("{", $r, "}"), "{t}"),
            )
        };
    }

    /// One full lane of `e` (two limbs, loaded by `$load` into `{$b01}`) prepared for the products
    /// by masks taken two at a time: with `p_k` its multiple by `x^k`, the four registers hold
    /// `(p0.lo, p1.hi)`, `(p1.lo, p0.hi)`, `(p2.lo, p3.hi)` and `(p3.lo, p2.hi)`, so that the
    /// masks `(m0, m1)` and `(m2, m3)` as they lie in memory, and the same with their halves
    /// swapped, multiply them with one `PAND` each and the four products of a limb meet in its
    /// half of the register. `{m01}` holds the masks of the high bits, `{t}`, `{w01}` and `{w23}`
    /// are scratch registers.
    macro_rules! lane_setup {
        ($load:expr, $b01:literal, $a01:literal, $b23:literal, $a23:literal) => {
            concat!(
                $load,
                sse!("movdqa", concat!("{", $a01, "}"), concat!("{", $b01, "}")),
                times_x_of!($a01),
                sse!("movdqa", concat!("{", $b23, "}"), concat!("{", $a01, "}")),
                times_x_of!($b23),
                sse!("movdqa", concat!("{", $a23, "}"), concat!("{", $b23, "}")),
                times_x_of!($a23),
                sse!("pshufd", "{w01}", concat!("{", $a01, "}"), "0x4e"),
                sse!("pshufd", "{w23}", concat!("{", $b01, "}"), "0x4e"),
                sse!("punpcklqdq", concat!("{", $b01, "}"), "{w01}"),
                sse!("punpcklqdq", concat!("{", $a01, "}"), "{w23}"),
                sse!("pshufd", "{w01}", concat!("{", $a23, "}"), "0x4e"),
                sse!("pshufd", "{w23}", concat!("{", $b23, "}"), "0x4e"),
                sse!("punpcklqdq", concat!("{", $b23, "}"), "{w01}"),
                sse!("punpcklqdq", concat!("{", $a23, "}"), "{w23}"),
            )
        };
    }

    /// The odd last limb of `e` (loaded by `$load` into `{$h01}`, its high half zero) prepared as
    /// `(p0, p1)` and `(p2, p3)`, which `half_column!` multiplies by the masks as they lie in
    /// memory.
    macro_rules! half_setup {
        ($load:expr, $h01:literal, $h23:literal) => {
            concat!(
                $load,
                sse!("movdqa", concat!("{", $h23, "}"), concat!("{", $h01, "}")),
                times_x_of!($h23),
                sse!(
                    "punpcklqdq",
                    concat!("{", $h01, "}"),
                    concat!("{", $h23, "}")
                ),
                times_x_of!($h23),
                sse!("movdqa", "{w01}", concat!("{", $h23, "}")),
                times_x_of!("w01"),
                sse!("punpcklqdq", concat!("{", $h23, "}"), "{w01}"),
            )
        };
    }

    /// The head of the loop over the columns: the masks of column `j`, `(m0, m1)` and `(m2, m3)`,
    /// at `{fe} + {i}`, `{i}` from `−32 N` up to zero, and the same with their halves swapped.
    #[cfg(target_arch = "x86_64")]
    macro_rules! columns_head {
        () => {
            concat!(
                "2:\n",
                sse!("movdqu", "{m01}", "xmmword ptr [{fe} + {i}]"),
                sse!("movdqu", "{m23}", "xmmword ptr [{fe} + {i} + 16]"),
                sse!("pshufd", "{w01}", "{m01}", "0x4e"),
                sse!("pshufd", "{w23}", "{m23}", "0x4e"),
            )
        };
    }

    /// One full lane of one column, the accumulator's at `{acc}` plus the offset: the four
    /// products of `lane_setup!`'s registers by the masks, copied into `{t}`.
    #[cfg(target_arch = "x86_64")]
    macro_rules! lane_column {
        ($off:literal, $b01:literal, $a01:literal, $b23:literal, $a23:literal) => {
            concat!(
                sse!("movdqu", "{a}", concat!("xmmword ptr [{acc} + ", $off, "]")),
                sse!("movdqa", "{t}", "{m01}"),
                sse!("pand", "{t}", concat!("{", $b01, "}")),
                sse!("pxor", "{a}", "{t}"),
                sse!("movdqa", "{t}", "{w01}"),
                sse!("pand", "{t}", concat!("{", $a01, "}")),
                sse!("pxor", "{a}", "{t}"),
                sse!("movdqa", "{t}", "{m23}"),
                sse!("pand", "{t}", concat!("{", $b23, "}")),
                sse!("pxor", "{a}", "{t}"),
                sse!("movdqa", "{t}", "{w23}"),
                sse!("pand", "{t}", concat!("{", $a23, "}")),
                sse!("pxor", "{a}", "{t}"),
                sse!("movdqu", concat!("xmmword ptr [{acc} + ", $off, "]"), "{a}"),
            )
        };
    }

    /// `lane_column!` for the last lane that needs the swapped masks, which it uses up.
    #[cfg(target_arch = "x86_64")]
    macro_rules! lane_column_swapped_last {
        ($off:literal, $b01:literal, $a01:literal, $b23:literal, $a23:literal) => {
            concat!(
                sse!("movdqu", "{a}", concat!("xmmword ptr [{acc} + ", $off, "]")),
                sse!("movdqa", "{t}", "{m01}"),
                sse!("pand", "{t}", concat!("{", $b01, "}")),
                sse!("pxor", "{a}", "{t}"),
                sse!("pand", "{w01}", concat!("{", $a01, "}")),
                sse!("pxor", "{a}", "{w01}"),
                sse!("movdqa", "{t}", "{m23}"),
                sse!("pand", "{t}", concat!("{", $b23, "}")),
                sse!("pxor", "{a}", "{t}"),
                sse!("pand", "{w23}", concat!("{", $a23, "}")),
                sse!("pxor", "{a}", "{w23}"),
                sse!("movdqu", concat!("xmmword ptr [{acc} + ", $off, "]"), "{a}"),
            )
        };
    }

    /// `lane_column!` for the last lane of the column, which uses up all four masks.
    #[cfg(target_arch = "x86_64")]
    macro_rules! lane_column_last {
        ($off:literal, $b01:literal, $a01:literal, $b23:literal, $a23:literal) => {
            concat!(
                sse!("movdqu", "{a}", concat!("xmmword ptr [{acc} + ", $off, "]")),
                sse!("pand", "{m01}", concat!("{", $b01, "}")),
                sse!("pxor", "{a}", "{m01}"),
                sse!("pand", "{w01}", concat!("{", $a01, "}")),
                sse!("pxor", "{a}", "{w01}"),
                sse!("pand", "{m23}", concat!("{", $b23, "}")),
                sse!("pxor", "{a}", "{m23}"),
                sse!("pand", "{w23}", concat!("{", $a23, "}")),
                sse!("pxor", "{a}", "{w23}"),
                sse!("movdqu", concat!("xmmword ptr [{acc} + ", $off, "]"), "{a}"),
            )
        };
    }

    /// The odd last limb of one column: `(m0 p0 + m2 p2, m1 p1 + m3 p3)`, its halves summed by a
    /// swap, into the low half of the accumulator's limb (the masks used up).
    macro_rules! half_column {
        ($off:literal, $h01:literal, $h23:literal) => {
            concat!(
                sse!("pand", "{m01}", concat!("{", $h01, "}")),
                sse!("pand", "{m23}", concat!("{", $h23, "}")),
                sse!("pxor", "{m01}", "{m23}"),
                sse!("pshufd", "{t}", "{m01}", "0x4e"),
                sse!("pxor", "{m01}", "{t}"),
                sse!("movq", "{a}", concat!("qword ptr [{acc} + ", $off, "]")),
                sse!("pxor", "{a}", "{m01}"),
                sse!("movq", concat!("qword ptr [{acc} + ", $off, "]"), "{a}"),
            )
        };
    }

    /// The tail of the loop over the columns: the accumulator `{sb}` bytes further, the next
    /// masks.
    macro_rules! columns_tail {
        () => {
            concat!("add {acc}, {sb}\n", "add {i}, 32\n", "jnz 2b\n")
        };
    }

    /// One kernel of [`madd_columns`] from the template of its setup and of its loop over the
    /// columns, and its xmm registers: `$name` for one target, and `$name2` for two targets with
    /// the same multiples, the loop run again on the second's accumulator and masks (the products
    /// of an entry of `P1` and of its transpose), which i686 reads from memory between the loops.
    ///
    /// # Safety
    ///
    /// `e` and `acc` (and `acc2`) point to the group's lanes in m-vectors of `L` limbs, `acc` (and
    /// `acc2`) to the first of `n ≥ 1` m-vectors `S` apart, all valid for reads and writes, and
    /// `fe` (and `fe2`) one past `n` masks.
    macro_rules! kernel {
        ($(#[$meta:meta])* $name:ident, $name2:ident,
         [$($setup:tt)*], [$($column:tt)*], [$($reg:ident),*]) => {
            $(#[$meta])*
            #[inline(always)]
            unsafe fn $name<const L: usize, const S: usize>(
                acc: *mut u64,
                e: *const u64,
                fe: *const Masks,
                n: usize,
            ) {
                // SAFETY: as the function's contract, `{i}` runs from `−32 n` to zero.
                unsafe {
                    asm!(
                        sse!("movdqu", "{m01}", "xmmword ptr [{k}]"),
                        $($setup)*
                        $($column)*
                        acc = inout(reg) acc => _,
                        e = in(reg) e,
                        fe = in(reg) fe,
                        i = inout(reg) (32 * n).wrapping_neg() => _,
                        k = in(reg) MSB2.as_ptr(),
                        $($reg = out(xmm_reg) _,)*
                        sb = const 8 * L * S,
                        options(nostack),
                    );
                }
            }

            #[cfg(target_arch = "x86_64")]
            #[inline(always)]
            unsafe fn $name2<const L: usize, const S: usize>(
                acc: *mut u64,
                acc2: *mut u64,
                e: *const u64,
                fe: *const Masks,
                fe2: *const Masks,
                n: usize,
            ) {
                // SAFETY: as the function's contract, `{i}` runs from `−32 n` to zero twice.
                unsafe {
                    asm!(
                        sse!("movdqu", "{m01}", "xmmword ptr [{k}]"),
                        $($setup)*
                        $($column)*
                        "mov {acc}, {acc2}",
                        "mov {fe}, {fe2}",
                        "mov {i}, {i2}",
                        $($column)*
                        acc = inout(reg) acc => _,
                        acc2 = in(reg) acc2,
                        e = in(reg) e,
                        // written between the loops: an input the compiler would think unchanged
                        fe = inout(reg) fe => _,
                        fe2 = in(reg) fe2,
                        i = inout(reg) (32 * n).wrapping_neg() => _,
                        i2 = in(reg) (32 * n).wrapping_neg(),
                        k = in(reg) MSB2.as_ptr(),
                        $($reg = out(xmm_reg) _,)*
                        sb = const 8 * L * S,
                        options(nostack),
                    );
                }
            }

            #[cfg(target_arch = "x86")]
            #[inline(always)]
            unsafe fn $name2<const L: usize, const S: usize>(
                acc: *mut u64,
                acc2: *mut u64,
                e: *const u64,
                fe: *const Masks,
                fe2: *const Masks,
                n: usize,
            ) {
                let second = Second {
                    msb: MSB2,
                    acc: acc2,
                    fe: fe2,
                    i: (32 * n).wrapping_neg(),
                };
                // SAFETY: as the function's contract, `{i}` runs from `−32 n` to zero twice, and
                // `{k}` points to `second`, which outlives the block.
                unsafe {
                    asm!(
                        sse!("movdqu", "{m01}", "xmmword ptr [{k}]"),
                        $($setup)*
                        $($column)*
                        "mov {acc}, dword ptr [{k} + {acc_at}]",
                        "mov {fe}, dword ptr [{k} + {fe_at}]",
                        "mov {i}, dword ptr [{k} + {i_at}]",
                        $($column)*
                        acc = inout(reg) acc => _,
                        e = in(reg) e,
                        // written between the loops: an input the compiler would think unchanged
                        fe = inout(reg) fe => _,
                        i = inout(reg) (32 * n).wrapping_neg() => _,
                        k = in(reg) &raw const second,
                        $($reg = out(xmm_reg) _,)*
                        sb = const 8 * L * S,
                        acc_at = const core::mem::offset_of!(Second, acc),
                        fe_at = const core::mem::offset_of!(Second, fe),
                        i_at = const core::mem::offset_of!(Second, i),
                        options(nostack),
                    );
                }
            }
        };
    }

    /// The second target of i686's two-target kernels, after the masks of the high bits: x86-64's
    /// keep it in three more general registers, eight in all, more than i686 has (seven at most,
    /// fewer where LLVM keeps `esi` or `ebp`), so these read it between the loops through the
    /// register that held the masks' address.
    #[cfg(target_arch = "x86")]
    #[repr(C)]
    #[allow(dead_code, reason = "read by the assembly only")]
    struct Second {
        msb: [u64; 2],
        acc: *mut u64,
        fe: *const Masks,
        i: usize,
    }

    kernel!(
        /// `acc[j·S] += f_j · e` on one full lane (two limbs) of the m-vectors, for the `n` masks
        /// `f_j` that end at `fe`, in eight registers (i686 has eight): the products of the masks
        /// `(m0, m1)` first, then of `(m2, m3)`, each pair and its swap used up.
        columns_1,
        columns_1_two,
        [lane_setup!(
            sse!("movdqu", "{b01}", "xmmword ptr [{e}]"),
            "b01",
            "a01",
            "b23",
            "a23"
        ),],
        [
            "2:",
            sse!("movdqu", "{m01}", "xmmword ptr [{fe} + {i}]"),
            sse!("pshufd", "{w01}", "{m01}", "0x4e"),
            sse!("pand", "{m01}", "{b01}"),
            sse!("pand", "{w01}", "{a01}"),
            sse!("pxor", "{m01}", "{w01}"),
            sse!("movdqu", "{t}", "xmmword ptr [{fe} + {i} + 16]"),
            sse!("pshufd", "{w01}", "{t}", "0x4e"),
            sse!("pand", "{t}", "{b23}"),
            sse!("pand", "{w01}", "{a23}"),
            sse!("pxor", "{t}", "{w01}"),
            sse!("pxor", "{m01}", "{t}"),
            sse!("movdqu", "{w23}", "xmmword ptr [{acc}]"),
            sse!("pxor", "{w23}", "{m01}"),
            sse!("movdqu", "xmmword ptr [{acc}]", "{w23}"),
            columns_tail!(),
        ],
        [m01, w01, w23, t, b01, a01, b23, a23]
    );

    kernel!(
        /// [`columns_1`] on the odd last limb, in the low half of the registers.
        columns_half,
        columns_half_two,
        [half_setup!(
            sse!("movq", "{h01}", "qword ptr [{e}]"),
            "h01",
            "h23"
        ),],
        [
            "2:",
            sse!("movdqu", "{m01}", "xmmword ptr [{fe} + {i}]"),
            sse!("movdqu", "{m23}", "xmmword ptr [{fe} + {i} + 16]"),
            half_column!("0", "h01", "h23"),
            columns_tail!(),
        ],
        [m01, m23, w01, t, a, h01, h23]
    );

    #[cfg(target_arch = "x86_64")]
    kernel!(
        /// [`columns_1`] on two full lanes, their prepared multiples in registers through the loop
        /// and the swapped masks shared (x86-64's sixteen registers).
        columns_2,
        columns_2_two,
        [
            lane_setup!(
                sse!("movdqu", "{b01_0}", "xmmword ptr [{e}]"),
                "b01_0",
                "a01_0",
                "b23_0",
                "a23_0"
            ),
            lane_setup!(
                sse!("movdqu", "{b01_1}", "xmmword ptr [{e} + 16]"),
                "b01_1",
                "a01_1",
                "b23_1",
                "a23_1"
            ),
        ],
        [
            columns_head!(),
            lane_column!("0", "b01_0", "a01_0", "b23_0", "a23_0"),
            lane_column_last!("16", "b01_1", "a01_1", "b23_1", "a23_1"),
            columns_tail!(),
        ],
        [
            m01, m23, w01, w23, t, a, b01_0, a01_0, b23_0, a23_0, b01_1, a01_1, b23_1, a23_1
        ]
    );

    #[cfg(target_arch = "x86_64")]
    kernel!(
        /// [`columns_2`] and the odd last limb after the two lanes: all sixteen registers of
        /// x86-64.
        columns_2_half,
        columns_2_half_two,
        [
            lane_setup!(
                sse!("movdqu", "{b01_0}", "xmmword ptr [{e}]"),
                "b01_0",
                "a01_0",
                "b23_0",
                "a23_0"
            ),
            lane_setup!(
                sse!("movdqu", "{b01_1}", "xmmword ptr [{e} + 16]"),
                "b01_1",
                "a01_1",
                "b23_1",
                "a23_1"
            ),
            half_setup!(sse!("movq", "{h01}", "qword ptr [{e} + 32]"), "h01", "h23"),
        ],
        [
            columns_head!(),
            lane_column!("0", "b01_0", "a01_0", "b23_0", "a23_0"),
            lane_column_swapped_last!("16", "b01_1", "a01_1", "b23_1", "a23_1"),
            half_column!("32", "h01", "h23"),
            columns_tail!(),
        ],
        [
            m01, m23, w01, w23, t, a, b01_0, a01_0, b23_0, a23_0, b01_1, a01_1, b23_1, a23_1, h01,
            h23
        ]
    );

    /// `super::madd_columns`: the lanes of the m-vectors in groups whose multiples stay in
    /// registers through the loop over the columns, two full lanes and the odd limb at most on
    /// x86-64, one lane on i686 (eight registers).
    #[inline(always)]
    pub(super) fn madd_columns<const L: usize, const S: usize>(
        acc: &mut [[u64; L]],
        e: &[u64; L],
        f: &[Masks],
    ) {
        let n = f.len();
        if n == 0 {
            return;
        }
        assert!(acc.len() > (n - 1) * S, "the m-vectors S apart");
        let a = acc.as_mut_ptr().cast::<u64>();
        let e = e.as_ptr();
        let fe = f.as_ptr_range().end;
        let full = L / 2;
        // SAFETY: the assertion keeps the `n` m-vectors `S` apart from `a` in `acc`, and each
        // group's lanes lie in the `L` limbs of an m-vector: `2 lane + 2 ≤ L` for a full lane,
        // `L − 1` for the odd limb, `2 (full − 2) + 5 = L` for the last group of x86-64.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            {
                let paired = paired_lanes::<L>();
                let mut lane = 0;
                while lane + 2 <= paired {
                    columns_2::<L, S>(a.add(2 * lane), e.add(2 * lane), fe, n);
                    lane += 2;
                }
                if lane < paired {
                    columns_1::<L, S>(a.add(2 * lane), e.add(2 * lane), fe, n);
                }
                if paired < full {
                    columns_2_half::<L, S>(a.add(2 * paired), e.add(2 * paired), fe, n);
                } else if L % 2 == 1 {
                    columns_half::<L, S>(a.add(L - 1), e.add(L - 1), fe, n);
                }
            }
            #[cfg(target_arch = "x86")]
            {
                for lane in 0..full {
                    columns_1::<L, S>(a.add(2 * lane), e.add(2 * lane), fe, n);
                }
                if L % 2 == 1 {
                    columns_half::<L, S>(a.add(L - 1), e.add(L - 1), fe, n);
                }
            }
        }
    }

    /// The full lanes of x86-64's groups of two (the rest: one lane, or two and the odd limb).
    #[cfg(target_arch = "x86_64")]
    const fn paired_lanes<const L: usize>() -> usize {
        let full = L / 2;
        if L % 2 == 1 && full >= 2 {
            full - 2
        } else {
            full
        }
    }

    /// `super::madd_columns_two`: each group's multiples prepared once for both targets.
    #[inline(always)]
    pub(super) fn madd_columns_two<const L: usize, const S: usize>(
        acc: &mut [[u64; L]],
        f: &[Masks],
        acc2: &mut [[u64; L]],
        f2: &[Masks],
        e: &[u64; L],
    ) {
        #[cfg(target_arch = "x86")]
        {
            let n = f.len();
            assert_eq!(n, f2.len(), "as many masks for both");
            if n == 0 {
                return;
            }
            assert!(acc.len() > (n - 1) * S, "the m-vectors S apart");
            assert!(acc2.len() > (n - 1) * S, "the m-vectors S apart");
            let (a, a2) = (
                acc.as_mut_ptr().cast::<u64>(),
                acc2.as_mut_ptr().cast::<u64>(),
            );
            let e = e.as_ptr();
            let (fe, fe2) = (f.as_ptr_range().end, f2.as_ptr_range().end);
            // SAFETY: as in `madd_columns`, for both targets.
            unsafe {
                for lane in 0..L / 2 {
                    let o = 2 * lane;
                    columns_1_two::<L, S>(a.add(o), a2.add(o), e.add(o), fe, fe2, n);
                }
                if L % 2 == 1 {
                    let o = L - 1;
                    columns_half_two::<L, S>(a.add(o), a2.add(o), e.add(o), fe, fe2, n);
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            let n = f.len();
            assert_eq!(n, f2.len(), "as many masks for both");
            if n == 0 {
                return;
            }
            assert!(acc.len() > (n - 1) * S, "the m-vectors S apart");
            assert!(acc2.len() > (n - 1) * S, "the m-vectors S apart");
            let (a, a2) = (
                acc.as_mut_ptr().cast::<u64>(),
                acc2.as_mut_ptr().cast::<u64>(),
            );
            let e = e.as_ptr();
            let (fe, fe2) = (f.as_ptr_range().end, f2.as_ptr_range().end);
            let full = L / 2;
            let paired = paired_lanes::<L>();
            // SAFETY: as in `madd_columns`, for both targets.
            unsafe {
                let mut lane = 0;
                while lane + 2 <= paired {
                    let o = 2 * lane;
                    columns_2_two::<L, S>(a.add(o), a2.add(o), e.add(o), fe, fe2, n);
                    lane += 2;
                }
                if lane < paired {
                    let o = 2 * lane;
                    columns_1_two::<L, S>(a.add(o), a2.add(o), e.add(o), fe, fe2, n);
                }
                if paired < full {
                    let o = 2 * paired;
                    columns_2_half_two::<L, S>(a.add(o), a2.add(o), e.add(o), fe, fe2, n);
                } else if L % 2 == 1 {
                    let o = L - 1;
                    columns_half_two::<L, S>(a.add(o), a2.add(o), e.add(o), fe, fe2, n);
                }
            }
        }
    }

    /// The bytes `0x01` and then `0x0e`, sixteen of each, for [`column_madd`]'s `x ·` on bytes.
    #[repr(C, align(16))]
    struct ByteMasks([u8; 32]);

    static BYTE_MASKS: ByteMasks = ByteMasks({
        let mut b = [0x0eu8; 32];
        let mut i = 0;
        while i < 16 {
            b[i] = 0x01;
            i += 1;
        }
        b
    });

    /// `x · {c}` on sixteen elements a byte each, in place, `{t}` a scratch register: each byte
    /// shifted up within its low nibble, the bit pushed out folded back as `x^4 = x + 1`.
    macro_rules! times_x_bytes {
        () => {
            concat!(
                sse!("movdqa", "{t}", "{c}"),
                sse!("psrlw", "{t}", "3"),
                sse!("pand", "{t}", "xmmword ptr [{kc}]"),
                sse!("psllw", "{c}", "1"),
                sse!("pand", "{c}", "xmmword ptr [{kc} + 16]"),
                sse!("pxor", "{c}", "{t}"),
                sse!("psllw", "{t}", "1"),
                sse!("pxor", "{c}", "{t}"),
            )
        };
    }

    /// `{acc} = u · {c}` from the masks of `u`'s bits in `{m0}` to `{m3}`, `{c}` used up.
    macro_rules! column_product {
        () => {
            concat!(
                sse!("movdqa", "{acc}", "{m0}"),
                sse!("pand", "{acc}", "{c}"),
                times_x_bytes!(),
                sse!("movdqa", "{tmp}", "{m1}"),
                sse!("pand", "{tmp}", "{c}"),
                sse!("pxor", "{acc}", "{tmp}"),
                times_x_bytes!(),
                sse!("movdqa", "{tmp}", "{m2}"),
                sse!("pand", "{tmp}", "{c}"),
                sse!("pxor", "{acc}", "{tmp}"),
                times_x_bytes!(),
                sse!("movdqa", "{tmp}", "{m3}"),
                sse!("pand", "{tmp}", "{c}"),
                sse!("pxor", "{acc}", "{tmp}"),
            )
        };
    }

    /// `super::column_madd`: sixteen rows a register, the last register's rows from `rows` on
    /// masked out. In eight registers, for i686.
    pub(super) fn column_madd(t: &mut [u8], dst: usize, src: usize, rows: usize, u: u8) {
        if rows == 0 {
            return;
        }
        let (full, rem) = (rows / 16, rows % 16);
        let end = 16 * full + 16;
        assert!(
            dst + end <= t.len() && src + end <= t.len(),
            "whole registers in `t`"
        );
        let c = Masks::new(u);
        let last: u128 = (1u128 << (8 * rem)) - 1;
        // the masks of the bits of u, each in both halves of a register, and of the last rows
        // (each mask through `opaque_avx1`: with AVX but without AVX2 LLVM doubled them with
        // `VSHUFPD` and stored them with `VMOVUPD`)
        let m = |i: usize| super::opaque_avx1(c.0[i]);
        let b: [u64; 10] = [
            m(0),
            m(0),
            m(1),
            m(1),
            m(2),
            m(2),
            m(3),
            m(3),
            last as u64,
            (last >> 64) as u64,
        ];
        let base = t.as_mut_ptr();
        // SAFETY: the assertion keeps the `full + 1` registers from `dst` and from `src` in `t`.
        // The two may be the same, as each register of the column is read before the same one of
        // `dst` is written.
        unsafe {
            asm!(
                sse!("movdqu", "{m0}", "xmmword ptr [{b}]"),
                sse!("movdqu", "{m1}", "xmmword ptr [{b} + 16]"),
                sse!("movdqu", "{m2}", "xmmword ptr [{b} + 32]"),
                sse!("movdqu", "{m3}", "xmmword ptr [{b} + 48]"),
                "test {n}, {n}",
                "jz 3f",
                "2:",
                sse!("movdqu", "{c}", "xmmword ptr [{s}]"),
                column_product!(),
                sse!("movdqu", "{t}", "xmmword ptr [{d}]"),
                sse!("pxor", "{t}", "{acc}"),
                sse!("movdqu", "xmmword ptr [{d}]", "{t}"),
                "add {s}, 16",
                "add {d}, 16",
                "dec {n}",
                "jnz 2b",
                "3:",
                sse!("movdqu", "{c}", "xmmword ptr [{s}]"),
                column_product!(),
                sse!("movdqu", "{t}", "xmmword ptr [{b} + 64]"),
                sse!("pand", "{acc}", "{t}"),
                sse!("movdqu", "{t}", "xmmword ptr [{d}]"),
                sse!("pxor", "{t}", "{acc}"),
                sse!("movdqu", "xmmword ptr [{d}]", "{t}"),
                d = inout(reg) base.add(dst) => _,
                s = inout(reg) base.add(src).cast_const() => _,
                n = inout(reg) full => _,
                b = in(reg) b.as_ptr(),
                kc = in(reg) BYTE_MASKS.0.as_ptr(),
                m0 = out(xmm_reg) _,
                m1 = out(xmm_reg) _,
                m2 = out(xmm_reg) _,
                m3 = out(xmm_reg) _,
                c = out(xmm_reg) _,
                t = out(xmm_reg) _,
                acc = out(xmm_reg) _,
                tmp = out(xmm_reg) _,
                options(nostack),
            );
        }
    }

    /// The bytes `0x0f`, for [`decode_blocks`].
    static LOW_NIBBLES: [u8; 16] = [0x0f; 16];

    /// `super::decode` on the whole groups of sixteen bytes of `bytes` into `out` (two nibbles a
    /// byte, the low one first): the nibbles masked out of each byte and its copy shifted down
    /// (`PSRLW`, `PAND`), interleaved by `PUNPCKLBW` and `PUNPCKHBW`. Returns the bytes done.
    pub(super) fn decode_blocks(bytes: &[u8], out: &mut [u8]) -> usize {
        let blocks = bytes.len() / 16;
        assert!(out.len() >= 32 * blocks, "two nibbles a byte");
        if blocks == 0 {
            return 0;
        }
        // SAFETY: the loop reads the `blocks` groups of sixteen bytes of `bytes` and writes as
        // many groups of 32 of `out`, in bounds by the assertion.
        unsafe {
            asm!(
                sse!("movdqu", "{m}", "xmmword ptr [{k}]"),
                "2:",
                sse!("movdqu", "{x}", "xmmword ptr [{s}]"),
                sse!("movdqa", "{h}", "{x}"),
                sse!("psrlw", "{h}", "4"),
                sse!("pand", "{x}", "{m}"),
                sse!("pand", "{h}", "{m}"),
                sse!("movdqa", "{t}", "{x}"),
                sse!("punpcklbw", "{t}", "{h}"),
                sse!("punpckhbw", "{x}", "{h}"),
                sse!("movdqu", "xmmword ptr [{d}]", "{t}"),
                sse!("movdqu", "xmmword ptr [{d} + 16]", "{x}"),
                "add {s}, 16",
                "add {d}, 32",
                "dec {n}",
                "jnz 2b",
                s = inout(reg) bytes.as_ptr() => _,
                d = inout(reg) out.as_mut_ptr() => _,
                n = inout(reg) blocks => _,
                k = in(reg) LOW_NIBBLES.as_ptr(),
                m = out(xmm_reg) _,
                x = out(xmm_reg) _,
                h = out(xmm_reg) _,
                t = out(xmm_reg) _,
                options(nostack),
            );
        }
        16 * blocks
    }

    /// The words `0x00ff`, for [`pack_nibbles`].
    static LOW_BYTES: [u16; 8] = [0x00ff; 8];

    /// The inverse of [`decode_blocks`]: the whole groups of 32 elements of `nibbles` (one a byte,
    /// below 16) into 16 bytes of `out` each, two to a byte, the first in the low nibble: each pair
    /// of bytes as a word ORed with itself shifted down by 4 (`PSRLW`, `POR`), its low byte kept
    /// (`PAND`) and the words of two registers packed to bytes (`PACKUSWB`). Returns the elements
    /// done.
    pub(super) fn pack_nibbles(nibbles: &[u8], out: &mut [u8]) -> usize {
        let blocks = nibbles.len() / 32;
        assert!(out.len() >= 16 * blocks, "two elements a byte");
        if blocks == 0 {
            return 0;
        }
        // SAFETY: the loop reads the `blocks` groups of 32 bytes of `nibbles` and writes as many
        // groups of 16 of `out`, in bounds by the assertion.
        unsafe {
            asm!(
                sse!("movdqu", "{m}", "xmmword ptr [{k}]"),
                "2:",
                sse!("movdqu", "{x}", "xmmword ptr [{s}]"),
                sse!("movdqu", "{y}", "xmmword ptr [{s} + 16]"),
                sse!("movdqa", "{t}", "{x}"),
                sse!("psrlw", "{t}", "4"),
                sse!("por", "{x}", "{t}"),
                sse!("pand", "{x}", "{m}"),
                sse!("movdqa", "{t}", "{y}"),
                sse!("psrlw", "{t}", "4"),
                sse!("por", "{y}", "{t}"),
                sse!("pand", "{y}", "{m}"),
                sse!("packuswb", "{x}", "{y}"),
                sse!("movdqu", "xmmword ptr [{d}]", "{x}"),
                "add {s}, 32",
                "add {d}, 16",
                "dec {n}",
                "jnz 2b",
                s = inout(reg) nibbles.as_ptr() => _,
                d = inout(reg) out.as_mut_ptr() => _,
                n = inout(reg) blocks => _,
                k = in(reg) LOW_BYTES.as_ptr(),
                m = out(xmm_reg) _,
                x = out(xmm_reg) _,
                y = out(xmm_reg) _,
                t = out(xmm_reg) _,
                options(nostack),
            );
        }
        32 * blocks
    }

    /// `super::xor_masked`: `mask` in both halves of a register (`MOVQ`, `PSHUFD`), then each pair
    /// of limbs of `src` ANDed with it and XORed into `acc`, the odd limb in the low half.
    #[inline(always)]
    pub(super) fn xor_masked<const L: usize>(acc: &mut [u64; L], src: &[u64; L], mask: u64) {
        let mask = [mask];
        // SAFETY: the loop reads the pairs of limbs of `src` and reads and writes those of `acc`,
        // then the last limb of each when `L` is odd. The mask is one word.
        unsafe {
            asm!(
                sse!("movq", "{m}", "qword ptr [{k}]"),
                sse!("pshufd", "{m}", "{m}", "0x44"),
                "mov {n}, {pairs}",
                "test {n}, {n}",
                "jz 3f",
                "2:",
                sse!("movdqu", "{t0}", "xmmword ptr [{s}]"),
                sse!("pand", "{t0}", "{m}"),
                sse!("movdqu", "{t1}", "xmmword ptr [{a}]"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movdqu", "xmmword ptr [{a}]", "{t0}"),
                "add {s}, 16",
                "add {a}, 16",
                "dec {n}",
                "jnz 2b",
                "3:",
                "mov {n}, {odd}",
                "test {n}, {n}",
                "jz 4f",
                sse!("movq", "{t0}", "qword ptr [{s}]"),
                sse!("pand", "{t0}", "{m}"),
                sse!("movq", "{t1}", "qword ptr [{a}]"),
                sse!("pxor", "{t0}", "{t1}"),
                sse!("movq", "qword ptr [{a}]", "{t0}"),
                "4:",
                a = inout(reg) acc.as_mut_ptr() => _,
                s = inout(reg) src.as_ptr() => _,
                k = in(reg) mask.as_ptr(),
                n = out(reg) _,
                m = out(xmm_reg) _,
                t0 = out(xmm_reg) _,
                t1 = out(xmm_reg) _,
                pairs = const L / 2,
                odd = const L % 2,
                options(nostack),
            );
        }
    }

    /// `super::x_powers_in_place`: the multiples of the first row of `p` into the others, two
    /// limbs at a time.
    #[inline(always)]
    pub(super) fn x_powers_in_place<const L: usize>(p: &mut [[u64; L]; 4]) {
        // SAFETY: as in `x_powers`, `{e}` and `{o}` the same address: each pair of limbs of the
        // first row is read before the same pair of the four rows is written.
        unsafe {
            let o = p.as_mut_ptr().cast::<u64>();
            asm!(
                sse!("movdqu", "{msb}", "xmmword ptr [{k}]"),
                "mov {n}, {pairs}",
                "test {n}, {n}",
                "jz 3f",
                "2:",
                sse!("movdqu", "{s}", "xmmword ptr [{o}]"),
                times_x!(),
                sse!("movdqu", "xmmword ptr [{o} + {s1}]", "{s}"),
                times_x!(),
                sse!("movdqu", "xmmword ptr [{o} + {s2}]", "{s}"),
                times_x!(),
                sse!("movdqu", "xmmword ptr [{o} + {s3}]", "{s}"),
                "add {o}, 16",
                "dec {n}",
                "jnz 2b",
                "3:",
                "mov {n}, {odd}",
                "test {n}, {n}",
                "jz 4f",
                sse!("movq", "{s}", "qword ptr [{o}]"),
                times_x!(),
                sse!("movq", "qword ptr [{o} + {s1}]", "{s}"),
                times_x!(),
                sse!("movq", "qword ptr [{o} + {s2}]", "{s}"),
                times_x!(),
                sse!("movq", "qword ptr [{o} + {s3}]", "{s}"),
                "4:",
                o = inout(reg) o => _,
                k = in(reg) MSB2.as_ptr(),
                n = out(reg) _,
                msb = out(xmm_reg) _,
                s = out(xmm_reg) _,
                t = out(xmm_reg) _,
                pairs = const L / 2,
                odd = const L % 2,
                s1 = const 8 * L,
                s2 = const 16 * L,
                s3 = const 24 * L,
                options(nostack),
            );
        }
    }
}

/// AArch64 with NEON, but for `--cfg quadric_mayo_backend="portable"`: the same three, two limbs
/// to a 128-bit register, the odd limb in the low half, as assembly whose every instruction DIT
/// covers (`LDR`, `LDUR`, `STR`, `STUR` of SIMD registers, `LD1R`, `AND`, `EOR`, `SHL`, `USHR`, and
/// `MOV`, `ADD`, `SUBS` and branches on the constant counts). Where LLVM vectorized these loops
/// itself, as in signing, it moved limbs between vector and general registers with `FMOV`, which
/// DIT does not cover.
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    not(quadric_mayo_backend = "portable")
))]
mod a64 {
    use core::arch::asm;
    use core::mem::MaybeUninit;

    use super::{MSB, Masks};

    /// The high bit of each nibble in both halves of a register.
    static MSB2: [u64; 2] = [MSB, MSB];

    /// `x · s` on the register `{s}`, `{t}` a scratch register: as `super::times_x`.
    macro_rules! times_x {
        () => {
            concat!(
                "and {t:v}.16b, {s:v}.16b, {msb:v}.16b\n",
                "eor {s:v}.16b, {s:v}.16b, {t:v}.16b\n",
                "shl {s:v}.2d, {s:v}.2d, #1\n",
                "ushr {t:v}.2d, {t:v}.2d, #3\n",
                "eor {s:v}.16b, {s:v}.16b, {t:v}.16b\n",
                "shl {t:v}.2d, {t:v}.2d, #1\n",
                "eor {s:v}.16b, {s:v}.16b, {t:v}.16b\n",
            )
        };
    }

    /// `super::x_powers`.
    #[inline(always)]
    pub(super) fn x_powers<const L: usize>(e: &[u64; L]) -> [[u64; L]; 4] {
        let mut out = MaybeUninit::<[[u64; L]; 4]>::uninit();
        // SAFETY: the loop reads the `L / 2` pairs of limbs of `e` and writes those of the four
        // rows of `out`, `8 L` bytes apart, and the tail the last limb of each when `L` is odd:
        // every limb of `out` is written, so it is initialized after.
        unsafe {
            asm!(
                "ldr {msb:q}, [{k}]",
                "mov {n}, #{pairs}",
                "cbz {n}, 3f",
                "2:",
                "ldr {s:q}, [{e}]",
                "str {s:q}, [{o}]",
                times_x!(),
                "stur {s:q}, [{o}, #{s1}]",
                times_x!(),
                "stur {s:q}, [{o}, #{s2}]",
                times_x!(),
                "stur {s:q}, [{o}, #{s3}]",
                "add {e}, {e}, #16",
                "add {o}, {o}, #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "3:",
                "mov {n}, #{odd}",
                "cbz {n}, 4f",
                "ldr {s:d}, [{e}]",
                "str {s:d}, [{o}]",
                times_x!(),
                "stur {s:d}, [{o}, #{s1}]",
                times_x!(),
                "stur {s:d}, [{o}, #{s2}]",
                times_x!(),
                "stur {s:d}, [{o}, #{s3}]",
                "4:",
                e = inout(reg) e.as_ptr() => _,
                o = inout(reg) out.as_mut_ptr().cast::<u64>() => _,
                k = in(reg) MSB2.as_ptr(),
                n = out(reg) _,
                msb = out(vreg) _,
                s = out(vreg) _,
                t = out(vreg) _,
                pairs = const L / 2,
                odd = const L % 2,
                s1 = const 8 * L,
                s2 = const 16 * L,
                s3 = const 24 * L,
                options(nostack),
            );
            out.assume_init()
        }
    }

    /// `super::madd_masked`.
    #[inline(always)]
    pub(super) fn madd_masked<const L: usize>(
        acc: &mut [u64; L],
        powers: &[[u64; L]; 4],
        c: &Masks,
    ) {
        // SAFETY: the masks are the four words of `c`, and the loop reads the pairs of limbs of
        // the four rows of `powers`, `8 L` bytes apart, and reads and writes those of `acc`, then
        // the last limb of each when `L` is odd.
        unsafe {
            asm!(
                "ld1r {{{m0:v}.2d}}, [{c}], #8",
                "ld1r {{{m1:v}.2d}}, [{c}], #8",
                "ld1r {{{m2:v}.2d}}, [{c}], #8",
                "ld1r {{{m3:v}.2d}}, [{c}]",
                "mov {n}, #{pairs}",
                "cbz {n}, 3f",
                "2:",
                "ldr {t0:q}, [{p}]",
                "and {t0:v}.16b, {t0:v}.16b, {m0:v}.16b",
                "ldur {t1:q}, [{p}, #{s1}]",
                "and {t1:v}.16b, {t1:v}.16b, {m1:v}.16b",
                "eor {t0:v}.16b, {t0:v}.16b, {t1:v}.16b",
                "ldur {t1:q}, [{p}, #{s2}]",
                "and {t1:v}.16b, {t1:v}.16b, {m2:v}.16b",
                "eor {t0:v}.16b, {t0:v}.16b, {t1:v}.16b",
                "ldur {t1:q}, [{p}, #{s3}]",
                "and {t1:v}.16b, {t1:v}.16b, {m3:v}.16b",
                "eor {t0:v}.16b, {t0:v}.16b, {t1:v}.16b",
                "ldr {t1:q}, [{a}]",
                "eor {t0:v}.16b, {t0:v}.16b, {t1:v}.16b",
                "str {t0:q}, [{a}]",
                "add {p}, {p}, #16",
                "add {a}, {a}, #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "3:",
                "mov {n}, #{odd}",
                "cbz {n}, 4f",
                "ldr {t0:d}, [{p}]",
                "and {t0:v}.8b, {t0:v}.8b, {m0:v}.8b",
                "ldur {t1:d}, [{p}, #{s1}]",
                "and {t1:v}.8b, {t1:v}.8b, {m1:v}.8b",
                "eor {t0:v}.8b, {t0:v}.8b, {t1:v}.8b",
                "ldur {t1:d}, [{p}, #{s2}]",
                "and {t1:v}.8b, {t1:v}.8b, {m2:v}.8b",
                "eor {t0:v}.8b, {t0:v}.8b, {t1:v}.8b",
                "ldur {t1:d}, [{p}, #{s3}]",
                "and {t1:v}.8b, {t1:v}.8b, {m3:v}.8b",
                "eor {t0:v}.8b, {t0:v}.8b, {t1:v}.8b",
                "ldr {t1:d}, [{a}]",
                "eor {t0:v}.8b, {t0:v}.8b, {t1:v}.8b",
                "str {t0:d}, [{a}]",
                "4:",
                a = inout(reg) acc.as_mut_ptr() => _,
                p = inout(reg) powers.as_ptr().cast::<u64>() => _,
                c = inout(reg) c.0.as_ptr() => _,
                n = out(reg) _,
                m0 = out(vreg) _,
                m1 = out(vreg) _,
                m2 = out(vreg) _,
                m3 = out(vreg) _,
                t0 = out(vreg) _,
                t1 = out(vreg) _,
                pairs = const L / 2,
                odd = const L % 2,
                s1 = const 8 * L,
                s2 = const 16 * L,
                s3 = const 24 * L,
                options(nostack),
            );
        }
    }

    /// `super::add`.
    #[inline(always)]
    pub(super) fn add<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
        // SAFETY: the loop reads the pairs of limbs of `src` and reads and writes those of
        // `acc`, then the last limb of each when `L` is odd.
        unsafe {
            asm!(
                "mov {n}, #{pairs}",
                "cbz {n}, 3f",
                "2:",
                "ldr {t0:q}, [{s}]",
                "ldr {t1:q}, [{a}]",
                "eor {t0:v}.16b, {t0:v}.16b, {t1:v}.16b",
                "str {t0:q}, [{a}]",
                "add {s}, {s}, #16",
                "add {a}, {a}, #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "3:",
                "mov {n}, #{odd}",
                "cbz {n}, 4f",
                "ldr {t0:d}, [{s}]",
                "ldr {t1:d}, [{a}]",
                "eor {t0:v}.8b, {t0:v}.8b, {t1:v}.8b",
                "str {t0:d}, [{a}]",
                "4:",
                a = inout(reg) acc.as_mut_ptr() => _,
                s = inout(reg) src.as_ptr() => _,
                n = out(reg) _,
                t0 = out(vreg) _,
                t1 = out(vreg) _,
                pairs = const L / 2,
                odd = const L % 2,
                options(nostack),
            );
        }
    }
}

/// 32-bit x86 (i686): the multiples by the powers of `x`, the masked sums of the products and the
/// sums of m-vectors on the two 32-bit halves of each limb, each half through an empty `asm!`
/// before and after each operation. On whole limbs [`opaque`] joins its two registers into a
/// 64-bit value, and LLVM built the limbs that these functions store from such pairs in SSE2
/// registers (`UNPCKLPS`). The operations act within nibbles, so on the halves as on the limb.
#[cfg(all(
    target_arch = "x86",
    any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
))]
mod halves {
    use super::Masks;

    /// `x` through an empty `asm!`, in a general register.
    #[inline(always)]
    fn opaque32(x: u32) -> u32 {
        let mut x = x;
        // SAFETY: a template of a comment only, which reads and writes the one register and
        // nothing else.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }

    /// The halves of a limb, the low one first (x86 is little-endian).
    #[inline(always)]
    fn of(x: &u64) -> &[u32; 2] {
        // SAFETY: `[u32; 2]` has the size of `u64` and no larger alignment, and every bit
        // pattern is valid for both.
        unsafe { &*core::ptr::from_ref(x).cast::<[u32; 2]>() }
    }

    /// [`of`], to write.
    #[inline(always)]
    fn of_mut(x: &mut u64) -> &mut [u32; 2] {
        // SAFETY: as in `of`, the borrow exclusive.
        unsafe { &mut *core::ptr::from_mut(x).cast::<[u32; 2]>() }
    }

    /// `super::times_x` on a half.
    #[inline(always)]
    fn times_x(s: u32) -> u32 {
        let s = opaque32(s);
        let t = s & 0x8888_8888;
        let u = t >> 3;
        opaque32(((s ^ t) << 1) ^ u ^ (u << 1))
    }

    /// `super::x_powers` on halves.
    #[inline(always)]
    pub(super) fn x_powers<const L: usize>(e: &[u64; L]) -> [[u64; L]; 4] {
        let mut p = [*e; 4];
        for b in 1..4 {
            let (done, rest) = p.split_at_mut(b);
            for (out, prev) in rest[0].iter_mut().zip(&done[b - 1]) {
                let (out, prev) = (of_mut(out), of(prev));
                out[0] = times_x(prev[0]);
                out[1] = times_x(prev[1]);
            }
        }
        p
    }

    /// `super::add` on halves.
    #[inline(always)]
    pub(super) fn add<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
        for (a, s) in acc.iter_mut().zip(src) {
            for (ah, &sh) in of_mut(a).iter_mut().zip(of(s)) {
                *ah = opaque32(opaque32(*ah) ^ opaque32(sh));
            }
        }
    }

    /// `super::madd_masked` on halves.
    #[inline(always)]
    pub(super) fn madd_masked<const L: usize>(
        acc: &mut [u64; L],
        powers: &[[u64; L]; 4],
        c: &Masks,
    ) {
        for (l, a) in acc.iter_mut().enumerate() {
            for (h, ah) in of_mut(a).iter_mut().enumerate() {
                let product = |b: usize| opaque32(opaque32(of(&powers[b][l])[h]) & of(&c.0[b])[h]);
                *ah = opaque32(*ah ^ product(0) ^ product(1) ^ product(2) ^ product(3));
            }
        }
    }
}

/// `x · s` for the sixteen elements of a limb: each nibble shifted up, the bit pushed out of a
/// nibble folded back as `x^4 = x + 1`.
#[inline(always)]
fn times_x(s: u64) -> u64 {
    let s = opaque(s);
    let t = s & MSB;
    let u = t >> 3;
    ((s ^ t) << 1) ^ u ^ (u << 1)
}

/// `s`, `x·s`, `x²·s` and `x³·s` for one limb, for [`mul_limb_masked`].
#[inline(always)]
pub(crate) fn limb_x_powers(s: u64) -> [u64; 4] {
    let x1 = times_x(s);
    let x2 = times_x(x1);
    [s, x1, x2, times_x(x2)]
}

/// `c · s` for the sixteen elements of a limb, from the multiples of [`limb_x_powers`] and the
/// masks of `c`.
#[inline(always)]
pub(crate) fn mul_limb_masked(powers: &[u64; 4], c: &Masks) -> u64 {
    (powers[0] & c.0[0]) ^ (powers[1] & c.0[1]) ^ (powers[2] & c.0[2]) ^ (powers[3] & c.0[3])
}

/// `e`, `x·e`, `x²·e` and `x³·e`, for [`madd_masked`]: computed once for an m-vector that many
/// scalars multiply. With SSE2 the products use [`madd_columns`] and [`x_powers_in_place`].
#[cfg_attr(
    all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable"),
        not(test)
    ),
    allow(dead_code)
)]
#[inline(always)]
pub(crate) fn x_powers<const L: usize>(e: &[u64; L]) -> [[u64; L]; 4] {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    {
        let mut p = [*e, [0; L], [0; L], [0; L]];
        sse2::x_powers_in_place(&mut p);
        p
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    {
        a64::x_powers(e)
    }
    #[cfg(all(
        target_arch = "x86",
        any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
    ))]
    {
        halves::x_powers(e)
    }
    #[cfg(not(any(
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2",
            not(quadric_mayo_backend = "portable")
        ),
        all(
            target_arch = "x86",
            any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
        ),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        )
    )))]
    {
        let x1 = e.map(times_x);
        let x2 = x1.map(times_x);
        let x3 = x2.map(times_x);
        [*e, x1, x2, x3]
    }
}

/// `acc += c · e` from the multiples of `e` by the powers of `x` and the masks of `c`:
/// $`c \cdot e = \sum_b c_b x^b e`$.
#[inline(always)]
pub(crate) fn madd_masked<const L: usize>(acc: &mut [u64; L], powers: &[[u64; L]; 4], c: &Masks) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    sse2::madd_masked(acc, powers, c);
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    a64::madd_masked(acc, powers, c);
    #[cfg(all(
        target_arch = "x86",
        any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
    ))]
    halves::madd_masked(acc, powers, c);
    #[cfg(not(any(
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2",
            not(quadric_mayo_backend = "portable")
        ),
        all(
            target_arch = "x86",
            any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
        ),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        )
    )))]
    for (l, a) in acc.iter_mut().enumerate() {
        *a = opaque(
            *a ^ (powers[0][l] & c.0[0])
                ^ (powers[1][l] & c.0[1])
                ^ (powers[2][l] & c.0[2])
                ^ (powers[3][l] & c.0[3]),
        );
    }
}

/// `acc[j·S] += f_j · e` for the scalars `f_j` of `f`, `acc` holding at least `(n − 1) S + 1`
/// m-vectors for `n` of them: [`x_powers`] of `e` once and [`madd_masked`] for each, the loops of
/// the products of matrices of scalars by matrices of m-vectors. With SSE2 one assembly loop over
/// the scalars for each group of lanes, the multiples held in registers.
#[inline(always)]
pub(crate) fn madd_columns<const L: usize, const S: usize>(
    acc: &mut [[u64; L]],
    e: &[u64; L],
    f: &[Masks],
) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    sse2::madd_columns::<L, S>(acc, e, f);
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    )))]
    {
        assert!(
            f.is_empty() || acc.len() > (f.len() - 1) * S,
            "the m-vectors S apart"
        );
        let e = x_powers(e);
        for (j, c) in f.iter().enumerate() {
            madd_masked(&mut acc[j * S], &e, c);
        }
    }
}

/// [`madd_columns`] of one `e` into two targets, `acc` with the scalars of `f` and `acc2` with
/// those of `f2` (as many): the products of an entry of `P1` and of its transpose. With SSE2 the
/// multiples of `e` are prepared once for both.
#[inline(always)]
pub(crate) fn madd_columns_two<const L: usize, const S: usize>(
    acc: &mut [[u64; L]],
    f: &[Masks],
    acc2: &mut [[u64; L]],
    f2: &[Masks],
    e: &[u64; L],
) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    sse2::madd_columns_two::<L, S>(acc, f, acc2, f2, e);
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    )))]
    {
        madd_columns::<L, S>(acc, e, f);
        madd_columns::<L, S>(acc2, e, f2);
    }
}

/// `t[dst + r] += u · t[src + r]` for the rows `r < rows` of two columns of a system, one element
/// a byte, in a buffer that holds whole registers of both from `dst` and from `src` (`dst` and
/// `src` may be the same): sixteen rows a register on x86 with SSE2, for the back substitution.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_mayo_backend = "portable")
))]
#[inline(always)]
pub(crate) fn column_madd(t: &mut [u8], dst: usize, src: usize, rows: usize, u: u8) {
    sse2::column_madd(t, dst, src, rows, u);
}

/// `acc ^= mask & src` for m-vectors or rows of limbs, with `mask` 0 or all ones: two limbs to a
/// register on x86 with SSE2, for the echelon form's search of the pivot row.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_mayo_backend = "portable")
))]
#[inline(always)]
pub(crate) fn xor_masked<const L: usize>(acc: &mut [u64; L], src: &[u64; L], mask: u64) {
    sse2::xor_masked(acc, src, mask);
}

/// [`encode`]'s packing of elements two to a byte for whole groups of 32 (x86 with SSE2), the rest
/// left to the caller: returns the elements done.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_mayo_backend = "portable")
))]
#[inline(always)]
pub(crate) fn pack_nibbles(nibbles: &[u8], out: &mut [u8]) -> usize {
    sse2::pack_nibbles(nibbles, out)
}

/// The rows of `p` after its first: `x`, `x²` and `x³` times the first, as [`x_powers`].
#[inline(always)]
pub(crate) fn x_powers_in_place<const L: usize>(p: &mut [[u64; L]; 4]) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    sse2::x_powers_in_place(p);
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    )))]
    {
        *p = x_powers(&p[0]);
    }
}

/// `acc += c · src` for m-vectors (`m_vec_mul_add`), the reference's form, for the tests.
#[cfg(test)]
#[inline(always)]
pub(crate) fn madd<const L: usize>(acc: &mut [u64; L], src: &[u64; L], c: &Mults) {
    for (a, &s) in acc.iter_mut().zip(src) {
        *a ^= mul_limb(s, c);
    }
}

/// `acc += src` for m-vectors (`m_vec_add`).
#[inline(always)]
pub(crate) fn add<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    sse2::add(acc, src);
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    a64::add(acc, src);
    #[cfg(all(
        target_arch = "x86",
        any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
    ))]
    halves::add(acc, src);
    #[cfg(not(any(
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2",
            not(quadric_mayo_backend = "portable")
        ),
        all(
            target_arch = "x86",
            any(not(target_feature = "sse2"), quadric_mayo_backend = "portable")
        ),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        )
    )))]
    for (a, &s) in acc.iter_mut().zip(src) {
        *a = opaque(*a ^ s);
    }
}

/// [`add`] for public m-vectors, without [`opaque`], so that LLVM may vectorize it (verification).
#[inline(always)]
pub(crate) fn add_public<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        *a ^= s;
    }
}

/// `acc += x · src` (`m_vec_mul_add_x`): `(t >> 3) · 3` of the reference as `u ^ (u << 1)`, its
/// set bits four apart so that no carry occurs, which lets the compiler use vector instructions
/// that have no 64-bit multiplication (NEON).
#[inline(always)]
fn add_times_x<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        let t = s & MSB;
        let u = t >> 3;
        *a ^= ((s ^ t) << 1) ^ u ^ (u << 1);
    }
}

/// `acc += x⁻¹ · src`, with $`x^{-1} = x^3 + 1`$ (`m_vec_mul_add_x_inv`): `t · 9` of the
/// reference as `t ^ (t << 3)`, as in [`add_times_x`].
#[inline(always)]
fn add_times_x_inv<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        let t = s & LSB;
        *a ^= ((s ^ t) >> 1) ^ t ^ (t << 3);
    }
}

/// $`\sum_{b=1}^{15} b \cdot \mathit{bins}_b`$ for sixteen bins (`m_vec_multiply_bins`): the
/// reference's chain of multiplications by `x` and $`x^{-1}`$, which leaves the sum in bin 1.
/// Each of the bins 2 to 15 is read once, as a source, and neither read nor written after that,
/// so the chain empties it there, and then bin 1: the bins are left empty for the next sum but for
/// bin 0, which no sum reads.
#[inline]
pub(crate) fn multiply_bins<const L: usize>(bins: &mut [[u64; L]; 16]) -> [u64; L] {
    // (source, destination, multiply by x) in the reference's order
    const STEPS: [(usize, usize, bool); 14] = [
        (5, 10, false),
        (11, 12, true),
        (10, 7, false),
        (12, 6, true),
        (7, 14, false),
        (6, 3, true),
        (14, 15, false),
        (3, 8, true),
        (15, 13, false),
        (8, 4, true),
        (13, 9, false),
        (4, 2, true),
        (9, 1, false),
        (2, 1, true),
    ];
    for (from, to, times_x) in STEPS {
        let [src, dst] = bins
            .get_disjoint_mut([from, to])
            .expect("two different bins");
        if times_x {
            add_times_x(dst, src);
        } else {
            add_times_x_inv(dst, src);
        }
        *src = [0; L];
    }
    core::mem::replace(&mut bins[1], [0; L])
}

/// `Decode_vec`: the first `out.len()` nibbles of `bytes`, the low nibble of each byte first.
pub(crate) fn decode(bytes: &[u8], out: &mut [u8]) {
    // pairs of elements from whole bytes, one byte and its two nibbles at a time: a loop that LLVM
    // vectorizes elsewhere, and that `opaque` keeps scalar on x86, where SSE2 assembly takes the
    // whole groups of sixteen bytes first
    let (pairs, last) = out.as_chunks_mut::<2>();
    let n = pairs.len().min(bytes.len());
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    ))]
    let done = sse2::decode_blocks(&bytes[..n], pairs[..n].as_flattened_mut());
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_mayo_backend = "portable")
    )))]
    let done = 0;
    for (pair, &byte) in pairs[done..n].iter_mut().zip(&bytes[done..n]) {
        // through `opaque` on x86: with VBMI, LLVM made this loop `VPERMT2B`. On AArch64 its
        // vector code keeps to instructions that DIT covers (`tools/doit --aarch64`)
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        let b = opaque(u64::from(byte));
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        let b = u64::from(byte);
        *pair = [(b & 0xf) as u8, (b >> 4) as u8];
    }
    if let [e] = last {
        *e = bytes[pairs.len()] & 0xf;
    }
}

/// [`decode`] for public bytes (a signature, `t`), without [`opaque`], so that LLVM may vectorize
/// it.
pub(crate) fn decode_public(bytes: &[u8], out: &mut [u8]) {
    let (pairs, last) = out.as_chunks_mut::<2>();
    for (pair, &byte) in pairs.iter_mut().zip(bytes) {
        *pair = [byte & 0xf, byte >> 4];
    }
    if let [e] = last {
        *e = bytes[pairs.len()] & 0xf;
    }
}

/// `Encode_vec`: the nibbles two to a byte, the even index in the low nibble, and a zero nibble
/// after an odd count.
pub(crate) fn encode(nibbles: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), nibbles.len().div_ceil(2));
    for (i, byte) in out.iter_mut().enumerate() {
        let high = nibbles.get(2 * i + 1).copied().unwrap_or(0);
        *byte = nibbles[2 * i] | (high << 4);
    }
}

/// One m-vector of `MB` bytes into `L` limbs, zero past its last element (`unpack_m_vecs`). The
/// bytes may be secret (`L`, a secret key's own encoding): the caller wipes `buf`, which holds a
/// copy.
#[inline(always)]
fn unpack_m_vec<const L: usize, const MB: usize>(
    bytes: &[u8; MB],
    buf: &mut [[u8; 8]; L],
) -> [u64; L] {
    buf.as_flattened_mut()[..MB].copy_from_slice(bytes);
    core::array::from_fn(|l| u64::from_le_bytes(buf[l]))
}

/// The m-vectors of `MB` bytes each in `bytes` into `out`, `L` limbs each (`unpack_m_vecs`).
pub(crate) fn unpack_m_vecs<const L: usize, const MB: usize>(bytes: &[u8], out: &mut [[u64; L]]) {
    let (vecs, rest) = bytes.as_chunks::<MB>();
    debug_assert!(rest.is_empty() && vecs.len() == out.len());
    let mut buf = [[0u8; 8]; L];
    for (src, dst) in vecs.iter().zip(out.iter_mut()) {
        *dst = unpack_m_vec(src, &mut buf);
    }
    // the last vector may be secret (L, a secret key's own encoding)
    side_channel_toolkit::wipe::wipe(buf.as_flattened_mut());
}

/// The m-vectors of `bytes`, `MB` bytes each, appended to `out` (for buffers filled without
/// being zeroed first). Public data only: the copies are not wiped.
pub(crate) fn unpack_m_vecs_into<const L: usize, const MB: usize>(
    bytes: &[u8],
    out: &mut Vec<[u64; L]>,
) {
    let count = bytes.len() / MB;
    out.reserve(count);
    let start = out.len();
    unpack_m_vecs_uninit::<L, MB>(bytes, &mut out.spare_capacity_mut()[..count]);
    // SAFETY: every limb of the `count` vectors past `start` was written.
    unsafe { out.set_len(start + count) };
}

/// The m-vectors of `bytes`, `MB` bytes each, into `out`, which need not be initialized, every
/// place written. Public data only: the copies are not wiped.
pub(crate) fn unpack_m_vecs_uninit<const L: usize, const MB: usize>(
    bytes: &[u8],
    out: &mut [core::mem::MaybeUninit<[u64; L]>],
) {
    const { assert!(8 * (L - 1) < MB && MB <= 8 * L) };
    let (vecs, rest) = bytes.as_chunks::<MB>();
    assert!(
        rest.is_empty() && vecs.len() == out.len(),
        "the bytes of the m-vectors"
    );
    // one copy a vector, written in place: the last limb zeroed, then the `MB` bytes over it,
    // which leave its padding (the bytes from `MB` to `8 L`) zero
    for (src, dst) in vecs.iter().zip(out.iter_mut()) {
        let limbs = dst.as_mut_ptr().cast::<u64>();
        // SAFETY: `dst` is `L` limbs, `8 L ≥ MB` bytes, and `src` is `MB` bytes elsewhere.
        unsafe {
            limbs.add(L - 1).write(0);
            core::ptr::copy_nonoverlapping(src.as_ptr(), limbs.cast::<u8>(), MB);
        }
        if cfg!(target_endian = "big") {
            for l in 0..L {
                // SAFETY: limb `l` of `dst`, written above.
                unsafe { limbs.add(l).write(u64::from_le(limbs.add(l).read())) };
            }
        }
    }
}

/// The inverse of [`unpack_m_vecs`] (`pack_m_vecs`).
pub(crate) fn pack_m_vecs<const L: usize, const MB: usize>(limbs: &[[u64; L]], out: &mut [u8]) {
    let (vecs, rest) = out.as_chunks_mut::<MB>();
    debug_assert!(rest.is_empty() && vecs.len() == limbs.len());
    let mut buf = [[0u8; 8]; L];
    for (src, dst) in limbs.iter().zip(vecs.iter_mut()) {
        for (b, limb) in buf.iter_mut().zip(src) {
            *b = limb.to_le_bytes();
        }
        dst.copy_from_slice(&buf.as_flattened()[..MB]);
    }
    side_channel_toolkit::wipe::wipe(buf.as_flattened_mut());
}

/// The first `out.len()` elements of the limbs `limbs`, one a byte, as [`decode`] gives them from
/// the limbs' bytes, which on a little-endian target are the elements two to a byte, the lower
/// first: a whole vector at a time, where [`element`] takes a shift, a mask and a barrier each.
pub(crate) fn decode_limbs(limbs: &[u64], out: &mut [u8]) {
    debug_assert!(out.len() <= 16 * limbs.len());
    if cfg!(target_endian = "little") {
        // SAFETY: the `8 · len` bytes of the limbs, read as bytes (alignment 1, no invalid value).
        let bytes =
            unsafe { core::slice::from_raw_parts(limbs.as_ptr().cast::<u8>(), 8 * limbs.len()) };
        decode(bytes, out);
    } else {
        for (j, e) in out.iter_mut().enumerate() {
            *e = element(limbs, j);
        }
    }
}

/// `dst ^= src` for secret bytes: eight at a time in a general register through [`opaque`], so
/// that on x86 LLVM makes no `XORPS` of the loop, and the last few one at a time.
pub(crate) fn xor_bytes(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let (dw, dt) = dst.as_chunks_mut::<8>();
    let (sw, st) = src.as_chunks::<8>();
    for (d, s) in dw.iter_mut().zip(sw) {
        *d = opaque(u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s)).to_ne_bytes();
    }
    for (d, &s) in dt.iter_mut().zip(st) {
        *d = opaque(u64::from(*d ^ s)) as u8;
    }
}

/// Element `j` of an m-vector or of a packed row.
#[inline(always)]
pub(crate) fn element(limbs: &[u64], j: usize) -> u8 {
    (opaque(limbs[j / 16] >> (4 * (j % 16))) & 0xf) as u8
}

/// [`element`] of public limbs, without [`opaque`].
#[inline(always)]
pub(crate) fn element_public(limbs: &[u64], j: usize) -> u8 {
    ((limbs[j / 16] >> (4 * (j % 16))) & 0xf) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Schoolbook multiplication of polynomials over GF(2), then reduction modulo x⁴ + x + 1,
    /// independent of `mul`.
    fn mul_reference(a: u8, b: u8) -> u8 {
        let mut p = 0u16;
        for i in 0..4 {
            if (b >> i) & 1 == 1 {
                p ^= u16::from(a) << i;
            }
        }
        for i in (4..8).rev() {
            if (p >> i) & 1 == 1 {
                p ^= 0b1_0011 << (i - 4);
            }
        }
        p as u8
    }

    /// The decoding of secret nibbles (SSE2 assembly on x86 for whole groups of sixteen bytes)
    /// against that of public ones, for every length of output around those groups.
    #[test]
    fn decode_agrees_with_decode_public() {
        let bytes: Vec<u8> = (0..80u32)
            .map(|i| (i.wrapping_mul(0x9e) ^ (i >> 3)) as u8)
            .collect();
        for n in 0..=2 * bytes.len() {
            let (mut a, mut b) = (vec![0xa5u8; n], vec![0x5au8; n]);
            decode(&bytes, &mut a);
            decode_public(&bytes, &mut b);
            assert_eq!(a, b, "{n} nibbles");
        }
    }

    #[test]
    fn scalar_arithmetic_is_the_field() {
        for a in 0..16 {
            for b in 0..16 {
                assert_eq!(mul(a, b), mul_reference(a, b), "{a} · {b}");
            }
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1, "{a}⁻¹");
            }
            let t = mul_table(a);
            for (i, x) in [1u8, 2, 4, 8].into_iter().enumerate() {
                assert_eq!((t >> (8 * i)) as u8 & 0xf, mul(a, x));
            }
        }
        assert_eq!(inv(0), 0);
        // the reference's table of inverses (simple_arithmetic.h)
        let table = [0, 1, 9, 14, 13, 11, 7, 6, 15, 2, 12, 5, 10, 4, 3, 8];
        for a in 0..16u8 {
            assert_eq!(inv(a), table[usize::from(a)]);
        }
    }

    #[test]
    fn vector_products_are_elementwise() {
        let mut state = 0x6d61_796f_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let s = [next(), next(), next()];
            let acc0 = [next(), next(), next()];
            let c = (next() & 0xf) as u8;
            let mut acc = acc0;
            madd(&mut acc, &s, &Mults::new(c));
            let mut times_x = acc0;
            add_times_x(&mut times_x, &s);
            let mut times_x_inv = acc0;
            add_times_x_inv(&mut times_x_inv, &s);
            let mut masked = acc0;
            madd_masked(&mut masked, &x_powers(&s), &Masks::new(c));
            assert_eq!(masked, acc);
            for j in 0..48 {
                let (a, e) = (element(&acc0, j), element(&s, j));
                assert_eq!(element(&acc, j), a ^ mul(c, e));
                assert_eq!(element(&times_x, j), a ^ mul(2, e));
                assert_eq!(element(&times_x_inv, j), a ^ mul(9, e));
            }
            let w = next() & 0x0f0f_0f0f_0f0f_0f0f;
            let product = mul_fx8(c, w);
            for byte in 0..8 {
                let e = ((w >> (8 * byte)) & 0xf) as u8;
                assert_eq!(((product >> (8 * byte)) & 0xff) as u8, mul(c, e));
            }
        }
    }

    #[test]
    fn bins_sum_with_their_weights() {
        let mut bins: [[u64; 2]; 16] = core::array::from_fn(|b| {
            core::array::from_fn(|l| {
                let i = (2 * b + l) as u64;
                i.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(i as u32)
            })
        });
        let mut expected = [0u64; 2];
        for (b, bin) in bins.iter().enumerate().skip(1) {
            madd(&mut expected, bin, &Mults::new(b as u8));
        }
        let bin0 = bins[0];
        assert_eq!(multiply_bins(&mut bins), expected);
        // emptied for the next sum, but for bin 0, which is not read
        assert_eq!(bins[0], bin0);
        assert!(bins[1..].iter().all(|b| *b == [0; 2]));
    }

    /// The barriers give back what they take ([`opaque`], [`opaque_x86`], [`opaque_avx1`],
    /// [`opaque_other`], and [`opaque_tbm`] where it is compiled), [`or_bytes`] is the OR of its
    /// bytes, and the masks of `y − A r` (`solve::subtract_a_times_r`), a shift and a subtraction
    /// through [`opaque_other`], are the products by 255 of one bit a byte that they stand for, on
    /// every target that runs the tests: under QEMU 32-bit Arm and RISC-V, where the barriers
    /// are assembly of their own.
    #[test]
    fn the_barriers_and_forms_of_other_targets_agree() {
        let mut x = 0x0123_4567_89ab_cdefu64;
        for _ in 0..10_000 {
            // splitmix64's step and mix, a spread of values without a generator crate
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let z = z ^ (z >> 31);
            assert_eq!(opaque(z), z);
            assert_eq!(opaque_x86(z), z);
            assert_eq!(opaque_avx1(z), z);
            assert_eq!(opaque_other(z), z);
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            assert_eq!(opaque_tbm(z), z);
            let bytes = z.to_le_bytes();
            for len in 0..=8 {
                let expected = bytes[..len].iter().fold(0, |acc, &b| acc | b);
                assert_eq!(or_bytes(&bytes[..len]), expected);
            }
        }
        for pattern in 0..=255u64 {
            // one bit a byte: bit i of the pattern at bit 8i
            let t = (0..8).fold(0u64, |t, i| t | (((pattern >> i) & 1) << (8 * i)));
            let m = opaque_other(t << 8).wrapping_sub(t);
            assert_eq!(m, t * 255, "{t:#x}");
            for (i, b) in m.to_le_bytes().into_iter().enumerate() {
                assert_eq!(b, 0u8.wrapping_sub(((pattern >> i) & 1) as u8), "{t:#x}");
            }
        }
        assert_eq!(or_bytes(&[0; 40]), 0);
        for i in 0..40 {
            let mut bytes = [0u8; 40];
            bytes[i] = 1 << (i % 8);
            assert_eq!(or_bytes(&bytes), 1 << (i % 8));
        }
    }

    #[test]
    fn encodings_round_trip() {
        let nibbles: Vec<u8> = (0..37).map(|i| (i * 7 % 16) as u8).collect();
        let mut bytes = vec![0u8; 19];
        encode(&nibbles, &mut bytes);
        assert_eq!(bytes[0], nibbles[0] | (nibbles[1] << 4));
        assert_eq!(bytes[18], nibbles[36]);
        let mut back = vec![0u8; 37];
        decode(&bytes, &mut back);
        assert_eq!(back, nibbles);
        // m = 108: 54 bytes in 7 limbs, the last one with 12 elements
        let packed: Vec<u8> = (0..2 * 54).map(|i| (i * 31 + 5) as u8).collect();
        let mut limbs = vec![[0u64; 7]; 2];
        unpack_m_vecs::<7, 54>(&packed, &mut limbs);
        assert_eq!(limbs[0][6] >> 48, 0);
        assert_eq!(element(&limbs[1], 1), packed[54] >> 4);
        let mut appended = Vec::new();
        unpack_m_vecs_into::<7, 54>(&packed, &mut appended);
        assert_eq!(appended, limbs);
        // appended after what a vector holds already, its padding zero over old memory
        let mut after = vec![[u64::MAX; 7]];
        after.reserve(8);
        unpack_m_vecs_into::<7, 54>(&packed, &mut after);
        assert_eq!(after[0], [u64::MAX; 7]);
        assert_eq!(&after[1..], &limbs[..]);
        let mut repacked = vec![0u8; 2 * 54];
        pack_m_vecs::<7, 54>(&limbs, &mut repacked);
        assert_eq!(repacked, packed);
    }
}
