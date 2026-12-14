//! Keccak-f\[1600\] (FIPS 202) of this crate, for the sponge of x86-64 and 32-bit x86
//! (`crate::sponge`), as quadric-mayo's `src/keccak.rs` has it: each round written out lane by lane
//! on a copy of the state that LLVM keeps in registers, two rounds a turn of the loop, and where
//! the processor has BMI1 and BMI2 the same code compiled for them, `ANDN` taking the complements
//! of χ and `RORX` the rotations, both on Intel's list. The `keccak` crate's permutation, which the
//! sponge used before, dispatches from version 0.2.3 on at run time to code of AVX-512 and BMI that
//! the audit of this crate's instructions (`tools/doit`) does not see when a user resolves that
//! version: the secret seed goes through this one instead. Every index is public, and the
//! permutation has no branch and no address that depends on the data.

/// The round constants of ι (FIPS 202, section 3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// One round on the lanes `a[x + 5y]` (FIPS 202, section 3.2): θ, then ρ and π into `b` (lane
/// `(x, y)` rotated by its offset to `(y, 2x + 3y)`), then χ and ι. Every index is a constant,
/// so that the arrays become values in registers.
#[inline(always)]
fn round(a: [u64; 25], rc: u64) -> [u64; 25] {
    let c = [
        a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20],
        a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21],
        a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22],
        a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23],
        a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24],
    ];
    let d = [
        c[4] ^ c[1].rotate_left(1),
        c[0] ^ c[2].rotate_left(1),
        c[1] ^ c[3].rotate_left(1),
        c[2] ^ c[4].rotate_left(1),
        c[3] ^ c[0].rotate_left(1),
    ];
    let b = [
        a[0] ^ d[0],
        (a[6] ^ d[1]).rotate_left(44),
        (a[12] ^ d[2]).rotate_left(43),
        (a[18] ^ d[3]).rotate_left(21),
        (a[24] ^ d[4]).rotate_left(14),
        (a[3] ^ d[3]).rotate_left(28),
        (a[9] ^ d[4]).rotate_left(20),
        (a[10] ^ d[0]).rotate_left(3),
        (a[16] ^ d[1]).rotate_left(45),
        (a[22] ^ d[2]).rotate_left(61),
        (a[1] ^ d[1]).rotate_left(1),
        (a[7] ^ d[2]).rotate_left(6),
        (a[13] ^ d[3]).rotate_left(25),
        (a[19] ^ d[4]).rotate_left(8),
        (a[20] ^ d[0]).rotate_left(18),
        (a[4] ^ d[4]).rotate_left(27),
        (a[5] ^ d[0]).rotate_left(36),
        (a[11] ^ d[1]).rotate_left(10),
        (a[17] ^ d[2]).rotate_left(15),
        (a[23] ^ d[3]).rotate_left(56),
        (a[2] ^ d[2]).rotate_left(62),
        (a[8] ^ d[3]).rotate_left(55),
        (a[14] ^ d[4]).rotate_left(39),
        (a[15] ^ d[0]).rotate_left(41),
        (a[21] ^ d[1]).rotate_left(2),
    ];
    [
        b[0] ^ (!b[1] & b[2]) ^ rc,
        b[1] ^ (!b[2] & b[3]),
        b[2] ^ (!b[3] & b[4]),
        b[3] ^ (!b[4] & b[0]),
        b[4] ^ (!b[0] & b[1]),
        b[5] ^ (!b[6] & b[7]),
        b[6] ^ (!b[7] & b[8]),
        b[7] ^ (!b[8] & b[9]),
        b[8] ^ (!b[9] & b[5]),
        b[9] ^ (!b[5] & b[6]),
        b[10] ^ (!b[11] & b[12]),
        b[11] ^ (!b[12] & b[13]),
        b[12] ^ (!b[13] & b[14]),
        b[13] ^ (!b[14] & b[10]),
        b[14] ^ (!b[10] & b[11]),
        b[15] ^ (!b[16] & b[17]),
        b[16] ^ (!b[17] & b[18]),
        b[17] ^ (!b[18] & b[19]),
        b[18] ^ (!b[19] & b[15]),
        b[19] ^ (!b[15] & b[16]),
        b[20] ^ (!b[21] & b[22]),
        b[21] ^ (!b[22] & b[23]),
        b[22] ^ (!b[23] & b[24]),
        b[23] ^ (!b[24] & b[20]),
        b[24] ^ (!b[20] & b[21]),
    ]
}

/// The 24 rounds on a copy of the state, two a turn of the loop.
#[inline(always)]
fn rounds(state: &mut [u64; 25]) {
    let mut a = *state;
    for pair in RC.as_chunks::<2>().0 {
        a = round(a, pair[0]);
        a = round(a, pair[1]);
    }
    *state = a;
}

/// [`rounds`] with `ANDN` and `RORX`.
#[target_feature(enable = "bmi1,bmi2")]
fn f1600_bmi(state: &mut [u64; 25]) {
    rounds(state);
}

/// [`rounds`] for any x86 processor.
fn f1600_plain(state: &mut [u64; 25]) {
    rounds(state);
}

/// Keccak-f\[1600\] on `state`.
#[inline]
pub(crate) fn f1600(state: &mut [u64; 25]) {
    #[cfg(feature = "std")]
    let bmi =
        std::arch::is_x86_feature_detected!("bmi1") && std::arch::is_x86_feature_detected!("bmi2");
    #[cfg(not(feature = "std"))]
    let bmi = cfg!(target_feature = "bmi1") && cfg!(target_feature = "bmi2");
    if bmi {
        // SAFETY: the processor has BMI1 and BMI2.
        unsafe { f1600_bmi(state) }
    } else {
        f1600_plain(state);
    }
}
