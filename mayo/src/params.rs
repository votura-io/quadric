//! The parameter sets of the round-3 submission over GF(16) (`mayo_constants.h`).

/// Bytes of the public seed (`pk_seed_bytes`, the same in every parameter set).
pub const PK_SEED_BYTES: usize = 16;
/// The number of attempts before signing fails: the counter byte of the vinegar derivation runs
/// through 0, 1, …, 255 (`sign_signature_internal`).
pub const MAX_ATTEMPTS: usize = 256;
/// The largest secret seed of the sets of this version (MAYO_5's), which is also the largest salt.
/// A minor version that adds a set may raise it.
pub const SK_SEED_BYTES_MAX: usize = 40;

/// Bytes of the SHAKE256 stream after the target `t` that seed the linear term
/// (`MAYO_LAMBDA_SEED_BYTES`): an AES-128 key, then an IV.
pub(crate) const LAMBDA_SEED_BYTES: usize = 32;
/// The coefficients of $`f(z) - z^m`$ that may be non-zero, those of $`z^0, \dots, z^3`$
/// (`F_TAIL_LEN`).
pub(crate) const F_TAIL_LEN: usize = 4;
/// The largest $`k(k+1)/2`$ (MAYO_5, `k = 12`): the number of powers of `z` in the whipping.
pub(crate) const TRI_K_MAX: usize = 78;

/// f80, f64, f108 and f142 of the specification by the coefficients of $`z^0, \dots, z^3`$
/// (`F_TAIL_80` and so on). Coefficient `a` of GF(16) is the nibble of
/// $`a_0 + a_1 x + a_2 x^2 + a_3 x^3`$.
const F_TAIL_80: [u8; F_TAIL_LEN] = [2, 0, 4, 2];
const F_TAIL_64: [u8; F_TAIL_LEN] = [8, 0, 2, 8];
const F_TAIL_108: [u8; F_TAIL_LEN] = [8, 0, 1, 7];
const F_TAIL_142: [u8; F_TAIL_LEN] = [4, 0, 8, 1];

// The MDS whipping schedules Z5, Z10, Z11 and Z12 of the specification (`WHIP_POS_5` and so on):
// entries 2l and 2l + 1 are the row and the column, row ≥ column, of the entry of Z that is z^l.
// Generated from mayo_constants.h by a script that checked them against the matrices printed
// there, which the tests compare again ([`tests::whipping_schedules_are_the_matrices_of_the_specification`]).
const WHIP_5: [u8; 30] = [
    1, 1, 3, 2, 4, 1, 2, 0, 3, 0, 4, 2, 4, 0, 4, 4, 2, 2, 4, 3, 3, 1, 0, 0, 3, 3, 1, 0, 2, 1,
];
const WHIP_10: [u8; 110] = [
    5, 1, 6, 4, 8, 5, 8, 8, 9, 2, 8, 0, 1, 1, 2, 0, 7, 2, 9, 7, 0, 0, 6, 1, 6, 0, 5, 5, 7, 1, 3, 3,
    3, 2, 7, 5, 9, 4, 4, 1, 7, 6, 8, 2, 4, 4, 8, 3, 5, 0, 1, 0, 5, 3, 9, 0, 9, 9, 8, 7, 5, 2, 9, 8,
    7, 0, 5, 4, 9, 3, 7, 4, 6, 6, 8, 1, 7, 7, 4, 3, 4, 0, 8, 4, 4, 2, 9, 6, 3, 0, 2, 1, 6, 5, 9, 5,
    6, 3, 8, 6, 3, 1, 2, 2, 9, 1, 6, 2, 7, 3,
];
const WHIP_11: [u8; 132] = [
    5, 4, 9, 6, 10, 8, 8, 5, 4, 0, 4, 3, 2, 2, 5, 0, 10, 5, 9, 8, 7, 3, 3, 1, 9, 1, 1, 0, 7, 0, 3,
    2, 6, 2, 10, 6, 3, 3, 5, 1, 10, 1, 5, 3, 5, 5, 10, 4, 9, 3, 8, 8, 7, 7, 6, 5, 6, 3, 7, 4, 8, 6,
    10, 3, 3, 0, 10, 10, 7, 2, 0, 0, 8, 1, 6, 6, 4, 4, 2, 0, 6, 0, 10, 7, 2, 1, 8, 0, 8, 2, 7, 6,
    9, 2, 5, 2, 9, 5, 7, 1, 10, 2, 8, 3, 8, 7, 9, 9, 8, 4, 1, 1, 6, 4, 4, 2, 6, 1, 9, 7, 9, 4, 7,
    5, 9, 0, 4, 1, 10, 0, 10, 9,
];
const WHIP_12: [u8; 156] = [
    5, 0, 9, 5, 7, 4, 11, 9, 8, 4, 6, 3, 6, 4, 1, 1, 10, 3, 9, 1, 7, 2, 10, 2, 7, 0, 11, 10, 6, 6,
    11, 1, 4, 3, 9, 3, 7, 3, 11, 2, 9, 0, 10, 5, 6, 5, 8, 5, 4, 0, 6, 0, 3, 2, 5, 4, 9, 9, 7, 6, 1,
    0, 6, 1, 11, 0, 8, 8, 9, 2, 8, 1, 10, 8, 2, 1, 11, 4, 10, 7, 8, 2, 4, 4, 8, 3, 4, 1, 8, 6, 5,
    2, 10, 9, 7, 1, 11, 5, 7, 5, 10, 10, 9, 4, 2, 0, 3, 0, 6, 2, 3, 1, 11, 7, 10, 0, 7, 7, 9, 7, 5,
    3, 3, 3, 0, 0, 5, 5, 2, 2, 9, 6, 11, 11, 8, 7, 10, 4, 10, 1, 5, 1, 8, 0, 11, 6, 9, 8, 11, 8,
    11, 3, 4, 2, 10, 6,
];

/// A MAYO parameter set over GF(16): `m` quadratic equations in `n` variables, an oil space of
/// dimension `o` (so $`v = n - o`$ vinegar variables), and the whipping parameter `k`: a
/// signature is `k` vectors of `n` elements, packed two to a byte, followed by the salt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    set: Set,
    name: &'static str,
    n: usize,
    m: usize,
    o: usize,
    k: usize,
    salt_bytes: usize,
    digest_bytes: usize,
    f_tail: [u8; F_TAIL_LEN],
    whip: &'static [u8],
}

/// Which of the four parameter sets a [`Params`] is, for [`with_shape`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Set {
    Mayo1,
    Mayo2,
    Mayo3,
    Mayo5,
}

/// Evaluates `$body` with sizes of the parameter set `$p` as constants, so that the code it calls
/// is compiled once for each set with those sizes known, as MAYO-C compiles one library for each
/// set: the loops over the limbs of an m-vector unroll, and copies of a fixed length need no call
/// of `memcpy`. Each binding `NAME = method` declares `const NAME: usize` as the value of the
/// `const fn` method of [`Params`] for the set:
///
/// ```text
/// with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => keygen_core::<L, MB>(p, seed))
/// ```
macro_rules! with_shape {
    ($p:expr, [$($name:ident = $method:ident),+ $(,)?] => $body:expr) => {
        match $p.set() {
            $crate::params::Set::Mayo1 => {
                $(const $name: usize = $crate::params::Params::MAYO_1.$method();)+
                $body
            }
            $crate::params::Set::Mayo2 => {
                $(const $name: usize = $crate::params::Params::MAYO_2.$method();)+
                $body
            }
            $crate::params::Set::Mayo3 => {
                $(const $name: usize = $crate::params::Params::MAYO_3.$method();)+
                $body
            }
            $crate::params::Set::Mayo5 => {
                $(const $name: usize = $crate::params::Params::MAYO_5.$method();)+
                $body
            }
        }
    };
}
pub(crate) use with_shape;

/// The number of entries of an upper triangular $`\mathit{dim} \times \mathit{dim}`$ matrix.
pub const fn triangle(dim: usize) -> usize {
    dim * (dim + 1) / 2
}

impl Params {
    /// MAYO_1: `(n, m, o, k) = (88, 80, 8, 10)`, NIST security level 1, the smaller public key of
    /// the two level-1 sets.
    pub const MAYO_1: Self = Self {
        set: Set::Mayo1,
        name: "MAYO_1",
        n: 88,
        m: 80,
        o: 8,
        k: 10,
        salt_bytes: 24,
        digest_bytes: 32,
        f_tail: F_TAIL_80,
        whip: &WHIP_10,
    };
    /// MAYO_2: `(n, m, o, k) = (86, 64, 13, 5)`, NIST security level 1, the smaller signature.
    pub const MAYO_2: Self = Self {
        set: Set::Mayo2,
        name: "MAYO_2",
        n: 86,
        m: 64,
        o: 13,
        k: 5,
        salt_bytes: 24,
        digest_bytes: 32,
        f_tail: F_TAIL_64,
        whip: &WHIP_5,
    };
    /// MAYO_3: `(n, m, o, k) = (118, 108, 10, 11)`, NIST security level 3.
    pub const MAYO_3: Self = Self {
        set: Set::Mayo3,
        name: "MAYO_3",
        n: 118,
        m: 108,
        o: 10,
        k: 11,
        salt_bytes: 32,
        digest_bytes: 48,
        f_tail: F_TAIL_108,
        whip: &WHIP_11,
    };
    /// MAYO_5: `(n, m, o, k) = (154, 142, 12, 12)`, NIST security level 5.
    pub const MAYO_5: Self = Self {
        set: Set::Mayo5,
        name: "MAYO_5",
        n: 154,
        m: 142,
        o: 12,
        k: 12,
        salt_bytes: 40,
        digest_bytes: 64,
        f_tail: F_TAIL_142,
        whip: &WHIP_12,
    };

    /// Every parameter set of this version, in the order of the specification. A minor version
    /// may add sets, at any position, so code should rely neither on the length nor on the
    /// position of a set.
    pub const ALL: &'static [Self] = &[Self::MAYO_1, Self::MAYO_2, Self::MAYO_3, Self::MAYO_5];

    /// The name of the set, as in the reference (`MAYO_1`, …).
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The number of variables `n`.
    pub const fn n(&self) -> usize {
        self.n
    }

    /// The number of equations `m`, even in every set.
    pub const fn m(&self) -> usize {
        self.m
    }

    /// The dimension `o` of the oil space.
    pub const fn o(&self) -> usize {
        self.o
    }

    /// The number of vinegar variables $`v = n - o`$.
    pub const fn v(&self) -> usize {
        self.n - self.o
    }

    /// The whipping parameter `k`: the number of vectors in a signature.
    pub const fn k(&self) -> usize {
        self.k
    }

    /// Bytes of the salt, of the randomizer `R` and of the secret seed (`salt_bytes`, equal to
    /// `sk_seed_bytes` and `R_bytes`).
    pub const fn salt_bytes(&self) -> usize {
        self.salt_bytes
    }

    /// Bytes of the secret seed, the compact secret key (`sk_seed_bytes`).
    pub const fn sk_seed_bytes(&self) -> usize {
        self.salt_bytes
    }

    /// Bytes of the digest of a message (`digest_bytes`).
    pub const fn digest_bytes(&self) -> usize {
        self.digest_bytes
    }

    /// Bytes of an m-vector, `m` elements two to a byte (`m_bytes`).
    pub const fn m_bytes(&self) -> usize {
        self.m / 2
    }

    /// Bytes of the oil matrix `O`, $`v \times o`$ elements row by row (`O_bytes`).
    pub const fn o_bytes(&self) -> usize {
        (self.v() * self.o).div_ceil(2)
    }

    /// Bytes of a vinegar vector (`v_bytes`).
    pub const fn v_bytes(&self) -> usize {
        self.v().div_ceil(2)
    }

    /// Bytes of the randomizer `r` of the linear system, `k·o` elements (`r_bytes`).
    pub const fn r_bytes(&self) -> usize {
        (self.k * self.o).div_ceil(2)
    }

    /// Bytes of the `m` upper triangular $`v \times v`$ matrices $`P^{(1)}`$ (`P1_bytes`).
    pub const fn p1_bytes(&self) -> usize {
        triangle(self.v()) * self.m_bytes()
    }

    /// Bytes of the `m` matrices $`P^{(2)} \in \mathbb{F}_{16}^{v \times o}`$ (`P2_bytes`), which
    /// is also the size of `L`.
    pub const fn p2_bytes(&self) -> usize {
        self.v() * self.o * self.m_bytes()
    }

    /// Bytes of the `m` upper triangular $`o \times o`$ matrices $`P^{(3)}`$ (`P3_bytes`).
    pub const fn p3_bytes(&self) -> usize {
        triangle(self.o) * self.m_bytes()
    }

    /// Bytes of a compact public key `seed_pk ‖ P3` (`cpk_bytes`).
    pub const fn cpk_bytes(&self) -> usize {
        PK_SEED_BYTES + self.p3_bytes()
    }

    /// Bytes of an expanded public key `P1 ‖ P2 ‖ P3` (`epk_bytes`).
    pub const fn epk_bytes(&self) -> usize {
        self.p1_bytes() + self.p2_bytes() + self.p3_bytes()
    }

    /// Bytes of an expanded secret key `seed_sk ‖ O ‖ P1 ‖ L` (`esk_bytes`).
    pub const fn esk_bytes(&self) -> usize {
        self.sk_seed_bytes() + self.o_bytes() + self.p1_bytes() + self.p2_bytes()
    }

    /// Bytes of a signature `s ‖ salt`, with `k·n` elements in `s` (`sig_bytes`).
    pub const fn sig_bytes(&self) -> usize {
        (self.k * self.n).div_ceil(2) + self.salt_bytes
    }

    /// The 64-bit limbs of an m-vector, sixteen elements to a limb (`m_vec_limbs`).
    pub(crate) const fn m_vec_limbs(&self) -> usize {
        self.m.div_ceil(16)
    }

    /// The 64-bit limbs of a vector of `v` elements, sixteen to a limb, as a column of `O` takes
    /// them in [`crate::matrix::o_times_x`].
    pub(crate) const fn v_limbs(&self) -> usize {
        self.v().div_ceil(16)
    }

    /// The 64-bit words of a row of the linear system of signing, `k·o + 1` elements sixteen to a
    /// word, as the echelon form packs them.
    pub(crate) const fn row_words(&self) -> usize {
        (self.k * self.o + 1).div_ceil(16)
    }

    /// The loads of sixteen bytes that an m-vector takes in the NEON backend, `⌈L/2⌉`
    /// (`NEON_REGISTER_PER_M_VEC`), the last one at limb `L − 2`.
    pub(crate) const fn m_vec_regs(&self) -> usize {
        self.m_vec_limbs().div_ceil(2)
    }

    /// The loads of 32 bytes that an m-vector takes in the AVX2 backend, `⌈m_vec_limbs/4⌉`
    /// (`AVX_REGISTER_PER_M_VEC`), the last at limb `m_vec_limbs − 4`.
    pub(crate) const fn m_vec_regs32(&self) -> usize {
        self.m_vec_limbs().div_ceil(4)
    }

    /// The tables of two scalars that `k` scalars take, `⌈k/2⌉` (`K_OVER_2`).
    pub(crate) const fn k_pairs(&self) -> usize {
        self.k.div_ceil(2)
    }

    /// The tables of two scalars that `o` scalars take, `⌈o/2⌉` (`O_NEON_ROUND_UP / 2`).
    pub(crate) const fn o_pairs(&self) -> usize {
        self.o.div_ceil(2)
    }

    /// The set with another dimension `o` of the oil space and the same `n`, for tests of the
    /// kernels with other numbers of rows than the four sets have (odd `v` and `o`).
    #[cfg(all(
        test,
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    pub(crate) const fn with_oil(self, o: usize) -> Self {
        Self { o, ..self }
    }

    /// The parameter set, for [`with_shape`].
    pub(crate) const fn set(&self) -> Set {
        self.set
    }

    /// The coefficients of $`z^0, \dots, z^3`$ in the irreducible polynomial `f` of degree `m`.
    pub(crate) const fn f_tail(&self) -> &[u8; F_TAIL_LEN] {
        &self.f_tail
    }

    /// The whipping schedule: the row and the column of $`z^l`$ in `Z`, for
    /// $`l = 0, \dots, k(k+1)/2 - 1`$.
    pub(crate) fn whip(&self) -> impl DoubleEndedIterator<Item = (usize, usize)> + '_ {
        self.whip
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[row, col]| (usize::from(row), usize::from(col)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes that `mayo_constants.h` and Table 2.1 of the specification state.
    #[test]
    fn sizes_are_those_of_the_reference() {
        // (set, m_vec_limbs, O, v, r, P1, P2, P3, csk, cpk, sig bytes) of mayo_constants.h
        let expected = [
            (
                Params::MAYO_1,
                5,
                320,
                40,
                40,
                129_600,
                25_600,
                1440,
                24,
                1456,
                464,
            ),
            (
                Params::MAYO_2,
                4,
                475,
                37,
                33,
                86_432,
                30_368,
                2912,
                24,
                2928,
                239,
            ),
            (
                Params::MAYO_3,
                7,
                540,
                54,
                55,
                317_844,
                58_320,
                2970,
                32,
                2986,
                681,
            ),
            (
                Params::MAYO_5,
                9,
                852,
                71,
                72,
                720_863,
                120_984,
                5538,
                40,
                5554,
                964,
            ),
        ];
        for (p, limbs, o, v, r, p1, p2, p3, csk, cpk, sig) in expected {
            let got = (
                p.m_vec_limbs(),
                p.o_bytes(),
                p.v_bytes(),
                p.r_bytes(),
                p.p1_bytes(),
                p.p2_bytes(),
                p.p3_bytes(),
                p.sk_seed_bytes(),
                p.cpk_bytes(),
                p.sig_bytes(),
            );
            let want = (limbs, o, v, r, p1, p2, p3, csk, cpk, sig);
            assert_eq!(got, want, "{}", p.name());
            assert!(p.sk_seed_bytes() <= SK_SEED_BYTES_MAX);
            assert!(triangle(p.k()) <= TRI_K_MAX);
            // the conditions of section 2.1.1, and the fold of compute_A, which reduces the
            // k(k+1)/2 rows above m once: k(k+1)/2 + 3 ≤ m
            assert!(p.m() % 2 == 0 && p.v() >= p.m() && p.k() < p.v() && p.k() * p.o() >= p.m());
            assert!(triangle(p.k()) + F_TAIL_LEN - 1 <= p.m());
        }
        // Table 2.1 states esk 152, 115, 368, 823 KB and epk 153, 117, 371, 828 KB: rounded up in
        // units of 1024 bytes (the epk of MAYO_3, 379,134 B, is 370.25 of them)
        let esk: Vec<_> = Params::ALL
            .iter()
            .map(|p| p.esk_bytes().div_ceil(1024))
            .collect();
        let epk: Vec<_> = Params::ALL
            .iter()
            .map(|p| p.epk_bytes().div_ceil(1024))
            .collect();
        assert_eq!(esk, [152, 115, 368, 823]);
        assert_eq!(epk, [153, 117, 371, 828]);
    }

    // Z5, Z10, Z11 and Z12 of section 2.1.7.1, the exponent of z in each entry, as printed in
    // the comments of mayo_constants.h (whose first rows were compared with the specification).
    const Z_5: [[u8; 5]; 5] = [
        [11, 13, 3, 4, 6],
        [13, 0, 14, 10, 2],
        [3, 14, 8, 1, 5],
        [4, 10, 1, 12, 9],
        [6, 2, 5, 9, 7],
    ];
    const Z_10: [[u8; 10]; 10] = [
        [10, 25, 7, 44, 40, 24, 12, 32, 5, 27],
        [25, 6, 45, 50, 19, 0, 11, 14, 37, 52],
        [7, 45, 51, 16, 42, 30, 53, 8, 21, 4],
        [44, 50, 16, 15, 39, 26, 48, 54, 23, 34],
        [40, 19, 42, 39, 22, 33, 1, 35, 41, 18],
        [24, 0, 30, 26, 33, 13, 46, 17, 2, 47],
        [12, 11, 53, 48, 1, 46, 36, 20, 49, 43],
        [32, 14, 8, 54, 35, 17, 20, 38, 29, 9],
        [5, 37, 21, 23, 41, 2, 49, 29, 3, 31],
        [27, 52, 4, 34, 18, 47, 43, 9, 31, 28],
    ];
    const Z_11: [[u8; 11]; 11] = [
        [35, 13, 39, 32, 4, 7, 40, 14, 43, 62, 64],
        [13, 55, 42, 11, 63, 19, 58, 49, 36, 12, 20],
        [39, 42, 6, 15, 57, 47, 16, 34, 44, 46, 50],
        [32, 11, 15, 18, 5, 21, 28, 10, 51, 24, 31],
        [4, 63, 57, 5, 38, 0, 56, 29, 54, 60, 23],
        [7, 19, 47, 21, 0, 22, 27, 61, 3, 48, 8],
        [40, 58, 16, 28, 56, 27, 37, 45, 30, 1, 17],
        [14, 49, 34, 10, 29, 61, 45, 26, 52, 59, 41],
        [43, 36, 44, 51, 54, 3, 30, 52, 25, 9, 2],
        [62, 12, 46, 24, 60, 48, 1, 59, 9, 53, 65],
        [64, 20, 50, 31, 23, 8, 17, 41, 2, 65, 33],
    ];
    const Z_12: [[u8; 12]; 12] = [
        [62, 30, 52, 53, 24, 0, 25, 12, 71, 20, 57, 32],
        [30, 7, 37, 55, 43, 70, 31, 47, 35, 9, 69, 15],
        [52, 37, 64, 26, 76, 45, 54, 10, 40, 34, 11, 19],
        [53, 55, 26, 61, 16, 60, 5, 18, 42, 17, 8, 75],
        [24, 43, 76, 16, 41, 27, 6, 2, 4, 51, 68, 38],
        [0, 70, 45, 60, 27, 63, 22, 49, 23, 1, 21, 48],
        [25, 31, 54, 5, 6, 22, 14, 29, 44, 65, 77, 72],
        [12, 47, 10, 18, 2, 49, 29, 58, 67, 59, 39, 56],
        [71, 35, 40, 42, 4, 23, 44, 67, 33, 73, 36, 74],
        [20, 9, 34, 17, 51, 1, 65, 59, 73, 28, 46, 3],
        [57, 69, 11, 8, 68, 21, 77, 39, 36, 46, 50, 13],
        [32, 15, 19, 75, 38, 48, 72, 56, 74, 3, 13, 66],
    ];

    fn check<const K: usize>(p: &Params, z: &[[u8; K]; K]) {
        assert_eq!(p.k(), K);
        let positions: Vec<_> = p.whip().collect();
        assert_eq!(positions.len(), triangle(K));
        for (l, &(row, col)) in positions.iter().enumerate() {
            assert!(row >= col, "{}: z^{l} at ({row}, {col})", p.name());
            assert_eq!(usize::from(z[row][col]), l, "{}: z^{l}", p.name());
            assert_eq!(z[row][col], z[col][row]);
        }
        // every entry on or below the diagonal appears once
        let mut seen = positions.clone();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), triangle(K));
    }

    #[test]
    fn whipping_schedules_are_the_matrices_of_the_specification() {
        check(&Params::MAYO_1, &Z_10);
        check(&Params::MAYO_2, &Z_5);
        check(&Params::MAYO_3, &Z_11);
        check(&Params::MAYO_5, &Z_12);
    }
}
