//! The 30 instances of the specification: the six main parameter sets (section 4.5, Tables 1 to
//! 4) and the nine additional ones (Appendix B, Tables 16 and 17), each with the public seed
//! expanded by AES-128 or by SHAKE128 (section 4.8), with the constants of the package
//! (`qruov_param.h`, `qruov_tau.h`).

/// The pseudorandom generator `PRG_pk` that expands the public seed into P1 and P2 (section 4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Prg {
    /// AES-128 in counter mode under the public seed: block j of the stream of counter i is the
    /// encryption of `BE64(i − 1) ‖ BE64(j − 1)`.
    Aes128,
    /// SHAKE128 of the public seed and `BE16(i − 1)`.
    Shake128,
}

/// A QR-UOV instance: a security level, the field F_q, the quotient ring F_q\[x\]/(f) of degree
/// ℓ, the numbers v of vinegar and m of oil variables, and the expansion of the public seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    name: &'static str,
    /// The NIST category, 1, 3 or 5.
    level: u8,
    /// The prime q = 2^k − 1 (7, 31 or 127).
    q: u32,
    /// ℓ, the degree of f.
    ell: usize,
    v: usize,
    m: usize,
    /// f = x^ℓ − fc·x^fe − 1 (`QRUOV_fc` and `QRUOV_fe`, with `QRUOV_fc0` 1 in every instance).
    fc: u32,
    fe: usize,
    /// ∆: signing needs the rank of L to be at least m − ∆ (2, 3 and 4 for q = 127, 31 and 7 in
    /// the package).
    delta: usize,
    /// The bytes drawn for rejection sampling: τ_n1 (P1), τ_n2 (P2 and S'), τ_v (the vinegar
    /// variables) and τ_m (the hash and the free variables of the solution).
    tau: [usize; 4],
    prg: Prg,
}

macro_rules! instance {
    ($name:literal, $level:expr, $q:expr, $ell:expr, $v:expr, $m:expr, $fc:expr, $fe:expr, $delta:expr, $tau:expr, $prg:ident) => {
        Params {
            name: $name,
            level: $level,
            q: $q,
            ell: $ell,
            v: $v,
            m: $m,
            fc: $fc,
            fe: $fe,
            delta: $delta,
            tau: $tau,
            prg: Prg::$prg,
        }
    };
}

impl Params {
    /// `qruov1q127l3v156m54aes`: q = 127, ℓ = 3, (v, m) = (156, 54), f = x³ − x − 1, AES-128.
    pub const QRUOV1_Q127_L3_AES: Self = instance!(
        "qruov1q127l3v156m54aes",
        1,
        127,
        3,
        156,
        54,
        1,
        1,
        2,
        [4267, 2916, 192, 82],
        Aes128
    );
    /// `qruov1q127l3v156m54shake`: q = 127, ℓ = 3, (v, m) = (156, 54), f = x³ − x − 1, SHAKE128.
    pub const QRUOV1_Q127_L3_SHAKE: Self = instance!(
        "qruov1q127l3v156m54shake",
        1,
        127,
        3,
        156,
        54,
        1,
        1,
        2,
        [4267, 2916, 192, 82],
        Shake128
    );
    /// `qruov1q127l10v540m60aes`: q = 127, ℓ = 10, (v, m) = (540, 60), f = x¹⁰ − 2x³ − 1, AES-128.
    pub const QRUOV1_Q127_L10_AES: Self = instance!(
        "qruov1q127l10v540m60aes",
        1,
        127,
        10,
        540,
        60,
        2,
        3,
        2,
        [15135, 3357, 594, 89],
        Aes128
    );
    /// `qruov1q127l10v540m60shake`: q = 127, ℓ = 10, (v, m) = (540, 60), f = x¹⁰ − 2x³ − 1, SHAKE128.
    pub const QRUOV1_Q127_L10_SHAKE: Self = instance!(
        "qruov1q127l10v540m60shake",
        1,
        127,
        10,
        540,
        60,
        2,
        3,
        2,
        [15135, 3357, 594, 89],
        Shake128
    );
    /// `qruov1q31l3v165m60aes`: q = 31, ℓ = 3, (v, m) = (165, 60), f = x³ − x − 1, AES-128.
    pub const QRUOV1_Q31_L3_AES: Self = instance!(
        "qruov1q31l3v165m60aes",
        1,
        31,
        3,
        165,
        60,
        1,
        1,
        3,
        [4959, 3571, 226, 104],
        Aes128
    );
    /// `qruov1q31l3v165m60shake`: q = 31, ℓ = 3, (v, m) = (165, 60), f = x³ − x − 1, SHAKE128.
    pub const QRUOV1_Q31_L3_SHAKE: Self = instance!(
        "qruov1q31l3v165m60shake",
        1,
        31,
        3,
        165,
        60,
        1,
        1,
        3,
        [4959, 3571, 226, 104],
        Shake128
    );
    /// `qruov1q31l10v600m70aes`: q = 31, ℓ = 10, (v, m) = (600, 70), f = x¹⁰ − 5x³ − 1, AES-128.
    pub const QRUOV1_Q31_L10_AES: Self = instance!(
        "qruov1q31l10v600m70aes",
        1,
        31,
        10,
        600,
        70,
        5,
        3,
        3,
        [19242, 4518, 704, 116],
        Aes128
    );
    /// `qruov1q31l10v600m70shake`: q = 31, ℓ = 10, (v, m) = (600, 70), f = x¹⁰ − 5x³ − 1, SHAKE128.
    pub const QRUOV1_Q31_L10_SHAKE: Self = instance!(
        "qruov1q31l10v600m70shake",
        1,
        31,
        10,
        600,
        70,
        5,
        3,
        3,
        [19242, 4518, 704, 116],
        Shake128
    );
    /// `qruov1q7l10v740m100aes`: q = 7, ℓ = 10, (v, m) = (740, 100), f = x¹⁰ − 2x − 1, AES-128.
    pub const QRUOV1_Q7_L10_AES: Self = instance!(
        "qruov1q7l10v740m100aes",
        1,
        7,
        10,
        740,
        100,
        2,
        1,
        4,
        [32629, 8947, 1024, 201],
        Aes128
    );
    /// `qruov1q7l10v740m100shake`: q = 7, ℓ = 10, (v, m) = (740, 100), f = x¹⁰ − 2x − 1, SHAKE128.
    pub const QRUOV1_Q7_L10_SHAKE: Self = instance!(
        "qruov1q7l10v740m100shake",
        1,
        7,
        10,
        740,
        100,
        2,
        1,
        4,
        [32629, 8947, 1024, 201],
        Shake128
    );
    /// `qruov3q127l3v228m78aes`: q = 127, ℓ = 3, (v, m) = (228, 78), f = x³ − x − 1, AES-128.
    pub const QRUOV3_Q127_L3_AES: Self = instance!(
        "qruov3q127l3v228m78aes",
        3,
        127,
        3,
        228,
        78,
        1,
        1,
        2,
        [9020, 6123, 283, 120],
        Aes128
    );
    /// `qruov3q127l3v228m78shake`: q = 127, ℓ = 3, (v, m) = (228, 78), f = x³ − x − 1, SHAKE128.
    pub const QRUOV3_Q127_L3_SHAKE: Self = instance!(
        "qruov3q127l3v228m78shake",
        3,
        127,
        3,
        228,
        78,
        1,
        1,
        2,
        [9020, 6123, 283, 120],
        Shake128
    );
    /// `qruov3q127l10v820m90aes`: q = 127, ℓ = 10, (v, m) = (820, 90), f = x¹⁰ − 2x³ − 1, AES-128.
    pub const QRUOV3_Q127_L10_AES: Self = instance!(
        "qruov3q127l10v820m90aes",
        3,
        127,
        10,
        820,
        90,
        2,
        3,
        2,
        [34603, 7600, 902, 134],
        Aes128
    );
    /// `qruov3q127l10v820m90shake`: q = 127, ℓ = 10, (v, m) = (820, 90), f = x¹⁰ − 2x³ − 1, SHAKE128.
    pub const QRUOV3_Q127_L10_SHAKE: Self = instance!(
        "qruov3q127l10v820m90shake",
        3,
        127,
        10,
        820,
        90,
        2,
        3,
        2,
        [34603, 7600, 902, 134],
        Shake128
    );
    /// `qruov3q31l3v246m87aes`: q = 31, ℓ = 3, (v, m) = (246, 87), f = x³ − x − 1, AES-128.
    pub const QRUOV3_Q31_L3_AES: Self = instance!(
        "qruov3q31l3v246m87aes",
        3,
        31,
        3,
        246,
        87,
        1,
        1,
        3,
        [10878, 7655, 338, 154],
        Aes128
    );
    /// `qruov3q31l3v246m87shake`: q = 31, ℓ = 3, (v, m) = (246, 87), f = x³ − x − 1, SHAKE128.
    pub const QRUOV3_Q31_L3_SHAKE: Self = instance!(
        "qruov3q31l3v246m87shake",
        3,
        31,
        3,
        246,
        87,
        1,
        1,
        3,
        [10878, 7655, 338, 154],
        Shake128
    );
    /// `qruov3q31l10v890m100aes`: q = 31, ℓ = 10, (v, m) = (890, 100), f = x¹⁰ − 5x³ − 1, AES-128.
    pub const QRUOV3_Q31_L10_AES: Self = instance!(
        "qruov3q31l10v890m100aes",
        3,
        31,
        10,
        890,
        100,
        5,
        3,
        3,
        [41974, 9507, 1046, 169],
        Aes128
    );
    /// `qruov3q31l10v890m100shake`: q = 31, ℓ = 10, (v, m) = (890, 100), f = x¹⁰ − 5x³ − 1, SHAKE128.
    pub const QRUOV3_Q31_L10_SHAKE: Self = instance!(
        "qruov3q31l10v890m100shake",
        3,
        31,
        10,
        890,
        100,
        5,
        3,
        3,
        [41974, 9507, 1046, 169],
        Shake128
    );
    /// `qruov3q7l10v1100m140aes`: q = 7, ℓ = 10, (v, m) = (1100, 140), f = x¹⁰ − 2x − 1, AES-128.
    pub const QRUOV3_Q7_L10_AES: Self = instance!(
        "qruov3q7l10v1100m140aes",
        3,
        7,
        10,
        1100,
        140,
        2,
        1,
        4,
        [71432, 18461, 1526, 289],
        Aes128
    );
    /// `qruov3q7l10v1100m140shake`: q = 7, ℓ = 10, (v, m) = (1100, 140), f = x¹⁰ − 2x − 1, SHAKE128.
    pub const QRUOV3_Q7_L10_SHAKE: Self = instance!(
        "qruov3q7l10v1100m140shake",
        3,
        7,
        10,
        1100,
        140,
        2,
        1,
        4,
        [71432, 18461, 1526, 289],
        Shake128
    );
    /// `qruov5q127l3v306m105aes`: q = 127, ℓ = 3, (v, m) = (306, 105), f = x³ − x − 1, AES-128.
    pub const QRUOV5_Q127_L3_AES: Self = instance!(
        "qruov5q127l3v306m105aes",
        5,
        127,
        3,
        306,
        105,
        1,
        1,
        2,
        [16144, 11018, 380, 162],
        Aes128
    );
    /// `qruov5q127l3v306m105shake`: q = 127, ℓ = 3, (v, m) = (306, 105), f = x³ − x − 1, SHAKE128.
    pub const QRUOV5_Q127_L3_SHAKE: Self = instance!(
        "qruov5q127l3v306m105shake",
        5,
        127,
        3,
        306,
        105,
        1,
        1,
        2,
        [16144, 11018, 380, 162],
        Shake128
    );
    /// `qruov5q127l10v1040m110aes`: q = 127, ℓ = 10, (v, m) = (1040, 110), f = x¹⁰ − 2x³ − 1, AES-128.
    pub const QRUOV5_Q127_L10_AES: Self = instance!(
        "qruov5q127l10v1040m110aes",
        5,
        127,
        10,
        1040,
        110,
        2,
        3,
        2,
        [55473, 11760, 1148, 168],
        Aes128
    );
    /// `qruov5q127l10v1040m110shake`: q = 127, ℓ = 10, (v, m) = (1040, 110), f = x¹⁰ − 2x³ − 1, SHAKE128.
    pub const QRUOV5_Q127_L10_SHAKE: Self = instance!(
        "qruov5q127l10v1040m110shake",
        5,
        127,
        10,
        1040,
        110,
        2,
        3,
        2,
        [55473, 11760, 1148, 168],
        Shake128
    );
    /// `qruov5q31l3v324m114aes`: q = 31, ℓ = 3, (v, m) = (324, 114), f = x³ − x − 1, AES-128.
    pub const QRUOV5_Q31_L3_AES: Self = instance!(
        "qruov5q31l3v324m114aes",
        5,
        31,
        3,
        324,
        114,
        1,
        1,
        3,
        [18738, 13145, 447, 203],
        Aes128
    );
    /// `qruov5q31l3v324m114shake`: q = 31, ℓ = 3, (v, m) = (324, 114), f = x³ − x − 1, SHAKE128.
    pub const QRUOV5_Q31_L3_SHAKE: Self = instance!(
        "qruov5q31l3v324m114shake",
        5,
        31,
        3,
        324,
        114,
        1,
        1,
        3,
        [18738, 13145, 447, 203],
        Shake128
    );
    /// `qruov5q31l10v1120m120aes`: q = 31, ℓ = 10, (v, m) = (1120, 120), f = x¹⁰ − 5x³ − 1, AES-128.
    pub const QRUOV5_Q31_L10_AES: Self = instance!(
        "qruov5q31l10v1120m120aes",
        5,
        31,
        10,
        1120,
        120,
        5,
        3,
        3,
        [66236, 14326, 1324, 210],
        Aes128
    );
    /// `qruov5q31l10v1120m120shake`: q = 31, ℓ = 10, (v, m) = (1120, 120), f = x¹⁰ − 5x³ − 1, SHAKE128.
    pub const QRUOV5_Q31_L10_SHAKE: Self = instance!(
        "qruov5q31l10v1120m120shake",
        5,
        31,
        10,
        1120,
        120,
        5,
        3,
        3,
        [66236, 14326, 1324, 210],
        Shake128
    );
    /// `qruov5q7l10v1490m190aes`: q = 7, ℓ = 10, (v, m) = (1490, 190), f = x¹⁰ − 2x − 1, AES-128.
    pub const QRUOV5_Q7_L10_AES: Self = instance!(
        "qruov5q7l10v1490m190aes",
        5,
        7,
        10,
        1490,
        190,
        2,
        1,
        4,
        [130305, 33694, 2065, 391],
        Aes128
    );
    /// `qruov5q7l10v1490m190shake`: q = 7, ℓ = 10, (v, m) = (1490, 190), f = x¹⁰ − 2x − 1, SHAKE128.
    pub const QRUOV5_Q7_L10_SHAKE: Self = instance!(
        "qruov5q7l10v1490m190shake",
        5,
        7,
        10,
        1490,
        190,
        2,
        1,
        4,
        [130305, 33694, 2065, 391],
        Shake128
    );

    /// The 30 instances, in the order of the package's `PARAM_CHOICES`, each with AES-128 first.
    pub const ALL: &'static [Self] = &[
        Self::QRUOV1_Q127_L3_AES,
        Self::QRUOV1_Q127_L3_SHAKE,
        Self::QRUOV1_Q127_L10_AES,
        Self::QRUOV1_Q127_L10_SHAKE,
        Self::QRUOV1_Q31_L3_AES,
        Self::QRUOV1_Q31_L3_SHAKE,
        Self::QRUOV1_Q31_L10_AES,
        Self::QRUOV1_Q31_L10_SHAKE,
        Self::QRUOV1_Q7_L10_AES,
        Self::QRUOV1_Q7_L10_SHAKE,
        Self::QRUOV3_Q127_L3_AES,
        Self::QRUOV3_Q127_L3_SHAKE,
        Self::QRUOV3_Q127_L10_AES,
        Self::QRUOV3_Q127_L10_SHAKE,
        Self::QRUOV3_Q31_L3_AES,
        Self::QRUOV3_Q31_L3_SHAKE,
        Self::QRUOV3_Q31_L10_AES,
        Self::QRUOV3_Q31_L10_SHAKE,
        Self::QRUOV3_Q7_L10_AES,
        Self::QRUOV3_Q7_L10_SHAKE,
        Self::QRUOV5_Q127_L3_AES,
        Self::QRUOV5_Q127_L3_SHAKE,
        Self::QRUOV5_Q127_L10_AES,
        Self::QRUOV5_Q127_L10_SHAKE,
        Self::QRUOV5_Q31_L3_AES,
        Self::QRUOV5_Q31_L3_SHAKE,
        Self::QRUOV5_Q31_L10_AES,
        Self::QRUOV5_Q31_L10_SHAKE,
        Self::QRUOV5_Q7_L10_AES,
        Self::QRUOV5_Q7_L10_SHAKE,
    ];

    /// The algorithm name of the package (`CRYPTO_ALGNAME`), e.g. `qruov1q127l3v156m54aes`.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The security level λ in bits: 128, 192 or 256 for the NIST categories 1, 3 and 5.
    pub const fn security_bits(&self) -> usize {
        match self.level {
            1 => 128,
            3 => 192,
            _ => 256,
        }
    }

    /// q, the size of the base field.
    pub const fn q(&self) -> u32 {
        self.q
    }

    /// ℓ, the degree of the quotient ring.
    pub const fn ell(&self) -> usize {
        self.ell
    }

    /// v, the number of vinegar variables.
    pub const fn v(&self) -> usize {
        self.v
    }

    /// m, the number of oil variables and of equations.
    pub const fn m(&self) -> usize {
        self.m
    }

    /// The expansion of the public seed.
    pub const fn prg(&self) -> Prg {
        self.prg
    }

    /// The length of a public key, `seed_pk ‖ P3`.
    pub const fn pk_bytes(&self) -> usize {
        SEED_PK_BYTES + packed_bytes(self.q_bits(), self.m * self.p3_eq_coeffs())
    }

    /// The length of a secret key, the seed `seed_sk`.
    pub const fn sk_bytes(&self) -> usize {
        SEED_SK_BYTES
    }

    /// The length of an expanded public key ([`crate::ExpandedPublicKey`], Appendix C):
    /// `seed_pk`, then P3, P1 and P2 of every equation, a byte a coefficient.
    pub const fn expanded_pk_bytes(&self) -> usize {
        SEED_PK_BYTES + self.m * (self.p3_eq_coeffs() + self.n1() + self.n2())
    }

    /// The length of an expanded secret key ([`crate::ExpandedSecretKey`], Appendix C):
    /// `seed_sk`, `seed_pk`, S', then P1 and F2 of every equation, a byte a coefficient.
    pub const fn expanded_sk_bytes(&self) -> usize {
        SEED_SK_BYTES + SEED_PK_BYTES + self.n2() + self.m * (self.n1() + self.n2())
    }

    /// The length of a signature, `ρ ‖ s`.
    pub const fn signature_bytes(&self) -> usize {
        self.salt_bytes() + packed_bytes(self.q_bits(), self.v + self.m)
    }

    /// `self == other`, the comparison of two instances (public constants) in the comparisons of
    /// keys and in verification. Never inlined where [`crate::barrier::KEEP_SCALAR`] holds, whose
    /// builds compare the fields with AVX's floating-point `VXORPS`, not on Intel's list: there it
    /// is a function of its own, which the policy of the instruction audit names as one on public
    /// values. Always inlined elsewhere, as the `==` it stands for.
    #[cfg_attr(
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            any(
                all(target_feature = "avx", not(target_feature = "avx2")),
                all(target_feature = "sse4a", not(target_feature = "ssse3"))
            )
        ),
        inline(never)
    )]
    #[cfg_attr(
        not(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            any(
                all(target_feature = "avx", not(target_feature = "avx2")),
                all(target_feature = "sse4a", not(target_feature = "ssse3"))
            )
        )),
        inline(always)
    )]
    pub(crate) fn same(&self, other: &Self) -> bool {
        self == other
    }

    /// The bits of an element of F_q in the encodings, ⌈log2 q⌉. Never inlined, as
    /// [`crate::field::Field::new`].
    #[inline(never)]
    pub(crate) const fn q_bits(&self) -> u32 {
        32 - self.q.leading_zeros()
    }

    /// The bytes of the salt ρ, λ/8.
    pub(crate) const fn salt_bytes(&self) -> usize {
        self.security_bits() / 8
    }

    /// V = v/ℓ.
    pub(crate) const fn big_v(&self) -> usize {
        self.v / self.ell
    }

    /// M = m/ℓ.
    pub(crate) const fn big_m(&self) -> usize {
        self.m / self.ell
    }

    /// n1 = ℓ·V(V + 1)/2, the coefficients of the upper triangle of P1.
    pub(crate) const fn n1(&self) -> usize {
        self.ell * self.big_v() * (self.big_v() + 1) / 2
    }

    /// n2 = ℓ·V·M, the coefficients of P2 and of S'.
    pub(crate) const fn n2(&self) -> usize {
        self.ell * self.big_v() * self.big_m()
    }

    /// The coefficients of the upper triangle of one P3, ℓ·M(M + 1)/2.
    pub(crate) const fn p3_eq_coeffs(&self) -> usize {
        self.ell * self.big_m() * (self.big_m() + 1) / 2
    }

    pub(crate) const fn fc(&self) -> u32 {
        self.fc
    }

    pub(crate) const fn fe(&self) -> usize {
        self.fe
    }

    pub(crate) const fn delta(&self) -> usize {
        self.delta
    }

    pub(crate) const fn tau_n1(&self) -> usize {
        self.tau[0]
    }

    pub(crate) const fn tau_n2(&self) -> usize {
        self.tau[1]
    }

    pub(crate) const fn tau_v(&self) -> usize {
        self.tau[2]
    }

    pub(crate) const fn tau_m(&self) -> usize {
        self.tau[3]
    }
}

/// The bytes of the public seed.
pub(crate) const SEED_PK_BYTES: usize = 16;
/// The bytes of the secret seed and of each random seed of signing.
pub(crate) const SEED_SK_BYTES: usize = 32;

/// The bytes of `count` elements packed at `bits` bits.
pub(crate) const fn packed_bytes(bits: u32, count: usize) -> usize {
    (bits as usize * count).div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes of Tables 4 and 17, in bytes: public key and signature (the secret key is 32
    /// bytes in every instance).
    #[test]
    fn sizes_are_those_of_the_specification() {
        let table: [(&str, usize, usize); 15] = [
            ("qruov1q127l3v156m54", 24_256, 200),
            ("qruov1q127l10v540m60", 11_041, 541),
            ("qruov1q31l3v165m60", 23_641, 157),
            ("qruov1q31l10v600m70", 12_266, 435),
            ("qruov1q7l10v740m100", 20_641, 331),
            ("qruov3q127l3v228m78", 71_884, 292),
            ("qruov3q127l10v820m90", 35_454, 821),
            ("qruov3q31l3v246m87", 70_976, 233),
            ("qruov3q31l10v890m100", 34_391, 643),
            ("qruov3q7l10v1100m140", 55_141, 489),
            ("qruov5q127l3v306m105", 173_660, 392),
            ("qruov5q127l10v1040m110", 63_541, 1_039),
            ("qruov5q31l3v324m114", 158_405, 306),
            ("qruov5q31l10v1120m120", 58_516, 807),
            ("qruov5q7l10v1490m190", 135_391, 662),
        ];
        assert_eq!(Params::ALL.len(), 30);
        for (params, (name, pk, sig)) in Params::ALL.chunks(2).zip(table) {
            for (p, prg) in params.iter().zip(["aes", "shake"]) {
                assert_eq!(p.name(), format!("{name}{prg}"));
                assert_eq!(p.pk_bytes(), pk, "{name}");
                assert_eq!(p.signature_bytes(), sig, "{name}");
                assert_eq!(p.sk_bytes(), 32);
                assert_eq!(p.v % p.ell, 0);
                assert_eq!(p.m % p.ell, 0);
                assert!(p.q == 7 || p.q == 31 || p.q == 127);
                assert!(p.fe < p.ell);
            }
        }
    }
}
