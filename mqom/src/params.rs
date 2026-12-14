//! The 18 instances of the specification (section 3.3, Tables 7 and 8, `mqom/params.py` of the
//! Python reference).

/// The base field F of the MQ instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Base {
    /// GF(2): eight elements a byte, the first in the low bit.
    Gf2,
    /// GF(16) = GF(2)\[ρ\]/(ρ⁴ + ρ + 1): two elements a byte, the first in the low nibble.
    Gf16,
}

/// The extension field K in which the proof computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Ext {
    /// GF(256) = GF(2)\[ξ\]/(ξ⁸ + ξ⁴ + ξ³ + ξ + 1), one byte an element.
    Gf256,
    /// GF(2¹⁶) = GF(256)\[ν\]/(ν² + ν + ξ⁵), two bytes an element `e0 + e1·ν`, `e0` first.
    Gf65536,
}

/// The batch line commitment: correlated trees (`ct`) or one big tree (`ot`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    /// τ trees of N leaves, the λ first bits of each ∆x left out of the signature.
    Ct,
    /// One tree of τ·N leaves, whose opening reveals exactly `t_open` nodes.
    Ot {
        /// The number of nodes of the opening, `T_open`.
        t_open: usize,
    },
}

/// An MQOM instance: a security level, the base field and trade-off of the MQ problem, and the
/// tree variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    name: &'static str,
    /// λ in bytes.
    lambda: usize,
    base: Base,
    /// The number of unknowns and of equations, `n = m`.
    n: usize,
    ext: Ext,
    /// The number of parallel repetitions τ.
    tau: usize,
    /// `log2 N`.
    log2_n: u32,
    /// The grinding parameter w.
    w: u32,
    variant: Variant,
}

macro_rules! instance {
    ($name:literal, $lambda:expr, $base:ident, $n:expr, $ext:ident, $tau:expr, $log2n:expr, $w:expr, ct) => {
        Params {
            name: $name,
            lambda: $lambda,
            base: Base::$base,
            n: $n,
            ext: Ext::$ext,
            tau: $tau,
            log2_n: $log2n,
            w: $w,
            variant: Variant::Ct,
        }
    };
    ($name:literal, $lambda:expr, $base:ident, $n:expr, $ext:ident, $tau:expr, $log2n:expr, $w:expr, ot $t_open:expr) => {
        Params {
            name: $name,
            lambda: $lambda,
            base: Base::$base,
            n: $n,
            ext: Ext::$ext,
            tau: $tau,
            log2_n: $log2n,
            w: $w,
            variant: Variant::Ot { t_open: $t_open },
        }
    };
}

impl Params {
    /// MQOM3-L1-gf2-shorter-ct: GF(2), n = 160, τ = 10, N = 4096, w = 18.
    pub const L1_GF2_SHORTER_CT: Self = instance!(
        "MQOM3-L1-gf2-shorter-ct",
        16,
        Gf2,
        160,
        Gf65536,
        10,
        12,
        18,
        ct
    );
    /// MQOM3-L1-gf2-shorter-ot: GF(2), n = 160, τ = 10, N = 8192, w = 8, T_open = 110.
    pub const L1_GF2_SHORTER_OT: Self =
        instance!("MQOM3-L1-gf2-shorter-ot", 16, Gf2, 160, Gf65536, 10, 13, 8, ot 110);
    /// MQOM3-L1-gf16-short-ct: GF(16), n = 64, τ = 12, N = 2048, w = 8.
    pub const L1_GF16_SHORT_CT: Self = instance!(
        "MQOM3-L1-gf16-short-ct",
        16,
        Gf16,
        64,
        Gf65536,
        12,
        11,
        8,
        ct
    );
    /// MQOM3-L1-gf16-short-ot: GF(16), n = 64, τ = 12, N = 2048, w = 8, T_open = 120.
    pub const L1_GF16_SHORT_OT: Self =
        instance!("MQOM3-L1-gf16-short-ot", 16, Gf16, 64, Gf65536, 12, 11, 8, ot 120);
    /// MQOM3-L1-gf16-fast-ct: GF(16), n = 64, τ = 17, N = 256, w = 9.
    pub const L1_GF16_FAST_CT: Self =
        instance!("MQOM3-L1-gf16-fast-ct", 16, Gf16, 64, Gf256, 17, 8, 9, ct);
    /// MQOM3-L1-gf16-fast-ot: GF(16), n = 64, τ = 17, N = 256, w = 9, T_open = 119.
    pub const L1_GF16_FAST_OT: Self =
        instance!("MQOM3-L1-gf16-fast-ot", 16, Gf16, 64, Gf256, 17, 8, 9, ot 119);
    /// MQOM3-L3-gf2-shorter-ct: GF(2), n = 240, τ = 16, N = 4096, w = 16.
    pub const L3_GF2_SHORTER_CT: Self = instance!(
        "MQOM3-L3-gf2-shorter-ct",
        24,
        Gf2,
        240,
        Gf65536,
        16,
        12,
        16,
        ct
    );
    /// MQOM3-L3-gf2-shorter-ot: GF(2), n = 240, τ = 17, N = 4096, w = 5, T_open = 170.
    pub const L3_GF2_SHORTER_OT: Self =
        instance!("MQOM3-L3-gf2-shorter-ot", 24, Gf2, 240, Gf65536, 17, 12, 5, ot 170);
    /// MQOM3-L3-gf16-short-ct: GF(16), n = 96, τ = 18, N = 2048, w = 12.
    pub const L3_GF16_SHORT_CT: Self = instance!(
        "MQOM3-L3-gf16-short-ct",
        24,
        Gf16,
        96,
        Gf65536,
        18,
        11,
        12,
        ct
    );
    /// MQOM3-L3-gf16-short-ot: GF(16), n = 96, τ = 19, N = 2048, w = 2, T_open = 175.
    pub const L3_GF16_SHORT_OT: Self =
        instance!("MQOM3-L3-gf16-short-ot", 24, Gf16, 96, Gf65536, 19, 11, 2, ot 175);
    /// MQOM3-L3-gf16-fast-ct: GF(16), n = 96, τ = 26, N = 256, w = 10.
    pub const L3_GF16_FAST_CT: Self =
        instance!("MQOM3-L3-gf16-fast-ct", 24, Gf16, 96, Gf256, 26, 8, 10, ct);
    /// MQOM3-L3-gf16-fast-ot: GF(16), n = 96, τ = 26, N = 256, w = 10, T_open = 186.
    pub const L3_GF16_FAST_OT: Self =
        instance!("MQOM3-L3-gf16-fast-ot", 24, Gf16, 96, Gf256, 26, 8, 10, ot 186);
    /// MQOM3-L5-gf2-shorter-ct: GF(2), n = 320, τ = 22, N = 4096, w = 14.
    pub const L5_GF2_SHORTER_CT: Self = instance!(
        "MQOM3-L5-gf2-shorter-ct",
        32,
        Gf2,
        320,
        Gf65536,
        22,
        12,
        14,
        ct
    );
    /// MQOM3-L5-gf2-shorter-ot: GF(2), n = 320, τ = 22, N = 4096, w = 14, T_open = 241.
    pub const L5_GF2_SHORTER_OT: Self =
        instance!("MQOM3-L5-gf2-shorter-ot", 32, Gf2, 320, Gf65536, 22, 12, 14, ot 241);
    /// MQOM3-L5-gf16-short-ct: GF(16), n = 128, τ = 25, N = 2048, w = 6.
    pub const L5_GF16_SHORT_CT: Self = instance!(
        "MQOM3-L5-gf16-short-ct",
        32,
        Gf16,
        128,
        Gf65536,
        25,
        11,
        6,
        ct
    );
    /// MQOM3-L5-gf16-short-ot: GF(16), n = 128, τ = 25, N = 2048, w = 6, T_open = 238.
    pub const L5_GF16_SHORT_OT: Self =
        instance!("MQOM3-L5-gf16-short-ot", 32, Gf16, 128, Gf65536, 25, 11, 6, ot 238);
    /// MQOM3-L5-gf16-fast-ct: GF(16), n = 128, τ = 35, N = 256, w = 11.
    pub const L5_GF16_FAST_CT: Self =
        instance!("MQOM3-L5-gf16-fast-ct", 32, Gf16, 128, Gf256, 35, 8, 11, ct);
    /// MQOM3-L5-gf16-fast-ot: GF(16), n = 128, τ = 36, N = 256, w = 4, T_open = 235.
    pub const L5_GF16_FAST_OT: Self =
        instance!("MQOM3-L5-gf16-fast-ot", 32, Gf16, 128, Gf256, 36, 8, 4, ot 235);

    /// Every instance of this version, in the order of the specification (Table 8). A minor
    /// version may add instances at any position, so code should rely neither on the length nor
    /// on the position of an instance.
    pub const ALL: &'static [Self] = &[
        Self::L1_GF2_SHORTER_CT,
        Self::L1_GF2_SHORTER_OT,
        Self::L1_GF16_SHORT_CT,
        Self::L1_GF16_SHORT_OT,
        Self::L1_GF16_FAST_CT,
        Self::L1_GF16_FAST_OT,
        Self::L3_GF2_SHORTER_CT,
        Self::L3_GF2_SHORTER_OT,
        Self::L3_GF16_SHORT_CT,
        Self::L3_GF16_SHORT_OT,
        Self::L3_GF16_FAST_CT,
        Self::L3_GF16_FAST_OT,
        Self::L5_GF2_SHORTER_CT,
        Self::L5_GF2_SHORTER_OT,
        Self::L5_GF16_SHORT_CT,
        Self::L5_GF16_SHORT_OT,
        Self::L5_GF16_FAST_CT,
        Self::L5_GF16_FAST_OT,
    ];

    /// The label of the specification (`MQOM3-L1-gf16-fast-ct`, …).
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The security parameter λ in bits: 128, 192 or 256 (NIST categories I, III and V).
    pub const fn security_bits(&self) -> usize {
        8 * self.lambda
    }

    /// The number of unknowns `n`, also the number of equations `m`.
    pub const fn n(&self) -> usize {
        self.n
    }

    /// The number of parallel repetitions τ.
    pub const fn tau(&self) -> usize {
        self.tau
    }

    /// The size N of the evaluation domain, the number of leaves of a tree per repetition.
    pub const fn n_evals(&self) -> usize {
        1 << self.log2_n
    }

    /// The grinding parameter w.
    pub const fn grinding_bits(&self) -> u32 {
        self.w
    }

    /// Whether the instance uses one big tree (`ot`) rather than correlated trees (`ct`).
    pub const fn is_one_tree(&self) -> bool {
        matches!(self.variant, Variant::Ot { .. })
    }

    /// Bytes of a public key `mseed_eq ‖ ŷ`.
    pub const fn pk_bytes(&self) -> usize {
        2 * self.lambda + self.m_hat() * self.ext_bytes()
    }

    /// Bytes of a secret key `pk ‖ x`.
    pub const fn sk_bytes(&self) -> usize {
        self.pk_bytes() + self.x_bytes()
    }

    /// Bytes of a signature `sig_id ‖ salt ‖ nonce ‖ opening` (Table 9).
    pub const fn signature_bytes(&self) -> usize {
        3 * self.lambda + 4 + self.opening_bytes()
    }

    /// Bytes of a pre-signature `rnd ‖ masked(presig_id ‖ salt ‖ α1 ‖ mseed ‖ ∆x)` (Algorithm 44):
    /// Table 19 of the specification, plus the 32 bytes of `rnd`.
    pub const fn presignature_bytes(&self) -> usize {
        crate::PRESIGNATURE_RND_BYTES
            + 3 * self.lambda
            + self.tau * self.u_bytes()
            + self.lambda
            + self.tau * self.delta_x_bytes()
    }

    pub(crate) const fn lambda(&self) -> usize {
        self.lambda
    }

    pub(crate) const fn base(&self) -> Base {
        self.base
    }

    pub(crate) const fn ext(&self) -> Ext {
        self.ext
    }

    pub(crate) const fn variant(&self) -> Variant {
        self.variant
    }

    pub(crate) const fn log2_n(&self) -> u32 {
        self.log2_n
    }

    /// Bits of a base field element.
    pub(crate) const fn base_bits(&self) -> usize {
        match self.base {
            Base::Gf2 => 1,
            Base::Gf16 => 4,
        }
    }

    /// Bits of an extension field element.
    pub(crate) const fn ext_bits(&self) -> usize {
        match self.ext {
            Ext::Gf256 => 8,
            Ext::Gf65536 => 16,
        }
    }

    /// Bytes of an extension field element.
    pub(crate) const fn ext_bytes(&self) -> usize {
        self.ext_bits() / 8
    }

    /// The extension degree µ = [K : F].
    pub(crate) const fn mu(&self) -> usize {
        self.ext_bits() / self.base_bits()
    }

    /// The number of packed equations m̂ = m/µ.
    pub(crate) const fn m_hat(&self) -> usize {
        self.n / self.mu()
    }

    /// The number of batched combinations η = λ/log2|K|.
    pub(crate) const fn eta(&self) -> usize {
        8 * self.lambda / self.ext_bits()
    }

    /// Bytes of x, a vector of n base field elements.
    pub(crate) const fn x_bytes(&self) -> usize {
        self.n * self.base_bits() / 8
    }

    /// Bytes of a vector of η extension field elements (ū, α1, …), λ by construction.
    pub(crate) const fn u_bytes(&self) -> usize {
        self.eta() * self.ext_bytes()
    }

    /// Bytes of one auxiliary value ∆x\[e\] as an opening carries it: all of x's for the one-tree
    /// variant, all but the first λ, which correlated trees make zero (`∆x⁽¹⁾`).
    pub(crate) const fn delta_x_bytes(&self) -> usize {
        match self.variant {
            Variant::Ct => self.x_bytes() - self.lambda,
            Variant::Ot { .. } => self.x_bytes(),
        }
    }

    /// Bytes of the opening: the sibling paths, the hidden leaf commitments, the auxiliary
    /// values ∆x and α1 (spec, section 3.2).
    pub(crate) const fn opening_bytes(&self) -> usize {
        let l = self.lambda;
        match self.variant {
            Variant::Ct => {
                self.tau * (self.log2_n as usize * l + 2 * l + self.x_bytes() - l + self.u_bytes())
            }
            Variant::Ot { t_open } => {
                t_open * l + self.tau * (2 * l + self.x_bytes() + self.u_bytes())
            }
        }
    }

    /// The height of the big tree of the one-tree variant, `⌈log2(τ·N)⌉`.
    pub(crate) const fn big_tree_height(&self) -> u32 {
        let leaves = self.tau << self.log2_n;
        usize::BITS - (leaves - 1).leading_zeros()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table 9 of the specification, and the heights h_B of Table 8.
    #[test]
    fn sizes_of_the_specification() {
        let rows: [(Params, usize, usize, usize, Option<u32>); 18] = [
            (Params::L1_GF2_SHORTER_CT, 52, 72, 2492, None),
            (Params::L1_GF2_SHORTER_OT, 52, 72, 2492, Some(17)),
            (Params::L1_GF16_SHORT_CT, 64, 96, 2932, None),
            (Params::L1_GF16_SHORT_OT, 64, 96, 2932, Some(15)),
            (Params::L1_GF16_FAST_CT, 64, 96, 3316, None),
            (Params::L1_GF16_FAST_OT, 64, 96, 3316, Some(13)),
            (Params::L3_GF2_SHORTER_CT, 78, 108, 5932, None),
            (Params::L3_GF2_SHORTER_OT, 78, 108, 5890, Some(17)),
            (Params::L3_GF16_SHORT_CT, 96, 144, 6556, None),
            (Params::L3_GF16_SHORT_OT, 96, 144, 6556, Some(16)),
            (Params::L3_GF16_FAST_CT, 96, 144, 7564, None),
            (Params::L3_GF16_FAST_OT, 96, 144, 7660, Some(13)),
            (Params::L5_GF2_SHORTER_CT, 104, 144, 10836, None),
            (Params::L5_GF2_SHORTER_OT, 104, 144, 10804, Some(17)),
            (Params::L5_GF16_SHORT_CT, 128, 192, 12100, None),
            (Params::L5_GF16_SHORT_OT, 128, 192, 11716, Some(16)),
            (Params::L5_GF16_FAST_CT, 128, 192, 13540, None),
            (Params::L5_GF16_FAST_OT, 128, 192, 13380, Some(14)),
        ];
        assert_eq!(rows.len(), Params::ALL.len());
        for ((p, pk, sk, sig, h), all) in rows.iter().zip(Params::ALL) {
            assert_eq!(p, all);
            assert_eq!(p.pk_bytes(), *pk, "{}", p.name());
            assert_eq!(p.sk_bytes(), *sk, "{}", p.name());
            assert_eq!(p.signature_bytes(), *sig, "{}", p.name());
            if let Some(h) = h {
                assert_eq!(p.big_tree_height(), *h, "{}", p.name());
            }
            assert_eq!(p.eta() * p.mu() * p.base_bits(), p.security_bits());
            assert_eq!(p.n() % p.mu(), 0);
        }
    }

    /// Table 19 of the specification (the pre-signatures without the 32 bytes of `rnd`), and the
    /// sizes of the 18 instances apart, so that a pre-signature of another instance has another
    /// length.
    #[test]
    fn presignature_sizes_of_the_specification() {
        let table: [usize; 18] = [
            264, 424, 448, 640, 608, 880, 576, 1014, 960, 1464, 1344, 1968, 1008, 1712, 1728, 2528,
            2368, 3584,
        ];
        for (p, size) in Params::ALL.iter().zip(table) {
            assert_eq!(p.presignature_bytes(), 32 + size, "{}", p.name());
        }
        for (i, p) in Params::ALL.iter().enumerate() {
            for q in &Params::ALL[i + 1..] {
                assert_ne!(p.presignature_bytes(), q.presignature_bytes());
            }
        }
    }
}
