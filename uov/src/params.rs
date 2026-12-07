//! The parameter sets of the round-3 specification over GF(256) (`params.h`).

/// Bytes of the secret seed (`LEN_SKSEED`).
pub const SK_SEED_BYTES: usize = 32;
/// Bytes of the public seed (`LEN_PKSEED`).
pub const PK_SEED_BYTES: usize = 16;
/// Bytes of the salt of a signature (`_SALT_BYTE`).
pub const SALT_BYTES: usize = 16;
/// The number of vinegar vectors tried before signing fails (`MAX_ATTEMPT_VINEGAR`).
pub const MAX_ATTEMPTS: usize = 256;

/// A UOV parameter set over GF(256): `n` variables and `m` equations, with $`v = n - m`$ vinegar
/// variables and `o = m` oil variables. One byte holds one field element, so every count of
/// elements is also a count of bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    name: &'static str,
    n: usize,
    m: usize,
}

/// The number of entries of an upper triangular $`\mathit{dim} \times \mathit{dim}`$ matrix (`N_TRIANGLE_TERMS`).
pub const fn triangle(dim: usize) -> usize {
    dim * (dim + 1) / 2
}

impl Params {
    /// uov-Ip: `(n, m) = (119, 45)`, NIST security level 1.
    pub const IP: Self = Self {
        name: "uov-Ip",
        n: 119,
        m: 45,
    };
    /// uov-III: `(n, m) = (193, 72)`, NIST security level 3.
    pub const III: Self = Self {
        name: "uov-III",
        n: 193,
        m: 72,
    };
    /// uov-V: `(n, m) = (259, 96)`, NIST security level 5.
    pub const V: Self = Self {
        name: "uov-V",
        n: 259,
        m: 96,
    };

    /// Every parameter set of this version, in the order of the specification. A minor version
    /// may add sets, uov-Is over GF(16) among them, at any position, so code should rely neither
    /// on the length nor on the position of a set.
    pub const ALL: &'static [Self] = &[Self::IP, Self::III, Self::V];

    /// The name of the set, as in the specification (`uov-Ip`, …).
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The number of variables `n`.
    pub const fn n(&self) -> usize {
        self.n
    }

    /// The number of equations `m`, which is also the number of oil variables `o`.
    pub const fn m(&self) -> usize {
        self.m
    }

    /// The number of vinegar variables $`v = n - m`$.
    pub const fn v(&self) -> usize {
        self.n - self.m
    }

    /// Bytes of the block `P1`: an upper triangular $`v \times v`$ matrix of `m`-byte entries.
    pub const fn p1_bytes(&self) -> usize {
        self.m * triangle(self.v())
    }

    /// Bytes of the block `P2`, and of `S`: a $`v \times m`$ matrix of `m`-byte entries.
    pub const fn p2_bytes(&self) -> usize {
        self.m * self.v() * self.m
    }

    /// Bytes of the block `P3`: an upper triangular $`m \times m`$ matrix of `m`-byte entries.
    pub const fn p3_bytes(&self) -> usize {
        self.m * triangle(self.m)
    }

    /// Bytes of the oil matrix `O` ($`v \times m`$).
    pub const fn o_bytes(&self) -> usize {
        self.v() * self.m
    }

    /// Bytes of an expanded public key `P1 ‖ P2 ‖ P3` (`OV_PK_UNCOMPRESSED_BYTES`): 321,300 for
    /// uov-Ip.
    pub const fn expanded_pk_bytes(&self) -> usize {
        self.m * triangle(self.n)
    }

    /// Bytes of a compressed public key `pk_seed ‖ P3` (`OV_PK_COMPRESSED_BYTES`): 46,591 for
    /// uov-Ip.
    pub const fn compressed_pk_bytes(&self) -> usize {
        PK_SEED_BYTES + self.p3_bytes()
    }

    /// Bytes of an expanded secret key `sk_seed ‖ O ‖ P1 ‖ S` (`OV_SK_UNCOMPRESSED_BYTES`):
    /// 278,087 for uov-Ip.
    pub const fn expanded_sk_bytes(&self) -> usize {
        SK_SEED_BYTES + self.o_bytes() + self.p1_bytes() + self.p2_bytes()
    }

    /// Bytes of a compressed secret key, the seed (`OV_SK_COMPRESSED_BYTES`).
    pub const fn compressed_sk_bytes(&self) -> usize {
        SK_SEED_BYTES
    }

    /// Bytes of a signature `s ‖ salt` (`OV_SIGNATUREBYTES`): 135 for uov-Ip.
    pub const fn signature_bytes(&self) -> usize {
        self.n + SALT_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes of the table "Parameters" of the package's README.
    #[test]
    fn sizes_of_the_specification() {
        let rows = [
            (Params::IP, 321_300, 278_087, 46_591, 135),
            (Params::III, 1_347_912, 1_167_440, 189_232, 209),
            (Params::V, 3_232_320, 2_801_024, 446_992, 275),
        ];
        for (p, epk, esk, cpk, sig) in rows {
            assert_eq!(p.expanded_pk_bytes(), epk, "{}", p.name());
            assert_eq!(p.expanded_sk_bytes(), esk, "{}", p.name());
            assert_eq!(p.compressed_pk_bytes(), cpk, "{}", p.name());
            assert_eq!(p.compressed_sk_bytes(), 32, "{}", p.name());
            assert_eq!(p.signature_bytes(), sig, "{}", p.name());
            assert_eq!(
                p.p1_bytes() + p.p2_bytes() + p.p3_bytes(),
                p.expanded_pk_bytes()
            );
        }
    }
}
