//! The parameter sets of the round-3 specification (`params.h`).

/// Bytes of the secret seed (`LEN_SKSEED`).
pub const SK_SEED_BYTES: usize = 32;
/// Bytes of the public seed (`LEN_PKSEED`).
pub const PK_SEED_BYTES: usize = 16;
/// Bytes of the salt of a signature (`_SALT_BYTE`).
pub const SALT_BYTES: usize = 16;
/// The number of vinegar vectors tried before signing fails (`MAX_ATTEMPT_VINEGAR`).
pub const MAX_ATTEMPTS: usize = 256;

/// A UOV parameter set: `n` variables and `m` equations over GF(256), or over GF(16) for uov-Is,
/// with $`v = n - m`$ vinegar variables and `o = m` oil variables.
///
/// The API takes and gives one field element a byte, also over GF(16), whose elements are the
/// bytes below 16. The encodings are those of the reference: one element a byte over GF(256), two
/// over GF(16), the element of even index in the low nibble (`gf16v_get_ele`). So the methods
/// `*_bytes` count the bytes of an encoding, which over GF(16) hold twice as many elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    name: &'static str,
    n: usize,
    m: usize,
    gf16: bool,
}

/// The number of entries of an upper triangular $`\mathit{dim} \times \mathit{dim}`$ matrix (`N_TRIANGLE_TERMS`).
pub const fn triangle(dim: usize) -> usize {
    dim * (dim + 1) / 2
}

impl Params {
    /// uov-Ip: `(n, m) = (119, 45)` over GF(256), NIST security level 1.
    pub const IP: Self = Self {
        name: "uov-Ip",
        n: 119,
        m: 45,
        gf16: false,
    };
    /// uov-Is: `(n, m) = (160, 64)` over GF(16), NIST security level 1.
    pub const IS: Self = Self {
        name: "uov-Is",
        n: 160,
        m: 64,
        gf16: true,
    };
    /// uov-III: `(n, m) = (193, 72)` over GF(256), NIST security level 3.
    pub const III: Self = Self {
        name: "uov-III",
        n: 193,
        m: 72,
        gf16: false,
    };
    /// uov-V: `(n, m) = (259, 96)` over GF(256), NIST security level 5.
    pub const V: Self = Self {
        name: "uov-V",
        n: 259,
        m: 96,
        gf16: false,
    };

    /// Every parameter set of this version, in the order of the specification (its Table 1). A
    /// minor version may add sets at any position, so code should rely neither on the length nor
    /// on the position of a set, and code that iterates over the sets should look at the field
    /// ([`Self::q`]): since 0.2.2 the list holds uov-Is, over GF(16).
    pub const ALL: &'static [Self] = &[Self::IP, Self::IS, Self::III, Self::V];

    /// The name of the set, as in the specification (`uov-Ip`, …).
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The size `q` of the field: 256, or 16 for uov-Is. Over GF(16) every element of the API is
    /// a byte below 16.
    pub const fn q(&self) -> usize {
        if self.gf16 { 16 } else { 256 }
    }

    /// Whether the field is GF(16).
    pub(crate) const fn gf16(&self) -> bool {
        self.gf16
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

    /// The bytes that `count` elements take in an encoding: `count`, or half as many over GF(16),
    /// where every count of this crate is even.
    pub(crate) const fn bytes_of(&self, count: usize) -> usize {
        if self.gf16 { count / 2 } else { count }
    }

    /// The elements of `P1`, an upper triangular $`v \times v`$ matrix of entries of `m`
    /// elements, as this crate keeps them (one a byte).
    pub(crate) const fn p1_len(&self) -> usize {
        self.m * triangle(self.v())
    }

    /// The elements of `P2` and of `S`, $`v \times m`$ matrices of entries of `m` elements.
    pub(crate) const fn p2_len(&self) -> usize {
        self.m * self.v() * self.m
    }

    /// The elements of `P3`, an upper triangular $`m \times m`$ matrix of entries of `m`
    /// elements.
    pub(crate) const fn p3_len(&self) -> usize {
        self.m * triangle(self.m)
    }

    /// The elements of the oil matrix `O` ($`v \times m`$).
    pub(crate) const fn o_len(&self) -> usize {
        self.v() * self.m
    }

    /// The elements of an expanded public key.
    pub(crate) const fn expanded_pk_len(&self) -> usize {
        self.m * triangle(self.n)
    }

    /// Bytes of the encoding of the block `P1`: an upper triangular $`v \times v`$ matrix of
    /// entries of `m` elements.
    pub const fn p1_bytes(&self) -> usize {
        self.bytes_of(self.p1_len())
    }

    /// Bytes of the encoding of the block `P2`, and of `S`: a $`v \times m`$ matrix of entries
    /// of `m` elements.
    pub const fn p2_bytes(&self) -> usize {
        self.bytes_of(self.p2_len())
    }

    /// Bytes of the encoding of the block `P3`: an upper triangular $`m \times m`$ matrix of
    /// entries of `m` elements.
    pub const fn p3_bytes(&self) -> usize {
        self.bytes_of(self.p3_len())
    }

    /// Bytes of the encoding of the oil matrix `O` ($`v \times m`$).
    pub const fn o_bytes(&self) -> usize {
        self.bytes_of(self.o_len())
    }

    /// Bytes of an expanded public key `P1 ‖ P2 ‖ P3` (`OV_PK_UNCOMPRESSED_BYTES`): 321,300 for
    /// uov-Ip.
    pub const fn expanded_pk_bytes(&self) -> usize {
        self.bytes_of(self.expanded_pk_len())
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
        self.bytes_of(self.n) + SALT_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes of the table "Parameters" of the package's README (the specification's Table 1).
    #[test]
    fn sizes_of_the_specification() {
        let rows = [
            (Params::IP, 321_300, 278_087, 46_591, 135),
            (Params::IS, 412_160, 348_704, 66_576, 96),
            (Params::III, 1_347_912, 1_167_440, 189_232, 209),
            (Params::V, 3_232_320, 2_801_024, 446_992, 275),
        ];
        assert_eq!(rows.map(|r| r.0), *Params::ALL);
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
            // over GF(16) every block holds an even number of elements, two to a byte
            if p.gf16() {
                for count in [p.n(), p.m(), p.v(), p.p1_len(), p.p3_len(), p.o_len()] {
                    assert!(count.is_multiple_of(2), "{}", p.name());
                }
            }
        }
        let fields: Vec<usize> = Params::ALL.iter().map(Params::q).collect();
        assert_eq!(fields, [256, 16, 256, 256]);
    }
}
