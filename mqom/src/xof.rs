//! The extendable-output function XOF of the specification (section 2.5.6): SHAKE-128 for λ = 128
//! and SHAKE-256 for λ = 192 and 256, each call prefixed with its domain byte (`XOF_i`), and
//! `Hash_i`, its output of 2λ bits.

use alloc::vec;
use alloc::vec::Vec;

use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

/// The domain bytes of the calls (`mqom/domains.py`).
pub(crate) mod domain {
    /// The seed of one packed equation (`XOF_0`).
    pub(crate) const EQUATION_SEED: u8 = 0;
    /// The commitment of the lines α (`Hash_1`).
    pub(crate) const COM2: u8 = 1;
    /// The pre-signature identifier (`Hash_2`).
    pub(crate) const PRESIG_ID: u8 = 2;
    /// The hash of the message (`Hash_3`).
    pub(crate) const MSG_HASH: u8 = 3;
    /// The signature identifier (`Hash_4`).
    pub(crate) const SIG_ID: u8 = 4;
    /// The keys and plaintexts of the grinding (`XOF_5`).
    pub(crate) const CHALLENGE: u8 = 5;
    /// The hidden leaf indexes (`XOF_6`).
    pub(crate) const I_STAR: u8 = 6;
    /// The commitment of one repetition (`Hash_7`).
    pub(crate) const COM1: u8 = 7;
    /// The batching matrix Γ of one repetition (`XOF_8`).
    pub(crate) const GAMMA: u8 = 8;
}

/// An XOF call being absorbed.
#[derive(Clone)]
pub(crate) enum Xof {
    Shake128(Shake128),
    Shake256(Shake256),
}

impl Xof {
    /// `XOF_domain` for λ bytes.
    pub(crate) fn new(lambda: usize, domain: u8) -> Self {
        let mut xof = Self::raw(lambda);
        xof.update(&[domain]);
        xof
    }

    /// SHAKE-128 (λ = 16) or SHAKE-256, without a domain byte.
    fn raw(lambda: usize) -> Self {
        if lambda == 16 {
            Xof::Shake128(Shake128::default())
        } else {
            Xof::Shake256(Shake256::default())
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Xof::Shake128(h) => h.update(data),
            Xof::Shake256(h) => h.update(data),
        }
    }

    /// The first `out.len()` bytes of the output.
    pub(crate) fn finalize_into(self, out: &mut [u8]) {
        match self {
            Xof::Shake128(h) => h.finalize_xof().read(out),
            Xof::Shake256(h) => h.finalize_xof().read(out),
        }
    }

    /// The first `len` bytes of the output.
    pub(crate) fn finalize(self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.finalize_into(&mut out);
        out
    }
}

/// An XOF's output read a piece at a time: the low-memory mode's batching matrices Γ, a row of
/// each at a time.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) enum Reader {
    Shake128(shake::Shake128Reader),
    Shake256(shake::Shake256Reader),
}

#[cfg(quadric_mqom_memory = "low")]
impl Xof {
    /// The output, to read in order.
    pub(crate) fn reader(self) -> Reader {
        match self {
            Xof::Shake128(h) => Reader::Shake128(h.finalize_xof()),
            Xof::Shake256(h) => Reader::Shake256(h.finalize_xof()),
        }
    }
}

#[cfg(quadric_mqom_memory = "low")]
impl Reader {
    /// The next `out.len()` bytes of the output.
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        match self {
            Reader::Shake128(r) => r.read(out),
            Reader::Shake256(r) => r.read(out),
        }
    }
}

/// `XOF_domain(parts, len)`.
pub(crate) fn xof(lambda: usize, domain: u8, parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut h = Xof::new(lambda, domain);
    for part in parts {
        h.update(part);
    }
    h.finalize(len)
}

/// `Hash_domain(parts)`, 2λ bytes.
pub(crate) fn hash(lambda: usize, domain: u8, parts: &[&[u8]]) -> Vec<u8> {
    xof(lambda, domain, parts, 2 * lambda)
}

/// The first `out.len()` bytes of SHAKE-128 (λ = 16) or SHAKE-256 of the parts, without a domain
/// byte: the mask `XOF(sk ‖ rnd)` of a pre-signature (Algorithm 44, the package's `Sign_Prepare`).
pub(crate) fn xof_untagged_into(lambda: usize, parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Xof::raw(lambda);
    for part in parts {
        h.update(part);
    }
    h.finalize_into(out);
}

/// The first `len` bytes of `XOF_i(…)` for its whole input `input`, the domain byte first.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn xof_of_input(lambda: usize, input: &[u8], len: usize) -> Vec<u8> {
    let mut h = Xof::raw(lambda);
    h.update(input);
    h.finalize(len)
}

/// [`xof_of_input`] of every input (whole inputs, the domain byte first, all of one length) into
/// the outputs of `outs` (all of one length): four at a time on AVX2 (x86-64), two at a time with
/// the SHA-3 instructions of AArch64, one at a time elsewhere and for the rest.
pub(crate) fn xof_of_inputs(lambda: usize, inputs: &[&[u8]], outs: &mut [Vec<u8>]) {
    assert_eq!(inputs.len(), outs.len());
    #[cfg_attr(
        not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        )),
        allow(unused_mut)
    )]
    let mut done = 0;
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::keccak4::available() {
        while inputs.len() - done >= 4 {
            let [o0, o1, o2, o3] = &mut outs[done..done + 4] else {
                unreachable!("four outputs")
            };
            let i = &inputs[done..done + 4];
            crate::keccak4::shake_x4(
                lambda,
                [i[0], i[1], i[2], i[3]],
                [&mut o0[..], &mut o1[..], &mut o2[..], &mut o3[..]],
            );
            done += 4;
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if crate::keccak2::available() {
        while inputs.len() - done >= 2 {
            let [o0, o1] = &mut outs[done..done + 2] else {
                unreachable!("two outputs")
            };
            crate::keccak2::shake_x2(
                lambda,
                [inputs[done], inputs[done + 1]],
                [&mut o0[..], &mut o1[..]],
            );
            done += 2;
        }
    }
    for (input, out) in inputs[done..].iter().zip(&mut outs[done..]) {
        let mut h = Xof::raw(lambda);
        h.update(input);
        h.finalize_into(out);
    }
}
