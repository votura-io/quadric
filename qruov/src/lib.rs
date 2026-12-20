//! The QR-UOV signature scheme of the NIST round-3 specification, version 3.0 (August 31, 2026),
//! for its 30 instances, byte compatible with the implementation of the round-3 package:
//!
//! | instances | q | ℓ | (v, m) | public key, signature (bytes) |
//! |---|---|---|---|---|
//! | `QRUOV1_Q127_L3_*` | 127 | 3 | (156, 54) | 24,256, 200 |
//! | `QRUOV1_Q127_L10_*` | 127 | 10 | (540, 60) | 11,041, 541 |
//! | `QRUOV1_Q31_L3_*` | 31 | 3 | (165, 60) | 23,641, 157 |
//! | `QRUOV1_Q31_L10_*` | 31 | 10 | (600, 70) | 12,266, 435 |
//! | `QRUOV1_Q7_L10_*` | 7 | 10 | (740, 100) | 20,641, 331 |
//! | `QRUOV3_Q127_L3_*` | 127 | 3 | (228, 78) | 71,884, 292 |
//! | `QRUOV3_Q127_L10_*` | 127 | 10 | (820, 90) | 35,454, 821 |
//! | `QRUOV3_Q31_L3_*` | 31 | 3 | (246, 87) | 70,976, 233 |
//! | `QRUOV3_Q31_L10_*` | 31 | 10 | (890, 100) | 34,391, 643 |
//! | `QRUOV3_Q7_L10_*` | 7 | 10 | (1100, 140) | 55,141, 489 |
//! | `QRUOV5_Q127_L3_*` | 127 | 3 | (306, 105) | 173,660, 392 |
//! | `QRUOV5_Q127_L10_*` | 127 | 10 | (1040, 110) | 63,541, 1,039 |
//! | `QRUOV5_Q31_L3_*` | 31 | 3 | (324, 114) | 158,405, 306 |
//! | `QRUOV5_Q31_L10_*` | 31 | 10 | (1120, 120) | 58,516, 807 |
//! | `QRUOV5_Q7_L10_*` | 7 | 10 | (1490, 190) | 135,391, 662 |
//!
//! The digit after `QRUOV` is the NIST category, the suffix `_AES` or `_SHAKE` the expansion of
//! the public seed ([`Prg`]). The instances with q = 127 are the main ones of the specification
//! (Table 1), the others its additional ones (Appendix B). Every secret key is a seed of 32
//! bytes. The known-answer tests (`tests/kat.rs`) replay the NIST AES-256 CTR DRBG of the
//! package's generator and compare the digests of the keys and the signatures of the 100 vectors
//! of each instance, 3,000 in all, with the package's files.
//!
//! ```
//! use quadric_qruov::{Params, keygen, rand_core::UnwrapErr};
//! use rand::rngs::SysRng;
//!
//! let mut rng = UnwrapErr(SysRng); // the operating system's generator, which panics if it fails
//! let params = Params::QRUOV1_Q127_L3_AES;
//! let pair = keygen(&params, &mut rng); // one request: seed_sk
//! let sig = pair.secret.sign(b"message", &mut rng)?; // three: seed_y, seed_r, seed_sol
//! assert!(pair.public.verify(b"message", &sig));
//! # Ok::<(), quadric_qruov::Error>(())
//! ```
//!
//! # The scheme
//!
//! QR-UOV is UOV whose public matrices are made of blocks from the algebra of the quotient ring
//! $`F_q[x]/(f)`$, f irreducible of degree ℓ, so that each block of ℓ × ℓ elements is stored as ℓ
//! of them. With $`n = v + m`$, $`V = v/\ell`$ and $`M = m/\ell`$, the computations run over
//! $`F_{q^\ell}`$ on matrices of V and M rows. The secret key expands into
//! $`\bar S' \in F_{q^\ell}^{V \times M}`$ and the public seed, which expands into the matrices
//! $`\bar P_{i,1}`$ (symmetric) and $`\bar P_{i,2}`$ of each equation. The public key stores
//!
//! ```math
//! \bar P_{i,3} = -\bar S'^\top \bar P_{i,1} \bar S' + \bar P_{i,2}^\top \bar S' + \bar S'^\top \bar P_{i,2}.
//! ```
//!
//! Signing fixes random vinegar variables y, which makes the equations linear in the oil
//! variables, `L·x = t − u`, and hashes the message with fresh salts until t makes the system
//! consistent. The signature is $`(\rho, s)`$ with
//! $`s = (y - \bar S' o \,\|\, o)`$ for a solution o, or −s, whichever is smaller in
//! lexicographic order. Verification evaluates the public quadratic forms on s, each form being
//! the trace-like coefficient of a product over the ring, read through the matrix W of the
//! specification.
//!
//! # Side channels
//!
//! The specification treats the rank of L as observable (Appendix A) and asks for everything else
//! to be constant time: so does this crate. The rank decides whether signing fails (below m − ∆),
//! how many salts it tries, and how it solves: with L of rank m the first salt is solved at once
//! (an elimination of `[L | t − u]` and back substitution), below that the elimination of `[L | I]`
//! gives the kernel that tests the salts. The consistency of each salt is declassified, which tells
//! nothing more than the rank, the hash of a salt being uniform. The elimination examines every
//! candidate row and uses masked row operations and inverses by exponentiation, so the pivot
//! columns stay secret. Rejection sampling of secret bytes (S', the vinegar variables, the free
//! variables and the hashes of the salts tried) runs as data-parallel compactions without branches.
//! The reductions modulo q are multiplications. Key generation computes P3 by the evaluation and
//! interpolation transform of the package's optimized code (EMI): LL products of matrices over F_q
//! in place of the products over the ring, the transform sums of products and masked folds, the
//! products dot products whose sums end with side-channel-toolkit's constant-time selection. P1 and
//! P2 are public, so the AES instances expand them with the AES instructions where the processor
//! has them (`AESE` on AArch64, AES-NI on x86-64, detected at run time with the feature `std`), and
//! with the `aes` crate elsewhere. With the feature `constant-time`, key generation and signing run
//! with Arm's DIT set where the processor has it ([`dit`](side_channel_toolkit::dit)), and secret
//! keys compare without an early exit. Every instruction that the AArch64 release builds apply to
//! secrets is one that DIT covers (DDI 0487 M.d): the dot products are NEON code whose sums leave
//! the vector registers by `UMOV` (assembly) and the multipliers of the row operations enter them
//! from memory, rather than by `FMOV`, the masks of the echelon form pass through optimization
//! barriers, two scalar reductions end with [`ct::Mask`](side_channel_toolkit::ct::Mask), both of
//! which keep the compiler from turning them into branches, and the products of the ring on
//! secrets pass optimization barriers too, which keep them in general-purpose registers (with fat
//! LTO the compiler had vectorized them, moving secret products into vector registers by `FMOV`).
//! The `FMOV` left in the functions on secrets move public values (the field's constant ⌊2^16/q⌋,
//! the key schedule of the public seed, the outcome of decoding's check), and every `UDIV` divides
//! public values. The repository's audit checks this too (`tools/doit/audit.py --aarch64`, below).
//!
//! On x86-64 the feature `constant-time` plays the part of DIT: with it, every instruction that
//! the code applies to secrets is on Intel's list of data-operand-independent-timing instructions,
//! or a move or zeroing idiom that the audit admits as the listed ones (`VMOVUPS`, `VMOVAPS`, the
//! zeroing `VXORPS`, and `MOVSD` to and from memory on i686 without AVX, see
//! `docs/side-channels.md`), in the AVX2 paths and in those of AVX-512 (detected at run time with
//! the feature `std`). Intel describes that timing on the processors that enumerate its DOIT mode
//! (Ice Lake and later) only with that mode enabled, which privileged software sets and this crate
//! does not check, and lets software assume it on the processors before. The AVX2 code runs on both
//! kinds, and so does the AVX-512 code (F, BW and VL: Skylake-SP, Cascade Lake and Cooper Lake have
//! them). The list says nothing of AMD's processors. Without the feature the code on secrets has no
//! branch and no address that depends on them either, but takes `VPDPBUSD` (AVX-512 VNNI) for its
//! products of bytes where the processor has it (key generation's products by S' and signing's by
//! the vinegar variables), an instruction not on that list, whose timing Intel does not describe.
//! The instructions not on the list in the other code serve public values only: `VPDPBUSD` in the
//! dot products of verification, `VPCOMPRESSB` and `VPEXPANDB` (VBMI2) in the rejection sampling of
//! P1, P2 and verification's hash. The repository's audit (`tools/doit/audit.py`) checks this in
//! twenty release builds, x86-64 for six target processors (`-C target-cpu=x86-64`,
//! `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`, `sapphirerapids`), i686 for three (the
//! default, `znver3`, `haswell`) and x86-64 for the default processor with one codegen unit and
//! fat LTO, each with and without `constant-time`, and against Arm's list in eight (Linux and
//! macOS, with Cargo's release profile and with fat LTO, each with and without `constant-time`), of
//! a driver that calls every operation on secrets from a crate of its own, at the versions of the
//! repository's `Cargo.lock`: where target features let the compiler choose other instructions on
//! secrets, optimization barriers keep it from those not on the list (`VPDPWSSD` fused from
//! `VPMADDWD` and an addition, `VPERMT2B`, `VPCMPD`, `VPMINSD`, `BEXTR` and more, seen in builds of
//! rustc 1.100.1), and SHAKE256, which the secret seeds go through, is a sponge of this crate's own
//! with its own permutation. Those builds are clean. Other feature sets, builds without `std` with
//! target features, the backends of `--cfg quadric_qruov_backend`, other profiles (thin LTO, fat
//! LTO with other target processors), processors, compilers or versions of the dependencies, and
//! operations the driver does not call are not audited. Valgrind cannot run AVX-512 code and hides
//! it from the program, so `tests/ctgrind.rs` (below) checks the AVX2 paths there.
//!
//! The secrets (the seed, S', the system, the solution) are wiped on drop, and key generation and
//! signing overwrite the stack below their frames, with the feature `zeroize`, on by default
//! ([`wipe`]). The test `tests/ctgrind.rs` runs key generation and signing under Valgrind's
//! Memcheck with every secret marked undefined ([`ctgrind`], the feature `ctgrind`), which then
//! reports each branch and each memory address that depends on a secret.
//!
//! Signing fails with [`Error::SigningFailed`] when the rank of L is below m − ∆, as the package
//! does: about 1.2·10⁻¹⁹ per signature for q = 127 under the random-matrix heuristic of the
//! specification (section 6.2), which assumes at most 2⁶¹ signatures per key for its proof.
//!
//! # Expanded keys
//!
//! Appendix C of the specification describes expanded keys, for keys that sign or verify many
//! times: [`SecretKey::expand`] stores S' and, for every equation, $`\bar P_{i,1}`$ and
//! $`\bar F_{i,2} = -\bar P_{i,1} \bar S' + \bar P_{i,2}`$, with which signing needs neither the
//! expansion of the matrices nor the products by $`\bar P_{i,1}`$ (`L_i` is
//! $`2 \bar F_{i,2}^\top y`$ read through W). [`PublicKey::expand`] stores $`\bar P_{i,1}`$,
//! $`\bar P_{i,2}`$ and $`\bar P_{i,3}`$, with which verification needs neither the expansion nor
//! the unpacking. A coefficient takes a byte, so the keys are large ([`Params::expanded_sk_bytes`],
//! [`Params::expanded_pk_bytes`]: 377,724 and 402,586 bytes for `QRUOV1_Q127_L3_*`, as Table 19).
//! The signatures are those of the compact keys: an [`ExpandedSecretKey`] signs as its
//! [`SecretKey`] with the same randomness, and an [`ExpandedPublicKey`] accepts what its
//! [`PublicKey`] accepts. The specification defines the components and their sizes but no order of
//! their bytes, so the encodings are this crate's (see the types), and decoding an expanded key
//! does not check its matrices against its seeds. The appendix shows the instances with q = 127,
//! and the crate expands every instance the same way.
//!
//! # The `signature` crate
//!
//! With the feature `signature`, the keys and signatures implement the traits of the `signature`
//! crate 3.0, re-exported as `quadric_qruov::signature`: `RandomizedSigner` for [`SecretKey`],
//! [`ExpandedSecretKey`] and [`KeyPair`], `Keypair` for [`KeyPair`], `Verifier` for [`PublicKey`]
//! and [`ExpandedPublicKey`], and `SignatureEncoding` for [`Signature`]. Randomized signing makes
//! the inherent `sign`'s three requests to the generator, so the same generator gives the same
//! signature. There is no deterministic `Signer`: the specification asks for random or pseudorandom
//! values in signing (section 4.9) and defines no deterministic variant. A signature decoded from
//! bytes alone takes the AES instance of its length, since the AES and SHAKE instances of a
//! category, q and ℓ have the same signatures, and the trait's verification checks a signature
//! under the instance of the public key when its length is that instance's. The inherent `sign`,
//! `verify` and `to_bytes` keep their names, so the trait methods of those names are called through
//! the trait, as `Verifier::verify(&public, msg, &sig)`.
//!
//! # Backends
//!
//! [`Backend::selected`] tells which code computes the products of F_q on this processor: on
//! AArch64 NEON, with the dot-product instructions (`UDOT`) where the processor has them, on
//! x86-64 AVX-512 (F, BW and VL), or else AVX2, on processors that have them, or else SSE2 on
//! x86-64 and on 32-bit x86 targets that have it, and the portable products elsewhere. All give the
//! same outputs.
//! The rest of the code detects the processor on its own: the expansion of the public seed of the
//! AES instances takes the AES instructions where the processor has them (`AESE` on AArch64,
//! AES-NI on x86-64, with VAES on 256-bit registers where it has AVX2 and on 512-bit ones where it
//! has AVX-512) and the `aes` crate elsewhere, that of the SHAKE instances expands four streams at
//! once on AVX2 (by `VPTERNLOGQ` and `VPROLQ` where the processor has AVX-512 VL) and two with the
//! SHA-3 instructions of AArch64, and the permutation of SHAKE256, which the secret seeds go
//! through, takes BMI1 and BMI2 on x86-64 and x86 where the processor has them.
//! `--cfg quadric_qruov_backend` holds these back as it does the products (see [`Backend`]): with
//! `"portable"` the `aes` crate and one SHAKE128 stream at a time, with `"sse2"` AES-NI without
//! VAES and one stream at a time, with `"avx2"` the code of AVX2.
//!
//! # `no_std`
//!
//! The crate needs `alloc` and, with the feature `std` (on by default), the standard library, which
//! detects the AES instructions, AVX2, AVX-512, BMI1 and BMI2 and DIT at run time. Without `std`
//! the crate is `no_std` and uses only what the target enables at compile time, for example AES-NI
//! with `-C target-feature=+aes`, or the vector code with `-C target-cpu=x86-64-v3` (AVX2) and up.
//! The instruction audit (see Side channels) builds with `std`, so it has not seen what the
//! compiler makes of such a build.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;

/// Whether the processor has the x86 feature `$f`: detected at run time with the feature `std`
/// (the standard library caches the detection), otherwise only if the target enables it at
/// compile time.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
macro_rules! has_x86_feature {
    ($f:tt) => {{
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!($f)
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = $f)
        }
    }};
}

/// Whether the processor has the AArch64 feature `$f`, as `has_x86_feature!` for x86-64.
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
macro_rules! has_aarch64_feature {
    ($f:tt) => {{
        #[cfg(feature = "std")]
        {
            std::arch::is_aarch64_feature_detected!($f)
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = $f)
        }
    }};
}

use rand_core::CryptoRng;
use side_channel_toolkit::{ctgrind, wipe};
#[cfg(feature = "constant-time")]
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;

mod barrier;
mod emi;
mod field;
mod keccak;
mod layout;
mod pack;
mod params;
mod prg;
/// The probes of the repository's `tools/sites` for side-channel-toolkit's `ct-asmcheck` on the
/// targets without an instruction audit, built only with `--cfg quadric_qruov_probes`.
#[cfg(all(
    quadric_qruov_probes,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
#[doc(hidden)]
pub mod probes;
mod qr;
mod sample;
mod secret_bytes;
mod simd;
mod solve;
#[cfg(feature = "signature")]
mod traits;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod vnni;

pub use crate::params::{Params, Prg};
pub use crate::secret_bytes::SecretBytes;
/// `rand_core` 0.10, whose [`CryptoRng`] key generation and signing take, re-exported so that
/// callers can name its traits and wrappers without depending on it.
pub use rand_core;
/// The `signature` crate 3.0, whose traits the keys and signatures implement with the feature
/// `signature` (`RandomizedSigner`, `Verifier`, `Keypair`, `SignatureEncoding`), re-exported so
/// that callers can name them without depending on it.
#[cfg(feature = "signature")]
pub use signature;

use crate::field::Field;
use crate::params::{SEED_PK_BYTES, SEED_SK_BYTES};
use crate::solve::Echelon;

/// The errors of this crate. More may come in a minor version, so a `match` needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An encoding or a random input of the wrong length.
    InvalidLength {
        /// The length the instance requires.
        expected: usize,
        /// The length received.
        actual: usize,
    },
    /// The rank of the linear system is below m − ∆ for these vinegar variables (Algorithm 2,
    /// line 11): signing again with fresh randomness succeeds.
    SigningFailed,
    /// An expanded key with a coefficient of at least q, or a public key to expand whose P3 holds
    /// the value q or a set padding bit (such a key verifies no signature).
    InvalidEncoding,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "input of {actual} bytes, expected {expected}")
            }
            Self::SigningFailed => write!(f, "the linear system of signing has too low a rank"),
            Self::InvalidEncoding => write!(f, "a coefficient of a key out of the range of F_q"),
        }
    }
}

impl core::error::Error for Error {}

/// The code that computes the products of F_q on this processor ([`Backend::selected`]): the dot
/// products of bytes that key generation, signing and verification come down to, and their tiles
/// (the transform of key generation, the products by S' and by the vinegar variables, the echelon
/// form of signing, the evaluation of verification). Every backend gives the same outputs, and each
/// runs on secrets without a branch or a memory address that depends on them (see the side
/// channels above, which say what each takes on secrets with and without the feature
/// `constant-time`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Backend {
    /// NEON on AArch64 with the dot-product instructions of Armv8.2 (`UDOT`, four products of
    /// bytes summed into each 32-bit lane), on little-endian targets where the processor has them.
    NeonDot,
    /// NEON on AArch64 without `UDOT` (`UMULL` and `UADALP`), and on every AArch64 processor with
    /// `--cfg quadric_qruov_backend="portable"`.
    Neon,
    /// AVX-512 F, BW and VL with AVX2 on x86-64 processors that have them: the hot loops compiled
    /// once more with those features, 64 bytes a step on 512-bit registers (`VPMADDUBSW` and
    /// `VPMADDWD`, the last bytes by masked loads). Where the processor has AVX-512 VNNI too,
    /// `VPDPBUSD` takes the dot products of verification, whose bytes are public, in every build,
    /// and the products on secrets of key generation and signing only in the builds without the
    /// feature `constant-time`: it is not on Intel's list of data-operand-independent-timing
    /// instructions. Where it has AVX-512 VBMI2, `VPCOMPRESSB` and `VPEXPANDB` serve the rejection
    /// sampling of the public matrices and of verification's hash, public values only.
    Avx512,
    /// AVX2 on x86-64 processors that have it (`VPMADDUBSW` and `VPMADDWD` on 256-bit registers),
    /// and on those with AVX-512 too when built with `--cfg quadric_qruov_backend="avx2"`.
    Avx2,
    /// SSE2 on x86-64 processors without AVX2, on 32-bit x86 targets that have it (`i686`), and on
    /// x86-64 processors with AVX2 when built with `--cfg quadric_qruov_backend="sse2"`: the dot
    /// products by `PMADDWD`, and the sums and folds of the transform of key generation on 128-bit
    /// registers.
    Sse2,
    /// The portable products, left to the compiler's vectorizer: on targets other than AArch64 with
    /// NEON and x86 with SSE2, and on x86 with `--cfg quadric_qruov_backend="portable"`.
    Portable,
}

impl Backend {
    /// The backend of this build on this processor: on AArch64 NEON, with `UDOT` where the
    /// processor has it (on little-endian targets, detected at run time with the feature `std`,
    /// otherwise only if the target enables it), on x86-64 AVX-512 (F, BW and VL) with AVX2, or
    /// else AVX2, where the processor has them (detected likewise), or else SSE2, which 32-bit x86
    /// targets such as `i686` have too, and the portable products elsewhere.
    /// `--cfg quadric_qruov_backend="portable"` forces the portable products on x86 and the NEON
    /// products without `UDOT` on AArch64, `"sse2"` keeps x86-64 from AVX2 and above, and `"avx2"`
    /// from AVX-512.
    #[must_use]
    pub fn selected() -> Self {
        match simd::Simd::detect() {
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            simd::Simd::NeonDot(_) => Self::NeonDot,
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            simd::Simd::Neon => Self::Neon,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            simd::Simd::Avx2(token) => {
                if token.avx512().is_some() {
                    Self::Avx512
                } else {
                    Self::Avx2
                }
            }
            #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
            simd::Simd::Portable => {
                // the products of `Simd::Portable` are SSE2 code on these targets
                // (`simd::portable_dot`, `emi::sse2`)
                if cfg!(all(
                    any(target_arch = "x86_64", target_arch = "x86"),
                    target_feature = "sse2",
                    not(quadric_qruov_backend = "portable")
                )) {
                    Self::Sse2
                } else {
                    Self::Portable
                }
            }
        }
    }

    /// The name of the backend: `"neon-dot"`, `"neon"`, `"avx512"`, `"avx2"`, `"sse2"` or
    /// `"portable"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NeonDot => "neon-dot",
            Self::Neon => "neon",
            Self::Avx512 => "avx512",
            Self::Avx2 => "avx2",
            Self::Sse2 => "sse2",
            Self::Portable => "portable",
        }
    }
}

impl core::fmt::Display for Backend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

fn check_length(bytes: &[u8], expected: usize) -> Result<(), Error> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            expected,
            actual: bytes.len(),
        })
    }
}

/// A public key `seed_pk ‖ P3`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    params: Params,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Decodes a public key. Every byte string of the right length decodes, and verification
    /// refuses every signature under a key whose P3 holds the value q or a set padding bit.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.pk_bytes())?;
        Ok(Self {
            params: *params,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoding `seed_pk ‖ P3`.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }

    fn seed_pk(&self) -> [u8; SEED_PK_BYTES] {
        self.bytes[..SEED_PK_BYTES].try_into().expect("16 bytes")
    }

    /// Verifies a signature of `msg` (`Verify`, Algorithm 3): a signature of this key's instance,
    /// s canonical and encoded without the value q, and `P(s)` equal to the hash of the message
    /// and the salt.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        sig.params.same(&self.params) && self.verify_encoding(msg, &sig.bytes)
    }

    /// [`PublicKey::verify`] of the encoding `ρ ‖ s` of a signature, read as one of this key's
    /// instance.
    fn verify_encoding(&self, msg: &[u8], bytes: &[u8]) -> bool {
        let params = &self.params;
        let Some((salt, s)) = decode_signature(params, bytes) else {
            return false;
        };
        let Some(p3) = self.p3() else {
            return false;
        };
        let seed_pk = self.seed_pk();
        let mu = message_representative(&seed_pk, msg);
        let t = salted_hash(params, &mu, salt, public_sampler);
        qr::evaluate(params, &seed_pk, &p3, &s) == t[..]
    }

    /// The coefficients of P3, if it holds neither the value q nor a set padding bit.
    fn p3(&self) -> Option<Vec<u8>> {
        let params = &self.params;
        let count = params.m() * params.p3_eq_coeffs();
        let bytes = &self.bytes[SEED_PK_BYTES..];
        pack::unpack_checked(bytes, count, params.q_bits(), params.q() as u8)
    }

    /// The expanded form of this key (Appendix C of the specification): P1 and P2 of every
    /// equation expanded from `seed_pk` once, and P3 unpacked, with which verification skips both.
    ///
    /// # Errors
    /// [`Error::InvalidEncoding`] if P3 holds the value q or a set padding bit: such a key
    /// verifies no signature.
    pub fn expand(&self) -> Result<ExpandedPublicKey, Error> {
        let params = &self.params;
        let p3 = self.p3().ok_or(Error::InvalidEncoding)?;
        let mut bytes = Vec::with_capacity(params.expanded_pk_bytes());
        bytes.extend_from_slice(&self.bytes[..SEED_PK_BYTES]);
        bytes.extend_from_slice(&p3);
        let mut expander = qr::Expander::new(params, &self.seed_pk(), simd::Simd::detect());
        for eq in 0..params.m() {
            bytes.extend_from_slice(expander.p1_coeffs(eq));
        }
        for eq in 0..params.m() {
            bytes.extend_from_slice(expander.p2_coeffs(eq));
        }
        Ok(ExpandedPublicKey {
            params: *params,
            bytes,
        })
    }
}

/// The salt and s of the encoding `ρ ‖ s` of a signature of the instance `params`, if s is
/// encoded without the value q and canonical.
fn decode_signature<'a>(params: &Params, bytes: &'a [u8]) -> Option<(&'a [u8], Vec<u8>)> {
    if bytes.len() != params.signature_bytes() {
        return None;
    }
    let q = params.q() as u8;
    let (salt, packed) = bytes.split_at(params.salt_bytes());
    let s = pack::unpack_checked(packed, params.v() + params.m(), params.q_bits(), q)?;
    is_canonical(&s, q).then_some((salt, s))
}

/// An expanded public key (Appendix C of the specification): `seed_pk`, then the upper
/// triangles of P3, the upper triangles of P1 and P2 of every equation, a byte a coefficient,
/// for verification without expanding P1 and P2 or unpacking P3, at the cost of the size
/// ([`Params::expanded_pk_bytes`], from 402,586 bytes for `qruov1q127l3v156m54*`). The
/// specification gives the components and the sizes but no order of the bytes: this one is the
/// crate's, the order of the components in Appendix C and of the coefficients in the expansion.
#[derive(Clone, PartialEq, Eq)]
pub struct ExpandedPublicKey {
    params: Params,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for ExpandedPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandedPublicKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl ExpandedPublicKey {
    /// Decodes an expanded public key: the length, and every coefficient below q. P1 and P2 are
    /// not checked against `seed_pk` (that would cost the expansion this form saves): decode
    /// keys of a source you trust, or compare with the [`PublicKey::expand`] of the key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`], [`Error::InvalidEncoding`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.expanded_pk_bytes())?;
        let q = params.q() as u8;
        if bytes[SEED_PK_BYTES..].iter().any(|&x| x >= q) {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self {
            params: *params,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The encoding, borrowed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The public key `seed_pk ‖ P3` of this expanded key.
    pub fn public_key(&self) -> PublicKey {
        let params = &self.params;
        let p3 = &self.bytes[SEED_PK_BYTES..][..params.m() * params.p3_eq_coeffs()];
        let mut bytes = self.bytes[..SEED_PK_BYTES].to_vec();
        pack::pack(p3, params.q_bits(), &mut bytes);
        PublicKey {
            params: *params,
            bytes,
        }
    }

    /// Verifies a signature of `msg` as [`PublicKey::verify`] does, with the stored matrices.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        sig.params.same(&self.params) && self.verify_encoding(msg, &sig.bytes)
    }

    /// [`ExpandedPublicKey::verify`] of the encoding `ρ ‖ s` of a signature.
    fn verify_encoding(&self, msg: &[u8], bytes: &[u8]) -> bool {
        let params = &self.params;
        let Some((salt, s)) = decode_signature(params, bytes) else {
            return false;
        };
        let (n1, n2) = (params.n1(), params.n2());
        let m = params.m();
        let (seed_pk, rest) = self.bytes.split_at(SEED_PK_BYTES);
        let (p3, rest) = rest.split_at(m * params.p3_eq_coeffs());
        let (p1, p2) = rest.split_at(m * n1);
        let seed_pk: [u8; SEED_PK_BYTES] = seed_pk.try_into().expect("16 bytes");
        let mu = message_representative(&seed_pk, msg);
        let t = salted_hash(params, &mu, salt, public_sampler);
        let mut stored = qr::Stored { p1, p2, n1, n2 };
        qr::evaluate_with(params, &mut stored, p3, &s) == t[..]
    }
}

/// A signature `ρ ‖ s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    params: Params,
    bytes: Vec<u8>,
}

impl Signature {
    /// Decodes a signature. Every byte string of the right length decodes, and verification checks
    /// the rest.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.signature_bytes())?;
        Ok(Self {
            params: *params,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }
}

/// Whether s is the smaller of s and −s in lexicographic order: its first nonzero element is at
/// most (q − 1)/2. On public values.
fn is_canonical(s: &[u8], q: u8) -> bool {
    s.iter()
        .find(|&&x| x != 0)
        .is_none_or(|&x| x <= (q - 1) / 2)
}

/// s or −s, the smaller in lexicographic order, without a branch on s: the masks pass through
/// optimization barriers, so that the compiler cannot turn the selections into branches.
fn canonicalize(field: &Field, s: &mut [u8]) {
    let half = (field.q() - 1) / 2;
    let mut found = 0u32;
    let mut first = 0u32;
    for &x in s.iter() {
        let x = core::hint::black_box(u32::from(x));
        let nz = core::hint::black_box(0u32.wrapping_sub(x.wrapping_neg() >> 31));
        first |= x & nz & !found;
        found = core::hint::black_box(found | nz);
    }
    // all ones if the first nonzero element exceeds (q − 1)/2
    let negate = core::hint::black_box(0u32.wrapping_sub(half.wrapping_sub(first) >> 31) as u8);
    let negate: [u8; 16] = field::splat(negate);
    for chunk in s.chunks_mut(16) {
        for (x, &n) in chunk.iter_mut().zip(&negate) {
            let neg = field.neg(*x);
            *x = (neg & n) | (*x & !n);
        }
    }
}

/// `µ = SHAKE256(seed_pk ‖ M)`, 64 bytes.
fn message_representative(seed_pk: &[u8; SEED_PK_BYTES], msg: &[u8]) -> [u8; 64] {
    let mut mu = [0u8; 64];
    prg::shake256(&[&seed_pk[..], msg], &mut mu);
    mu
}

/// `Hash(µ, ρ)` (Algorithm 9): m elements from τ_m bytes of `SHAKE256(µ ‖ ρ)`, with the sampler
/// given ([`public_sampler`] in verification, `sample::secret` in signing).
fn salted_hash(
    params: &Params,
    mu: &[u8; 64],
    salt: &[u8],
    sampler: impl FnOnce(&mut [u8], usize, u8),
) -> wipe::SecretVec<u8> {
    let mut t = wipe::SecretVec::from_vec(vec![0u8; params.tau_m()]);
    prg::shake256(&[&mu[..], salt], &mut t);
    sampler(&mut t, params.m(), params.q() as u8);
    t.truncate(params.m());
    t
}

/// The sampler of public bytes with its code for this processor, for [`salted_hash`] in
/// verification.
fn public_sampler(buf: &mut [u8], n: usize, q: u8) {
    sample::public(buf, n, q, sample::PublicCode::of(simd::Simd::detect()));
}

/// `m` elements from τ bytes of `SHAKE256(seed)` (the package's expansion of a random seed of
/// signing), sampled in constant time.
fn secret_elements(params: &Params, seed: &[u8], tau: usize, count: usize) -> wipe::SecretVec<u8> {
    let mut out = wipe::SecretVec::from_vec(vec![0u8; tau]);
    prg::shake256(&[seed], &mut out);
    sample::secret(&mut out, count, params.q() as u8);
    out.truncate(count);
    out
}

/// `Expand_sk` (Algorithm 4): the public seed `PRG_sk(seed_sk, 2)`, declassified, and S' (V × M,
/// n2 coefficients) from `PRG_sk(seed_sk, 1)`.
fn expand_sk(params: &Params, seed_sk: &[u8]) -> ([u8; SEED_PK_BYTES], wipe::SecretVec<u8>) {
    let mut seed_pk = [0u8; SEED_PK_BYTES];
    prg::shake256(&[seed_sk, &[0u8, 1][..]], &mut seed_pk);
    // the public seed goes into the public key (`ctgrind`)
    ctgrind::public(&mut seed_pk[..]);
    let mut s = wipe::SecretVec::from_vec(vec![0u8; params.tau_n2()]);
    prg::shake256(&[seed_sk, &[0u8, 0][..]], &mut s);
    sample::secret(&mut s, params.n2(), params.q() as u8);
    s.truncate(params.n2());
    (seed_pk, s)
}

/// A secret key, the seed `seed_sk`, wiped on drop ([`wipe`]).
#[derive(Clone)]
pub struct SecretKey {
    params: Params,
    seed: Vec<u8>,
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        wipe::wipe_vec(&mut self.seed);
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        if wipe::ENABLED {
            self.zeroize();
        }
    }
}

#[cfg(feature = "zeroize")]
impl ZeroizeOnDrop for SecretKey {}

impl PartialEq for SecretKey {
    /// Compares the instances, then the seeds without an early exit with the feature
    /// `constant-time`.
    fn eq(&self, other: &Self) -> bool {
        if !self.params.same(&other.params) {
            return false;
        }
        #[cfg(feature = "constant-time")]
        {
            bool::from(self.seed.ct_eq(&other.seed))
        }
        #[cfg(not(feature = "constant-time"))]
        {
            self.seed == other.seed
        }
    }
}

impl Eq for SecretKey {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// Decodes a secret key, the 32-byte seed. Every byte string of that length is a key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.sk_bytes())?;
        Ok(Self {
            params: *params,
            seed: bytes.to_vec(),
        })
    }

    /// The encoding, the seed, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        SecretBytes::new(self.seed.clone())
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Signs `msg` (`Sign`, Algorithm 2): three requests to `rng` of 32 bytes each, `seed_y` (the
    /// vinegar variables), `seed_r` (the salts) and `seed_sol` (the free variables of the
    /// solution), in the package's order.
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if the rank of the system is below m − ∆ (see the crate docs).
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let mut seeds = wipe::SecretVec::from_vec(vec![0u8; 3 * SEED_SK_BYTES]);
        for seed in seeds.as_chunks_mut::<SEED_SK_BYTES>().0 {
            rng.fill_bytes(seed);
        }
        let (seed_y, rest) = seeds.split_at(SEED_SK_BYTES);
        let (seed_r, seed_sol) = rest.split_at(SEED_SK_BYTES);
        self.sign_with_randomness(msg, seed_y, seed_r, seed_sol)
    }

    /// Signs `msg` with the given seeds of 32 bytes: deterministic, for tests and known answers.
    /// A set of seeds must never sign twice.
    ///
    /// # Errors
    /// [`Error::InvalidLength`], [`Error::SigningFailed`].
    pub fn sign_with_randomness(
        &self,
        msg: &[u8],
        seed_y: &[u8],
        seed_r: &[u8],
        seed_sol: &[u8],
    ) -> Result<Signature, Error> {
        check_length(seed_y, SEED_SK_BYTES)?;
        check_length(seed_r, SEED_SK_BYTES)?;
        check_length(seed_sol, SEED_SK_BYTES)?;
        let sig = self.sign_inner(msg, seed_y, seed_r, seed_sol);
        wipe::wipe_stack_after::<STACK_WIPE>();
        sig
    }

    #[inline(never)]
    fn sign_inner(
        &self,
        msg: &[u8],
        seed_y: &[u8],
        seed_r: &[u8],
        seed_sol: &[u8],
    ) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let params = &self.params;
        let field = Field::new(params);
        let (seed_pk, s) = expand_sk(params, &self.seed);
        let seeds = [seed_y, seed_r, seed_sol];
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let simd::Simd::Avx2(token) = field.simd()
            && params.ell() == 3
        {
            return sign_with(params, &seed_pk, &s, msg, seeds, |y, l, u| {
                vnni::sign_system(token, params, &seed_pk, &s, y, l, u);
            });
        }
        let zs = qr::column_phis(&field, params, &s);
        sign_with(params, &seed_pk, &s, msg, seeds, |y, l, u| {
            qr::sign_system(params, &seed_pk, &zs, y, l, u);
        })
    }

    /// The expanded form of this key (Appendix C of the specification): S', and P1 and
    /// `F2 = −P1·S' + P2` of every equation, computed once, with which signing skips the
    /// expansion of the matrices and the products by P1.
    pub fn expand(&self) -> ExpandedSecretKey {
        let pair = self.expand_inner();
        wipe::wipe_stack_after::<STACK_WIPE>();
        pair
    }

    #[inline(never)]
    fn expand_inner(&self) -> ExpandedSecretKey {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let params = &self.params;
        let (seed_pk, s) = expand_sk(params, &self.seed);
        let (p1, f2t) = emi::expanded_matrices(params, &seed_pk, &s);
        let mut bytes = Vec::with_capacity(params.expanded_sk_bytes());
        bytes.extend_from_slice(&self.seed);
        bytes.extend_from_slice(&seed_pk);
        bytes.extend_from_slice(&s);
        bytes.extend_from_slice(&p1);
        bytes.extend_from_slice(&f2t);
        ExpandedSecretKey {
            params: *params,
            bytes,
        }
    }
}

/// Signs `msg` (Algorithm 2) with S' (`s`), the seed `seed_pk` and the seeds of the randomness
/// (`seed_y`, `seed_r`, `seed_sol`), the linear system of the vinegar variables given by `system`
/// (`L`, m × m, and u): the vinegar variables, the system, the salts and the solution, the
/// signature.
fn sign_with(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    s: &[u8],
    msg: &[u8],
    seeds: [&[u8]; 3],
    system: impl FnOnce(&[u8], &mut [u8], &mut [u8]),
) -> Result<Signature, Error> {
    let [seed_y, seed_r, seed_sol] = seeds;
    let field = Field::new(params);
    let m = params.m();
    let y = secret_elements(params, seed_y, params.tau_v(), params.v());
    let mut l = wipe::SecretVec::from_vec(vec![0u8; m * m]);
    let mut u = wipe::SecretVec::from_vec(vec![0u8; m]);
    system(&y, &mut l, &mut u);
    let mu = message_representative(seed_pk, msg);
    // the salts, consecutive pieces of SHAKE256(seed_r): when L has full rank (the rank is
    // public, Appendix A) the first one gives a consistent system, solved at once
    let mut salts = prg::shake256_reader(seed_r);
    let mut salt = vec![0u8; params.salt_bytes()];
    salts.read(&mut salt);
    let t = salted_hash(params, &mu, &salt, sample::secret);
    let difference = |t: &[u8]| -> wipe::SecretVec<u8> {
        wipe::SecretVec::from_vec(
            t.iter()
                .zip(u.iter())
                .map(|(&a, &c)| field.sub(a, c))
                .collect(),
        )
    };
    let mut sig_s = wipe::SecretVec::from_vec(vec![0u8; params.v() + m]);
    let (vinegar, oil) = sig_s.split_at_mut(params.v());
    match solve::solve_full_rank(field, &l, &difference(&t), m, params.delta()) {
        Some(x) => oil.copy_from_slice(&x),
        None => {
            // the rank is below m: the kernel of L, and the salts from the first again until
            // the system is consistent, the free variables from `seed_sol`
            let echelon = Echelon::new(field, &l, m, params.delta()).ok_or(Error::SigningFailed)?;
            let ku = echelon.kernel_products(&u);
            let free = secret_elements(params, seed_sol, params.tau_m(), m);
            let mut salts = prg::shake256_reader(seed_r);
            let mut tries = 0u32;
            let t = loop {
                salts.read(&mut salt);
                let t = salted_hash(params, &mu, &salt, sample::secret);
                if echelon.is_consistent(&t, &ku) {
                    break t;
                }
                // each salt succeeds with probability at least q^−∆
                tries += 1;
                if tries == 1 << 24 {
                    return Err(Error::SigningFailed);
                }
            };
            echelon.solve(&difference(&t), &free, oil);
        }
    }
    qr::vinegar_part(params, s, &y, oil, vinegar);
    canonicalize(&field, &mut sig_s);
    // the salt and s are the signature (`ctgrind`)
    ctgrind::public(&mut salt[..]);
    ctgrind::public(&mut sig_s[..]);
    let mut bytes = salt;
    pack::pack(&sig_s, params.q_bits(), &mut bytes);
    Ok(Signature {
        params: *params,
        bytes,
    })
}

/// An expanded secret key (Appendix C of the specification): `seed_sk`, `seed_pk`, S', then the
/// upper triangles of P1 and the matrices `F2 = −P1·S' + P2` of every equation, a byte a
/// coefficient, wiped on drop ([`wipe`]). Signing with it skips the expansion of S', P1 and P2
/// and the products by P1, at the cost of the size ([`Params::expanded_sk_bytes`], from 377,724
/// bytes for `qruov1q127l3v156m54*`), and gives the signatures of the [`SecretKey`] with the same
/// randomness. The specification gives no order of the bytes: this one is the crate's, the order
/// of the components in Appendix C, F2 column by column (its transpose row by row, as signing
/// takes it).
#[derive(Clone)]
pub struct ExpandedSecretKey {
    params: Params,
    bytes: Vec<u8>,
}

impl Zeroize for ExpandedSecretKey {
    fn zeroize(&mut self) {
        wipe::wipe_vec(&mut self.bytes);
    }
}

impl Drop for ExpandedSecretKey {
    fn drop(&mut self) {
        if wipe::ENABLED {
            self.zeroize();
        }
    }
}

#[cfg(feature = "zeroize")]
impl ZeroizeOnDrop for ExpandedSecretKey {}

impl PartialEq for ExpandedSecretKey {
    /// Compares the instances, then the encodings without an early exit with the feature
    /// `constant-time`.
    fn eq(&self, other: &Self) -> bool {
        if !self.params.same(&other.params) {
            return false;
        }
        #[cfg(feature = "constant-time")]
        {
            bool::from(self.bytes.ct_eq(&other.bytes))
        }
        #[cfg(not(feature = "constant-time"))]
        {
            self.bytes == other.bytes
        }
    }
}

impl Eq for ExpandedSecretKey {}

impl core::fmt::Debug for ExpandedSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandedSecretKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl ExpandedSecretKey {
    /// Decodes an expanded secret key: the length, and every coefficient below q (checked
    /// without an early exit). S', P1 and F2 are not checked against the seeds (that would cost
    /// the expansion this form saves): decode keys of a source you trust, or compare with the
    /// [`SecretKey::expand`] of the key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`], [`Error::InvalidEncoding`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.expanded_sk_bytes())?;
        let q = params.q() as u8;
        let mut large = 0u8;
        // scalar where AVX's floating-point logic would take the bytes 32 at a time
        // (`barrier::KEEP_SCALAR`)
        for &x in &bytes[SEED_SK_BYTES + SEED_PK_BYTES..] {
            large |= u8::from(barrier::keep_scalar_u8(x) >= q);
        }
        if large != 0 {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self {
            params: *params,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoding, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        SecretBytes::new(self.bytes.clone())
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The secret key, the seed `seed_sk`.
    pub fn secret_key(&self) -> SecretKey {
        SecretKey {
            params: self.params,
            seed: self.bytes[..SEED_SK_BYTES].to_vec(),
        }
    }

    /// Signs `msg` as [`SecretKey::sign`] does (the same three requests to `rng`), with the
    /// stored matrices.
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if the rank of the system is below m − ∆ (see the crate docs).
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let mut seeds = wipe::SecretVec::from_vec(vec![0u8; 3 * SEED_SK_BYTES]);
        for seed in seeds.as_chunks_mut::<SEED_SK_BYTES>().0 {
            rng.fill_bytes(seed);
        }
        let (seed_y, rest) = seeds.split_at(SEED_SK_BYTES);
        let (seed_r, seed_sol) = rest.split_at(SEED_SK_BYTES);
        self.sign_with_randomness(msg, seed_y, seed_r, seed_sol)
    }

    /// Signs `msg` with the given seeds of 32 bytes as [`SecretKey::sign_with_randomness`]
    /// does: the same signature. A set of seeds must never sign twice.
    ///
    /// # Errors
    /// [`Error::InvalidLength`], [`Error::SigningFailed`].
    pub fn sign_with_randomness(
        &self,
        msg: &[u8],
        seed_y: &[u8],
        seed_r: &[u8],
        seed_sol: &[u8],
    ) -> Result<Signature, Error> {
        check_length(seed_y, SEED_SK_BYTES)?;
        check_length(seed_r, SEED_SK_BYTES)?;
        check_length(seed_sol, SEED_SK_BYTES)?;
        let sig = self.sign_inner(msg, [seed_y, seed_r, seed_sol]);
        wipe::wipe_stack_after::<STACK_WIPE>();
        sig
    }

    #[inline(never)]
    fn sign_inner(&self, msg: &[u8], seeds: [&[u8]; 3]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let params = &self.params;
        let (n1, n2) = (params.n1(), params.n2());
        let m = params.m();
        let rest = &self.bytes[SEED_SK_BYTES..];
        let (seed_pk, rest) = rest.split_at(SEED_PK_BYTES);
        let (s, rest) = rest.split_at(n2);
        let (p1, f2t) = rest.split_at(m * n1);
        let mut seed_pk: [u8; SEED_PK_BYTES] = seed_pk.try_into().expect("16 bytes");
        // the public seed goes into the hash of the message (`ctgrind`)
        ctgrind::public(&mut seed_pk[..]);
        sign_with(params, &seed_pk, s, msg, seeds, |y, l, u| {
            qr::sign_system_expanded(params, p1, &f2t[..m * n2], y, l, u);
        })
    }
}

/// A key pair.
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// The secret key.
    pub secret: SecretKey,
    /// The public key.
    pub public: PublicKey,
}

/// Generates a key pair (`KeyGen`, Algorithm 1): one request to `rng`, the 32-byte `seed_sk`.
pub fn keygen<R: CryptoRng + ?Sized>(params: &Params, rng: &mut R) -> KeyPair {
    let mut seed = wipe::SecretVec::from_vec(vec![0u8; SEED_SK_BYTES]);
    rng.fill_bytes(&mut seed);
    keygen_from_randomness(params, &seed).expect("the length of the seed")
}

/// Key generation from the secret seed `seed_sk` of 32 bytes, which is the secret key.
///
/// # Errors
/// [`Error::InvalidLength`].
pub fn keygen_from_randomness(params: &Params, seed_sk: &[u8]) -> Result<KeyPair, Error> {
    check_length(seed_sk, SEED_SK_BYTES)?;
    let pair = keygen_inner(params, seed_sk);
    wipe::wipe_stack_after::<STACK_WIPE>();
    Ok(pair)
}

/// The bytes of stack that key generation and signing overwrite below their frames once they
/// return, with the feature `zeroize` ([`wipe::wipe_stack`]): 2.4 times the deepest that
/// side-channel-toolkit's `stack_depth` measures (the test `stack_wipe_covers_the_frames`, which
/// fails within 8 KiB of it): for 0.1.7, 13,504 bytes for key generation of
/// qruov1q127l10v540m60aes on x86-64 with AVX2 (an AMD EPYC Milan, 13,488 with AVX-512 on an AMD
/// EPYC 9B14, the transform's table of weights taking 8.8 KB) and 4,688 for signing of
/// qruov1q127l10v540m60shake on AArch64 (an Apple M4).
const STACK_WIPE: usize = 32 * 1024;

#[inline(never)]
fn keygen_inner(params: &Params, seed_sk: &[u8]) -> KeyPair {
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let (seed_pk, s) = expand_sk(params, seed_sk);
    let mut p3 = emi::public_p3(params, &seed_pk, &s);
    // P3 is the public key (`ctgrind`)
    ctgrind::public(&mut p3[..]);
    let mut bytes = Vec::with_capacity(params.pk_bytes());
    bytes.extend_from_slice(&seed_pk);
    pack::pack(&p3, params.q_bits(), &mut bytes);
    KeyPair {
        secret: SecretKey {
            params: *params,
            seed: seed_sk.to_vec(),
        },
        public: PublicKey {
            params: *params,
            bytes,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How deep key generation, signing, the expansion of a secret key and signing with it write
    /// the stack, for every instance, measured by side-channel-toolkit's `stack_depth`, against
    /// [`STACK_WIPE`]: below it by a margin, so that the wipe after them covers their frames and a
    /// change that deepens them fails here. A measurement (the paint is read by inline assembly,
    /// which nothing in Rust's semantics covers), so in a release build only, and without the
    /// feature `zeroize`, whose wipe would write [`STACK_WIPE`] bytes itself:
    /// `cargo test --release --no-default-features --features std -p quadric-qruov --lib stack`
    /// (`std` for the detection of AVX2 and the AES instructions).
    #[test]
    #[cfg_attr(
        any(debug_assertions, feature = "zeroize"),
        ignore = "a release build without the feature zeroize measures the stack"
    )]
    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x"
    ))]
    fn stack_wipe_covers_the_frames() {
        use core::hint::black_box;
        // the frames above the wipe's caller, which the measurement counts as well, and room for
        // a change to grow before this fails
        const MARGIN: usize = 8 * 1024;
        let msg = [0x42u8; 32];
        let (sy, sr, ss) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let seed = [7u8; SEED_SK_BYTES];
        // the deepest of each operation over the instances, and which instance
        let mut deepest = [(0, ""); 4];
        let mut names = [""; 4];
        for params in Params::ALL {
            let pair = keygen_from_randomness(params, &seed).expect("a seed of the right length");
            let expanded = pair.secret.expand();
            let depths = [
                (
                    "key generation",
                    wipe::stack_depth::<65536>(|| {
                        let _ = black_box(keygen_from_randomness(black_box(params), &seed));
                    }),
                ),
                (
                    "signing",
                    wipe::stack_depth::<65536>(|| {
                        let _ = black_box(pair.secret.sign_with_randomness(
                            black_box(&msg),
                            &sy,
                            &sr,
                            &ss,
                        ));
                    }),
                ),
                (
                    "expansion",
                    wipe::stack_depth::<65536>(|| {
                        black_box(pair.secret.expand());
                    }),
                ),
                (
                    "signing with the expanded key",
                    wipe::stack_depth::<65536>(|| {
                        let _ = black_box(expanded.sign_with_randomness(
                            black_box(&msg),
                            &sy,
                            &sr,
                            &ss,
                        ));
                    }),
                ),
            ];
            for (k, (op, depth)) in depths.into_iter().enumerate() {
                assert!(
                    depth + MARGIN < STACK_WIPE,
                    "{} {op}: {depth} bytes of stack, the wipe {STACK_WIPE}",
                    params.name()
                );
                names[k] = op;
                if depth > deepest[k].0 {
                    deepest[k] = (depth, params.name());
                }
            }
        }
        for (op, (depth, name)) in names.iter().zip(deepest) {
            std::eprintln!("deepest stack of {op}: {depth} bytes ({name})");
        }
        std::eprintln!("(wipe {STACK_WIPE}, margin {MARGIN})");
    }

    /// The report names the backend that the dispatch takes, recomputed here from the processor's
    /// features and the build's cfg: on AArch64 NEON, with `UDOT` where the processor has it on a
    /// little-endian target and not with `--cfg quadric_qruov_backend="portable"`, on x86-64
    /// AVX-512 (F, BW and VL) with AVX2, or else AVX2, where the processor has them and neither
    /// `"portable"` nor `"sse2"` holds them back (`"avx2"` holds back AVX-512), or else SSE2 on x86
    /// and x86-64 where the target has it but with `"portable"`, and the portable products
    /// otherwise.
    #[test]
    fn backend_report_follows_the_dispatch() {
        let selected = Backend::selected();
        let portable = cfg!(quadric_qruov_backend = "portable");
        let expected = if cfg!(all(target_arch = "aarch64", target_feature = "neon")) {
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            let dot = has_aarch64_feature!("dotprod");
            #[cfg(not(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )))]
            let dot = false;
            if dot && !portable {
                Backend::NeonDot
            } else {
                Backend::Neon
            }
        } else {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let (avx512, avx2) = {
                let allowed = !portable && !cfg!(quadric_qruov_backend = "sse2");
                let avx2 = allowed && has_x86_feature!("avx2");
                (
                    avx2 && !cfg!(quadric_qruov_backend = "avx2")
                        && has_x86_feature!("avx512f")
                        && has_x86_feature!("avx512bw")
                        && has_x86_feature!("avx512vl"),
                    avx2,
                )
            };
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let (avx512, avx2) = (false, false);
            if avx512 {
                Backend::Avx512
            } else if avx2 {
                Backend::Avx2
            } else if cfg!(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )) && !portable
            {
                Backend::Sse2
            } else {
                Backend::Portable
            }
        };
        assert_eq!(selected, expected);
        // against the standard library's detection where the build leaves the choice to the
        // processor
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if !cfg!(any(
            quadric_qruov_backend = "portable",
            quadric_qruov_backend = "sse2",
            quadric_qruov_backend = "avx2"
        )) {
            use std::arch::is_x86_feature_detected as has;
            let avx512 = has!("avx512f") && has!("avx512bw") && has!("avx512vl");
            assert_eq!(selected == Backend::Avx512, has!("avx2") && avx512);
            assert_eq!(selected == Backend::Avx2, has!("avx2") && !avx512);
            assert_eq!(selected == Backend::Sse2, !has!("avx2"));
        }
        #[cfg(all(
            feature = "std",
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if !portable {
            assert_eq!(
                selected == Backend::NeonDot,
                std::arch::is_aarch64_feature_detected!("dotprod")
            );
        }
        assert_eq!(std::format!("{selected}"), selected.name());
        assert_eq!(
            [
                Backend::NeonDot,
                Backend::Neon,
                Backend::Avx512,
                Backend::Avx2,
                Backend::Sse2,
                Backend::Portable
            ]
            .map(Backend::name),
            ["neon-dot", "neon", "avx512", "avx2", "sse2", "portable"]
        );
        std::eprintln!("backend: {selected}");
    }
}
