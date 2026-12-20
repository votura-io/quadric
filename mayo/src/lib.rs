//! The MAYO signature scheme of the NIST round-3 submission, for the parameter sets MAYO_1,
//! MAYO_2, MAYO_3 and MAYO_5, byte compatible with the reference implementation of the submission
//! package, in the compact key formats of the NIST API and the expanded ones of the
//! specification:
//!
//! | key | compact | expanded |
//! |---|---|---|
//! | secret | [`SecretKey`] (`seed_sk`, 24 B for MAYO_1) | [`ExpandedSecretKey`] (`seed_sk ‖ O ‖ P1 ‖ L`, 155,544 B) |
//! | public | [`PublicKey`] (`seed_pk ‖ P3`, 1456 B) | [`ExpandedPublicKey`] (`P1 ‖ P2 ‖ P3`, 156,640 B) |
//!
//! The known-answer tests (`tests/kat.rs`) replay the NIST AES-256 CTR DRBG and compare the keys
//! and signatures of the 100 vectors of each parameter set with the package's KAT files, which
//! the reference code, rebuilt from source, reproduces byte for byte (`tools/kat/`).
//!
//! ```
//! use quadric_mayo::{Params, keygen, rand_core::UnwrapErr};
//! use rand::rngs::SysRng;
//!
//! let mut rng = UnwrapErr(SysRng); // the operating system's generator, which panics if it fails
//! let pair = keygen(&Params::MAYO_1, &mut rng); // one 24-byte request for the seed
//! let sig = pair.secret.sign(b"message", &mut rng)?; // one 24-byte request for R
//! assert!(pair.public.verify(b"message", &sig));
//! # Ok::<(), quadric_mayo::Error>(())
//! ```
//!
//! # The scheme
//!
//! The public key is a quadratic map $`P\colon \mathbb{F}_{16}^n \to \mathbb{F}_{16}^m`$,
//! $`P(x)_e = x^\top P_e x`$, with upper triangular
//! $`P_e = \begin{pmatrix} P^{(1)}_e & P^{(2)}_e \\ 0 & P^{(3)}_e \end{pmatrix}`$, whose blocks the
//! encodings call `P1`, `P2` and `P3`. It vanishes on the secret oil space $`\{(Oy, y)\}`$,
//! $`O \in \mathbb{F}_{16}^{(n-o) \times o}`$:
//! $`P^{(3)}_e = \mathrm{Upper}(-O^\top P^{(1)}_e O - O^\top P^{(2)}_e)`$. The seed `seed_sk`
//! gives `seed_pk` and `O` by SHAKE256, `seed_pk` gives `P1` and `P2` by AES-128-CTR, and the
//! compact public key is `seed_pk ‖ P3`.
//!
//! A signature is `k` vectors $`s_i \in \mathbb{F}_{16}^n`$ and a salt. With
//! `t ‖ seed_Λ = SHAKE256(SHAKE256(msg) ‖ salt)`, where `seed_Λ` keys the AES-128-CTR expansion
//! of a matrix $`\Lambda \in \mathbb{F}_{16}^{m \times n}`$, it is valid if
//!
//! ```math
//! \sum_{i} E_{ii}\, P(s_i) + \sum_{i < j} E_{ij} \bigl(s_i^\top P s_j + s_j^\top P s_i\bigr) + \sum_i E_{i0}\, \Lambda s_i = t,
//! ```
//!
//! where $`E_{ij}`$ multiplies by the entry $`Z_{ij} = z^l`$ of the whipping schedule in
//! $`K = \mathbb{F}_{16}[z]/(f(z))`$, `f` irreducible of degree `m`, and
//! $`s^\top P s'`$ is the vector $`(s^\top P_e s')_e`$. To sign, the signer sets
//! `salt = SHAKE256(SHAKE256(msg) ‖ R ‖ seed_sk)`, `R` random or zero, and for
//! `ctr = 0, 1, …, 255` derives vinegar vectors $`v_i \in \mathbb{F}_{16}^{n-o}`$ and a randomizer
//! `r` from `SHAKE256(SHAKE256(msg) ‖ salt ‖ seed_sk ‖ ctr)`. With $`s_i = (v_i + O x_i, x_i)`$
//! the equation is linear in the $`x_i \in \mathbb{F}_{16}^o`$, as `P` vanishes on the oil space:
//! `m` equations in `k·o` unknowns. If the system has rank `m`, `r` picks one of its solutions,
//! and if not, the next counter is tried.
//!
//! Round 3 changed the algorithm in two ways, both here: the linear term
//! $`\sum_i E_{i0} \Lambda s_i`$, which ties both sides of the equation to the message and the
//! salt, and MDS whipping schedules `Z5`, `Z10`, `Z11` and `Z12` in place of the order of the
//! loops of round 2. It also changed the parameters of MAYO_1 and MAYO_2.
//!
//! Signing with a [`SecretKey`] expands the seed without `L` each time and folds `L` into the
//! products, as the reference's NIST API does. A signer of many messages expands once
//! ([`SecretKey::expand`]) and signs with the [`ExpandedSecretKey`], which holds
//! $`L_e = (P^{(1)}_e + P^{(1)\top}_e) O + P^{(2)}_e`$. Both give the same signatures, and so do
//! [`PublicKey::verify`] and [`ExpandedPublicKey::verify`], the latter without the expansion.
//!
//! # Side channels
//!
//! The arithmetic on secrets is branch-free in every build, and no memory address depends on a
//! secret. On AArch64 the products of m-vectors by scalars, `y − A r`, the echelon form and the
//! back substitution use NEON: table lookups in registers (`TBL`), the tables of a scalar built by
//! `TBL` on constant tables (`a·i = x^(log a + log i)`), so that `TBL` is the one instruction whose
//! time could depend on a secret, as in quadric-uov's NEON path. The Arm Architecture Reference
//! Manual (DDI 0487 M.d, section B1.5.6) lists `TBL`, and every vector instruction that the NEON
//! code applies to secrets, among the data-independent-time instructions that DIT covers. On x86-64
//! processors with AVX2, detected at run time, the same operations use `VPSHUFB` on the same tables
//! (built with `PSHUFB`), as quadric-uov uses `PSHUFB`: no feature of this crate asks x86-64
//! processors for data-independent timing. The AVX2 echelon form takes its masks from compares in
//! vector registers and from words of bits, as MAYO-C's, and the inverse of the pivot from `PSHUFB`
//! on a table. On x86-64 processors with GFNI and AVX-512 (F, BW and VL), detected at run time, the
//! products of m-vectors by scalars use `GF2P8AFFINEQB` instead, as MAYO-C's GFNI build does: the
//! multiplication by a scalar as a matrix of bits applied to every byte, the matrices of secret
//! scalars taken from a table in registers by `VPERMT2Q` with the scalar as the index, so that no
//! address depends on a secret. So are the linear system of signing and the vectors of a signature.
//! In the release builds that `tools/doit` audits (the x86-64 target for six target CPUs from
//! `x86-64` to `sapphirerapids`, and i686 for three, each with and without `constant-time`), as the
//! compiler that ran it built them, every instruction that takes a secret is on Intel's list of
//! instructions whose time does not depend on their data operands, but for plain moves in other
//! encodings, zeroing idioms, `DIV` and `BZHI` on lengths, and jumps and calls through registers to
//! fixed or public targets (the README's side channels). Intel describes that timing for its
//! processors from Ice Lake on with its DOIT mode enabled (`IA32_UARCH_MISC_CTL[DOITM]`, set by
//! privileged software), where the GFNI backend runs (Intel's processors with AVX-512 and GFNI),
//! and lets software assume it on earlier ones, where the AVX2 and SSE2 code also run. The list
//! says nothing of AMD's processors. Valgrind cannot check
//! the GFNI paths, as it does not run their instructions. Elsewhere (other targets, and x86-64
//! without AVX2), and for the products that the vector backends do not take, the product of a
//! vector (an m-vector, a row of the linear system, a column of `O`) by a scalar adds the vector's
//! multiples by `x`, `x²` and `x³` selected by masks of the scalar's bits, in assembly of listed
//! SSE2 instructions on x86 with SSE2 and of instructions that DIT covers on AArch64. The scalar
//! products select with masks, and the echelon form and the back substitution select their rows and
//! columns with masks. The masks pass through optimization barriers, so that the compiler cannot
//! turn a select into a branch. The source multiplies no secret as an integer, where the
//! reference's products multiply bit planes by integers and rely on multiplication taking a time
//! independent of its operands. SHAKE256 runs on a Keccak-f\[1600\] of this crate on x86 (x86-64
//! and i686) and on the `shake` crate on other targets, with no table and no branch on the data in
//! either.
//!
//! With the feature `constant-time`, key generation, the expansion of a secret key, signing and the
//! comparison of secret keys run with DIT set where the processor has it
//! ([`dit`](side_channel_toolkit::dit)). Without the feature no guard sets DIT. Secret keys compare
//! without an early exit in every build (`subtle`). Signing tries another counter exactly when a
//! linear system has rank below `m`, which reveals the number of attempts, as in the reference.
//! Verification takes only public inputs, and it indexes memory with the signature, as the
//! reference does.
//!
//! The secrets of the keys (the seed, `O` and `L`) and the temporaries of key generation,
//! expansion and signing are wiped on drop, and these operations overwrite the stack below their
//! frames when they return, with the feature `zeroize`, on by default ([`wipe`]).
//! `P1` and `P2` are not wiped: the public key determines them. The test `tests/ctgrind.rs` runs
//! key generation, the expansion of a secret key and signing under Valgrind's Memcheck with every
//! secret marked undefined ([`ctgrind`], the feature `ctgrind`), which then reports each branch
//! and each memory address that depends on a secret.
//!
//! # Backends
//!
//! [`Backend::selected`] tells which code multiplies on this processor: NEON on AArch64, GFNI on
//! x86-64 processors that have it with AVX-512 (F, BW and VL), AVX2 on other x86-64 processors that
//! have it, and the portable products elsewhere. All give the same outputs. The NEON products add
//! table lookups three at a time with `EOR3` where the processor has the SHA-3 instructions
//! (FEAT_SHA3): always where the target enables them, as Apple's do, and on other targets where the
//! feature `std` detects them at run time, as on Linux servers whose cores have them.
//! `--cfg quadric_mayo_backend="neon"` keeps two `EOR` instead. On AVX2 the expanded keys of MAYO_3
//! and MAYO_5, whose m-vectors are not whole limbs, keep `P1` (and the public key `P2`) as the
//! stream of AES-128-CTR gives them, which the products read in place, as MAYO-C does. AES-128-CTR,
//! whose inputs are all public, uses the AES instructions where the processor has them (FEAT_AES,
//! AES-NI, VAES with AVX2 for two blocks a register and with AVX-512 for four) and the `aes` crate
//! elsewhere. Building with `RUSTFLAGS='--cfg quadric_mayo_backend="portable"'` forces the portable
//! products and the `aes` crate on every target, as the `aes` crate's own
//! `--cfg aes_backend="soft"` does for it: a configuration of the final build, not a feature that a
//! dependency could turn on for everyone. `--cfg quadric_mayo_backend="aesni"` keeps AES-128-CTR on
//! AES-NI where VAES is there too, `--cfg quadric_mayo_backend="avx2"` the AVX2 code (the
//! products, and AES-128-CTR on 256-bit registers) where GFNI and AVX-512 are there too, and
//! `--cfg quadric_mayo_backend="sse2"` runs the code of x86-64 processors without AVX2 (the
//! portable products on SSE2, and AES-128-CTR on AES-NI) on any x86-64 processor.
//!
//! # The `signature` crate
//!
//! With the feature `signature`, the keys and signatures implement the traits of the `signature`
//! crate 3.0, re-exported as `quadric_mayo::signature`: `Verifier` for [`PublicKey`] and
//! [`ExpandedPublicKey`], `RandomizedSigner` and the deterministic `Signer` (the randomizer all
//! zeros, which the specification allows) for [`SecretKey`], [`ExpandedSecretKey`] and
//! [`KeyPair`], `Keypair` for [`KeyPair`], and `SignatureEncoding` for [`Signature`]. Randomized
//! signing makes the inherent `sign`'s one request to the generator, so the same generator gives
//! the same signature. The inherent `sign`, `verify` and `to_bytes` keep their names, so the trait
//! methods of those names are called through the trait, as `Signer::sign(&key, msg)`.
//!
//! # `no_std`
//!
//! The crate needs `alloc` and, with the feature `std` (on by default), the standard library, which
//! detects AVX2, AVX-512, GFNI, AES-NI, VAES, BMI1 and BMI2, the AES instructions of AArch64 and
//! DIT at run time. Without `std` the crate is `no_std` and uses only what the target enables at
//! compile time, for example with `-C target-feature=+avx2,+aes` or `-C target-cpu=native`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

use alloc::{vec, vec::Vec};

mod gf16;
mod keccak;
// the NIST DRBG of the integration tests, for the unit test of the known answers' retries
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod kat_support;
// the portable products serve the targets without a vector backend and the tests of the NEON
// backend, which takes their place on AArch64
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod gfni;
#[cfg_attr(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ),
    allow(dead_code)
)]
mod matrix;
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    not(quadric_mayo_backend = "portable")
))]
mod neon;
mod params;
mod prng;
mod secret_bytes;
// The kernels that side-channel-toolkit's `ct-asmcheck` checks on bare-metal 32-bit Arm and
// riscv64 (the repository's `tools/sites`), compiled only with `--cfg quadric_mayo_probes`.
#[cfg(quadric_mayo_probes)]
#[doc(hidden)]
pub mod probes;
mod solve;
#[cfg(feature = "signature")]
mod traits;

use side_channel_toolkit::{ctgrind, wipe};

use matrix::{mvecs, mvecs_mut};
use params::with_shape;

use keccak::Shake256;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;

use crate::params::LAMBDA_SEED_BYTES;
pub use crate::params::{MAX_ATTEMPTS, PK_SEED_BYTES, Params, SK_SEED_BYTES_MAX, triangle};
pub use crate::secret_bytes::SecretBytes;
/// `rand_core` 0.10, whose [`CryptoRng`] key generation and signing take,
/// re-exported so that callers can name its traits and wrappers without depending on it.
pub use rand_core;
/// The `signature` crate 3.0, whose traits the keys and signatures implement with the feature
/// `signature` (`Signer`, `RandomizedSigner`, `Verifier`, `Keypair`, `SignatureEncoding`),
/// re-exported so that callers can name them without depending on it.
#[cfg(feature = "signature")]
pub use signature;

/// The errors of this crate. More may come in a minor version, so a `match` needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An encoding, a seed or a randomizer of the wrong length.
    InvalidLength {
        /// The length the parameter set requires.
        expected: usize,
        /// The length received.
        actual: usize,
    },
    /// All [`MAX_ATTEMPTS`] counters gave a linear system of rank below `m` (the reference
    /// returns `MAYO_ERR`).
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "input of {actual} bytes, expected {expected}")
            }
            Self::SigningFailed => {
                write!(
                    f,
                    "no linear system of full rank in {MAX_ATTEMPTS} attempts"
                )
            }
        }
    }
}

impl core::error::Error for Error {}

/// The code that multiplies on this processor ([`Backend::selected`]): the products of m-vectors
/// by scalars in key generation, the expansion of a secret key, signing and verification, and the
/// echelon form and back substitution of signing. Every backend gives the same outputs, and each
/// runs on secrets without a branch or a memory address that depends on them (see the side
/// channels above).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Backend {
    /// NEON on AArch64: table lookups in registers (`TBL`), with `EOR3` where the processor has
    /// the SHA-3 instructions (enabled by the target, or detected at run time with the feature
    /// `std`), unless built with `--cfg quadric_mayo_backend="neon"`.
    Neon,
    /// AVX2 on x86-64 processors that have it: table lookups in registers (`VPSHUFB`).
    Avx2,
    /// GFNI with AVX-512 on x86-64 processors that have both (AVX-512 F, BW and VL): each product
    /// an affine map of bytes (`GF2P8AFFINEQB`) on 512-bit registers, two m-vectors and two scalars
    /// a pair at a time, unless built with `--cfg quadric_mayo_backend="avx2"`. The linear system
    /// of signing is built so too, and its echelon form runs on AVX2, which these processors have.
    Gfni,
    /// The portable products: the multiples of a vector by `x`, `x²` and `x³` selected by masks.
    Portable,
}

impl Backend {
    /// The backend of this build on this processor: NEON on AArch64 targets with NEON, GFNI on
    /// x86-64 processors with GFNI, AVX-512 (F, BW and VL) and AVX2 unless built with
    /// `--cfg quadric_mayo_backend="avx2"`, AVX2 on other x86-64 processors with AVX2 (each
    /// detected at run time with the feature `std`, otherwise only if the target enables it), and
    /// the portable products elsewhere and with `--cfg quadric_mayo_backend="portable"` or
    /// `"sse2"`.
    #[must_use]
    pub fn selected() -> Self {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ))]
        return Self::Neon;
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if gfni::detect().is_some() {
            return Self::Gfni;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if avx2::detect().is_some() {
            return Self::Avx2;
        }
        #[allow(unreachable_code)]
        Self::Portable
    }

    /// The name of the backend: `"neon"`, `"avx2"`, `"gfni"` or `"portable"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Neon => "neon",
            Self::Avx2 => "avx2",
            Self::Gfni => "gfni",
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

/// `SHAKE256(parts[0] ‖ parts[1] ‖ …)`, `out.len()` bytes.
fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().read(out);
}

/// The bytes of stack that key generation, the expansion of a secret key and signing overwrite
/// after they return ([`wipe::wipe_stack`]): about twice what they use in an optimized build on
/// AArch64 and 1.5 times on x86-64, which was at most 4,368 bytes on AArch64 macOS and 5,368 bytes
/// on x86-64 Linux with AVX2 (2026-12-12, built without the feature `zeroize`, whose wipe a probe
/// would see, 0.2.3: 4,352 and 5,240) and 5,192 without AVX2 (2026-12-03), and since the SSE2
/// products 5,608 with GFNI and AVX-512 (an AMD EPYC 9B14), 5,592 with AVX2, 5,256 without AVX2
/// and 3,892 on i686 (2026-12-13), and 4,384 on AArch64 macOS (an Apple M4, 2026-12-14), and since
/// signing keeps its secret bytes in one buffer 5,480 with GFNI, 5,688 with AVX2 (an AMD EPYC
/// Milan), 5,320 without AVX2, 3,908 on i686 and 4,352 on AArch64 macOS (2026-12-15), each for
/// signing with a compact key (rustc 1.100, the deepest word changed below the caller's frame,
/// which a probe had filled with a pattern, in a new thread). On AArch64 macOS the depth changes
/// from run to run, by up to 520 bytes, and less after a first call in the same thread.
/// quadric-uov wipes about twice its use as well.
/// A thread that runs these needs about this much more stack.
const STACK_WIPE: usize = 8 * 1024;

/// `seed_pk` and `O` from the secret seed: the first `pk_seed_bytes + O_bytes` bytes of
/// `SHAKE256(seed_sk)`. `O` and its bytes are wiped on drop over their whole allocations by
/// [`wipe::wipe_vec`] (`memset` where the target has inline assembly), where up to 0.2.7 a
/// `wipe::Secret` wiped them with zeroize's writes of one byte at a time.
struct SeedParts {
    pk_seed: [u8; PK_SEED_BYTES],
    /// The bytes of `O` as SHAKE256 gave them, its last nibble included when `(n − o)·o` is odd
    /// (MAYO_2), for the encoding of the expanded secret key.
    o_bytes: Vec<u8>,
    /// `O`, `(n − o) × o` elements row by row, one a byte.
    o: Vec<u8>,
}

impl Drop for SeedParts {
    fn drop(&mut self) {
        if wipe::ENABLED {
            wipe::wipe_vec(&mut self.o_bytes);
            wipe::wipe_vec(&mut self.o);
        }
    }
}

fn expand_seed(p: &Params, seed: &[u8]) -> SeedParts {
    let mut h = Shake256::default();
    h.update(seed);
    let mut reader = h.finalize_xof();
    // made first and filled in place, so that its drop wipes `O` whatever happens after
    let mut parts = SeedParts {
        pk_seed: [0u8; PK_SEED_BYTES],
        o_bytes: vec![0u8; p.o_bytes()],
        o: vec![0u8; p.v() * p.o()],
    };
    reader.read(&mut parts.pk_seed);
    reader.read(&mut parts.o_bytes);
    gf16::decode(&parts.o_bytes, &mut parts.o);
    // the public seed is part of the public key, derived from the secret seed (ctgrind)
    ctgrind::public(&mut parts.pk_seed);
    parts
}

/// `P1` and `P2` as m-vectors of `L` limbs: `AES-128-CTR(seed_pk, P1_bytes + P2_bytes)`. Where
/// an m-vector is its limbs without padding (`MB = 8 L`, MAYO_1 and MAYO_2), the stream is written
/// into the limbs in place, as MAYO-C's `expand_P1_P2` writes it into one buffer (here two), and
/// otherwise unpacked ([`expand_p1_p2_unpacked`]). `P1` is allocated first, then `P2`. For signing
/// with a compact key and the expansions of keys in whole limbs. Not inlined: LLVM inlined it into
/// signing with a compact key, and `tools/doit` reads it with the functions of public data.
#[inline(never)]
fn expand_p1_p2<const L: usize, const MB: usize>(
    p: &Params,
    pk_seed: &[u8; PK_SEED_BYTES],
) -> (Vec<u64>, Vec<u64>) {
    let (n1, n2) = (triangle(p.v()), p.v() * p.o());
    // P2 goes on where P1 stops, which must be a whole number of blocks
    if MB == 8 * L && (n1 * MB).is_multiple_of(16) {
        let mut ctr = prng::Ctr::new(pk_seed, &[0u8; 16]);
        let mut p1 = Vec::with_capacity(n1 * L);
        ctr.fill_limbs(&mut p1, n1 * L);
        let mut p2 = Vec::with_capacity(n2 * L);
        ctr.fill_limbs(&mut p2, n2 * L);
        return (p1, p2);
    }
    expand_p1_p2_unpacked::<L, MB>(p, pk_seed)
}

/// [`expand_p1_p2`] read sixteen m-vectors of `MB` bytes (`MB` blocks) at a time and unpacked as
/// it comes, so that neither the stream nor the vectors need a zeroed buffer of their whole
/// length. Thirty-two at a time, on the heap, took 2 to 9 % less time for MAYO_3 and MAYO_5 on an
/// AMD EPYC (Zen 3) with VAES but 5 to 11 % more on the Apple M4 (2026-12-09), so sixteen stay.
fn expand_p1_p2_unpacked<const L: usize, const MB: usize>(
    p: &Params,
    pk_seed: &[u8; PK_SEED_BYTES],
) -> (Vec<u64>, Vec<u64>) {
    let (p1, p2) = expand_p1_p2_vecs::<L, MB>(p, pk_seed);
    (p1.into_flattened(), p2.into_flattened())
}

/// [`expand_p1_p2_unpacked`] as m-vectors, for key generation's whole `P1` and `P2`
/// ([`matrix::WholeRows`]). Not inlined: `tools/doit` reads it with the functions of public data.
#[inline(never)]
fn expand_p1_p2_vecs<const L: usize, const MB: usize>(
    p: &Params,
    pk_seed: &[u8; PK_SEED_BYTES],
) -> (Vec<[u64; L]>, Vec<[u64; L]>) {
    let (n1, n2) = (triangle(p.v()), p.v() * p.o());
    let mut ctr = prng::Ctr::new(pk_seed, &[0u8; 16]);
    let mut chunk = [[0u8; MB]; 16];
    let mut p1 = Vec::with_capacity(n1);
    let mut p2 = Vec::with_capacity(n2);
    let mut left = n1 + n2;
    while left > 0 {
        let count = left.min(16);
        let bytes = &mut chunk.as_flattened_mut()[..count * MB];
        ctr.fill(bytes);
        let (b1, b2) = bytes.split_at(count.min(n1 - p1.len()) * MB);
        gf16::unpack_m_vecs_into::<L, MB>(b1, &mut p1);
        gf16::unpack_m_vecs_into::<L, MB>(b2, &mut p2);
        left -= count;
    }
    (p1, p2)
}

/// Raises glibc's thresholds of `mmap` and of trimming the heap to `bytes` and twice that (Linux).
/// glibc's `malloc` maps a block of `M_MMAP_THRESHOLD` bytes or more afresh, 128 KiB unless the
/// program set it, and when it frees such a block it raises that threshold to the block's size and
/// the threshold of trimming the heap to twice that (`mallopt(3)`, "dynamic mmap threshold"). One
/// block of `bytes` bytes taken and given back untouched maps no page but the one of its header
/// and raises both thresholds ([`KeyHeap`] says when and why). Once for each size above the largest
/// so far, since the thresholds only rise. Elsewhere it does nothing. Not inlined: `tools/doit`
/// reads it with the functions of public data (its atomic operation on a size).
#[inline(never)]
fn keep_heap(bytes: usize) {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use core::sync::atomic::Ordering;
        if KEPT.load(Ordering::Relaxed) < bytes && KEPT.fetch_max(bytes, Ordering::Relaxed) < bytes
        {
            // `black_box`: the compiler may remove an allocation that nothing uses
            drop(core::hint::black_box(Vec::<u8>::with_capacity(bytes)));
        }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let _ = bytes;
}

/// The largest size that a block given back raised glibc's thresholds above ([`keep_heap`]), its
/// default threshold to start with.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
static KEPT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(MMAP_THRESHOLD - 1);

/// Whether [`keep_heap`] raised glibc's thresholds to `bytes` or more in this process, as the
/// drop of an expanded key of that size does. Always off glibc.
fn kept(bytes: usize) -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    return KEPT.load(core::sync::atomic::Ordering::Relaxed) >= bytes;
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        let _ = bytes;
        true
    }
}

/// Whether a key generation ran in this process ([`key_generated`]).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
static GENERATED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Records that a key generation ran in this process, for [`KeyHeap`]: the space that it freed is
/// the next operation's. Off glibc it does nothing. Not inlined: `tools/doit` reads it with the
/// functions of public data (its atomic operations on a flag).
#[inline(never)]
fn key_generated() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use core::sync::atomic::Ordering;
        if !GENERATED.load(Ordering::Relaxed) {
            GENERATED.store(true, Ordering::Relaxed);
        }
    }
}

/// Whether a key generation ran in this process ([`key_generated`]). Always off glibc.
fn generated() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    return GENERATED.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    true
}

/// Whether the allocator is glibc's (Linux with the GNU C library), whose thresholds [`KeyHeap`]
/// and [`keep_heap`] work with.
const GLIBC: bool = cfg!(all(target_os = "linux", target_env = "gnu"));

/// glibc's default threshold of `mmap` (`M_MMAP_THRESHOLD`): a block whose chunk takes this many
/// bytes or more is mapped afresh, unless the program or the release of such a block raised it.
const MMAP_THRESHOLD: usize = 128 * 1024;

/// Where an expanded key in whole limbs takes its buffers from glibc's heap (Linux), from its
/// expansion or decoding to its drop, where the buffers take [`MMAP_THRESHOLD`] bytes or more
/// together: `P1` and `L` of MAYO_1 (155,200 bytes), and of MAYO_3 and MAYO_5 off AVX2, and `P1`
/// and `P2` of their public keys. MAYO_2's take less, and AVX2 keeps the `P1` of MAYO_3 and MAYO_5
/// packed, which glibc maps by `mmap` as 0.2.7 did.
///
/// 0.2.7 held each in one buffer, which the first expansion mapped afresh, so that the signing or
/// verification after it found the heap that a key generation had freed. 0.3.0 raised glibc's
/// thresholds before the buffer ([`keep_heap`]), so that the first expansion after a key generation
/// took that space, at the cost of a mapping and its release, and the signing after it faulted in
/// fresh pages for its own buffers: MAYO_1's first signing with the expanded key took 1.23 times
/// 0.2.7's time, with 24 page faults against 12, and its first verification with an expanded public
/// key 1.43 times, with 17 against 6 (ratios paired by round in fresh processes, 40 rounds on an
/// AMD EPYC Milan, 2026-12-19), and 1.27 and 1.59 times with GFNI on an AMD EPYC 9B14. Now, after a
/// key generation in the process ([`generated`]), the buffers leave that space to the next
/// operation: a block of the heap that it takes at most ([`sign_heap`], [`verify_heap`]), the hole,
/// is taken before them and given back after them, so that they come from above it, as from a fresh
/// mapping. Without a key generation no freed space waits, and the hole would only push the buffers
/// up and leave its pages untouched for the next expansion to fault in (17 pages in MAYO_1's second
/// expansion of a secret key, where 0.3.0 took 1). `P1` of MAYO_1 alone (129,600 bytes) stays under
/// the threshold, so that its expansion needs no mapping. The thresholds rise when the key is
/// dropped ([`key_heap_release`]), above the size of the hole, the buffers and the space that glibc
/// keeps at the top of the heap together, so that its release does not trim the heap and the next
/// expansion finds its pages again, or before the buffers where one of them takes the threshold or
/// more (MAYO_3 and MAYO_5 off AVX2). Once they have risen for a key of that size ([`kept`]), its
/// buffers find mapped pages wherever glibc puts them, and the hole would only push them past those
/// pages (in the second expansion of MAYO_1 after a signing, 11 page faults where 0.3.0 took none):
/// it is taken until then only. After a key generation, an expansion that no signing or
/// verification follows leaves the hole's pages untouched, and the next expansion faults them in
/// once (6 pages for MAYO_1's secret key, where 0.3.0 took none). Elsewhere, and for smaller keys,
/// it does nothing.
struct KeyHeap {
    /// The block below the buffers, untouched, given back on drop.
    _hole: Vec<u8>,
}

/// The operation that the key of a [`KeyHeap`] serves: signing (a secret key) or verification (a
/// public key), whose heap its hole is for.
#[derive(Clone, Copy)]
enum NextOp {
    Sign,
    Verify,
}

impl NextOp {
    /// The bytes of the heap that the operation takes at most ([`sign_heap`], [`verify_heap`]).
    fn heap(self, p: &Params) -> usize {
        match self {
            Self::Sign => sign_heap(p),
            Self::Verify => verify_heap(p),
        }
    }
}

impl KeyHeap {
    /// Before the buffers of an expanded key of `p` for `op`: `bytes` in all, the largest
    /// `largest`. Not inlined: `tools/doit` reads it with the functions of public data (sizes
    /// only), and off glibc it returns at once.
    #[inline(never)]
    fn before(p: &Params, op: NextOp, bytes: usize, largest: usize) -> Self {
        if !GLIBC || bytes < MMAP_THRESHOLD {
            return Self { _hole: Vec::new() };
        }
        let next = op.heap(p);
        let threshold = key_heap_threshold(bytes, largest, next);
        if kept(threshold) {
            return Self { _hole: Vec::new() };
        }
        if largest + 16 >= MMAP_THRESHOLD {
            keep_heap(threshold);
        }
        // without a key generation before, no space that it freed waits for the next operation,
        // and the hole would only push the buffers up
        if !generated() {
            return Self { _hole: Vec::new() };
        }
        // `black_box`: the compiler may remove an allocation that nothing uses
        Self {
            _hole: core::hint::black_box(Vec::with_capacity(next)),
        }
    }
}

/// The size of the block that [`keep_heap`] takes for a key of `bytes` bytes whose largest buffer
/// takes `largest` and whose next operation takes up to `next` bytes of the heap: the largest
/// buffer below it, and twice it above the hole, the buffers, the 128 KiB that glibc keeps at the
/// top of the heap past a request that grows it (`M_TOP_PAD`), a page and the chunks' headers.
fn key_heap_threshold(bytes: usize, largest: usize, next: usize) -> usize {
    (largest + 16).max((next + bytes) / 2 + 68 * 1024)
}

/// At the drop of an expanded key of `bytes` bytes ([`KeyHeap`]): raises glibc's thresholds
/// before the buffers go back, once for each size. Not inlined: `tools/doit` reads it with the
/// functions of public data (sizes only).
#[inline(never)]
fn key_heap_release(p: &Params, op: NextOp, bytes: usize, largest: usize) {
    if GLIBC && bytes >= MMAP_THRESHOLD {
        keep_heap(key_heap_threshold(bytes, largest, op.heap(p)));
    }
}

/// The products that signing and verification run on this processor, whose buffers [`sign_heap`]
/// and [`verify_heap`] count.
#[derive(Clone, Copy)]
enum Products {
    /// AVX2 without GFNI, or NEON: the tables of the elements.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        )
    ))]
    Tables,
    /// GFNI with AVX-512: the state of [`gfni`] ([`gfni::sign_heap`], [`gfni::verify_heap`]).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Gfni,
    /// The portable products: their masks, bins and columns.
    Masks,
}

/// The products of this processor ([`Products`]), as signing and verification select them.
#[allow(unreachable_code)]
fn products() -> Products {
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    return Products::Tables;
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if gfni::detect().is_some() {
            return Products::Gfni;
        }
        if avx2::detect().is_some() {
            return Products::Tables;
        }
    }
    Products::Masks
}

/// What [`sign_heap`] and [`verify_heap`] add on GFNI, where the blocks that one signing or
/// verification frees into glibc's cache of small chunks split the hole for the next one: without
/// it the second verification of MAYO_1 with an expanded key faulted in 14 pages and its second or
/// third signing 2 (AMD EPYC 9B14, 2026-12-19, by 512 bytes of slack from none to 8 KiB, four calls
/// in a fresh process: no fault in the later signatures from 4.5 to 6.5 KiB, and in the later
/// verifications one from 4 KiB on, as with 0.2.7). Of those 6.5 KiB for signing: the decoding of
/// an expanded key after a key generation, which takes the same hole, took 1.05 times 0.2.7's time
/// with it and 1.22 with 5.5 KiB, by where its buffers then begin in their pages (the faults the
/// same), which moves that time by up to 15 % in steps of 4 KiB of the hole on that processor.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const GFNI_SLACK: (usize, usize) = (6656, 6144);

/// The bytes of the heap that signing with an expanded key takes, at most: `t` and the salt, Λ,
/// `M` and `V P1 Vᵀ` in whole limbs, `P1 Vᵀ` in whole limbs and the tables of `O` and `V` (AVX2,
/// NEON) or the masks of the portable products, or GFNI's state in their place, the attempts'
/// scratch, the solver's rows and the signature, with 4 KiB for the headers of the chunks. The size
/// of [`KeyHeap`]'s hole for a secret key, as close to the use as it can be, since the part that
/// signing leaves untouched only pushes the key's buffers up: for MAYO_1 78,001 bytes with AVX2,
/// where signing took 71,152 (with the headers, AMD EPYC Milan), and 116,337 with GFNI, where it
/// took 102,880 (`GFNI_SLACK`, AMD EPYC 9B14, 2026-12-19).
fn sign_heap(p: &Params) -> usize {
    let (n, m, v, o, k, l) = (p.n(), p.m(), p.v(), p.o(), p.k(), p.m_vec_limbs());
    let vectors = m + 64 + 8 * l * (n + k * o + k * k);
    let products = match products() {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                not(quadric_mayo_backend = "portable")
            )
        ))]
        Products::Tables => 8 * l * v * k + 16 * v * (o.div_ceil(2) + k.div_ceil(2)),
        Products::Masks => 8 * l * v * k + 32 * v * (o + k),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Products::Gfni => gfni::sign_heap(p) + GFNI_SLACK.0,
    };
    let scratch = k * (p.v_bytes() + v + n) + p.r_bytes() + m * (k * o + 2) + 2 * k * o + 1;
    let attempt = m * (k * o + 32) + 16 * m + (k * n).div_ceil(2);
    vectors + products + scratch + attempt + 4096
}

/// The bytes of the heap that verification with an expanded key takes, at most: `t`, Λ (and its
/// bytes where an m-vector has padding) and `S P Sᵀ` in whole limbs, `P S` in whole limbs and the
/// tables of the signature's elements (AVX2, NEON) or the bins and columns of the portable
/// products, or GFNI's blocks and registers in their place, with 2.5 KiB for the headers. The size
/// of [`KeyHeap`]'s hole for a public key: for MAYO_1 52,640 bytes with AVX2, where verification
/// took 49,920 (AMD EPYC Milan), and 81,424 with GFNI, where it took 72,832 (`GFNI_SLACK`, AMD
/// EPYC 9B14, 2026-12-19).
fn verify_heap(p: &Params) -> usize {
    let (n, m, k, l) = (p.n(), p.m(), p.k(), p.m_vec_limbs());
    let products = match products() {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Products::Gfni => gfni::verify_heap(p) + GFNI_SLACK.1,
        _ => 8 * l * n * k + (16 * n * k.div_ceil(2)).max(128 * l * k + n * k),
    };
    m + 8 * l * (n + k * k) + products + 2560
}

/// The rows of `P1` and `P2` of [`matrix::KeygenRows`] from `AES-128-CTR(seed_pk, ·)`, the stream
/// of the m-vectors of `P1 ‖ P2` one after the other, for MAYO_1 and MAYO_2, whose m-vectors are
/// their limbs without padding (`MB = 8 L`, checked by [`StreamRows::new`]): each piece written
/// into limbs in place from the block of the stream that holds its first byte, the limb of that
/// block before it dropped, so that no piece needs the stream before it and key generation holds
/// neither matrix whole. MAYO_3 and MAYO_5 take theirs whole ([`matrix::WholeRows`]).
struct StreamRows<const L: usize, const MB: usize> {
    v: usize,
    o: usize,
    ctr: prng::Ctr,
    /// The last piece of `P1` in whole limbs, from the start of its first block.
    limbs: Vec<u64>,
}

impl<const L: usize, const MB: usize> StreamRows<L, MB> {
    fn new(p: &Params, pk_seed: &[u8; PK_SEED_BYTES]) -> Self {
        assert!(MB == 8 * L, "the stream gives m-vectors without padding");
        Self {
            v: p.v(),
            o: p.o(),
            ctr: prng::Ctr::new(pk_seed, &[0u8; 16]),
            limbs: Vec::new(),
        }
    }
}

// The methods of the stream are not inlined into the products, which take their rows: they read
// the public stream only (`tools/doit` lists them with the functions of public data), and their
// divisions of public sizes stay out of the products.
//
// SAFETY: `p2_rows` writes the stream into every byte of `w` with `Ctr::fill_uninit`, which writes
// a value into each byte that it is given, and nothing else into `w` before or after it.
unsafe impl<const L: usize, const MB: usize> matrix::KeygenRows<L> for StreamRows<L, MB> {
    /// Never called: the backends read the m-vectors of MAYO_1 and MAYO_2, which have no padding,
    /// in whole limbs ([`matrix::KeygenRows::p1_limbs`]).
    #[inline(never)]
    fn p1_packed(&mut self, _r0: usize, _r1: usize) -> &[u8] {
        unreachable!("the rows of P1 without padding in whole limbs")
    }

    #[inline(never)]
    fn p1_limbs(&mut self, r0: usize, r1: usize) -> &[[u64; L]] {
        let first = matrix::row_start(self.v, r0);
        let count = matrix::row_start(self.v, r1) - first;
        // the stream goes into the limbs in place, from the block of the first byte, which starts
        // 0 or 8 bytes (one limb) before it
        let start = first * MB;
        let skip = start % 16 / 8;
        self.ctr.seek(start / 16);
        self.limbs.clear();
        self.ctr.fill_limbs(&mut self.limbs, skip + count * L);
        mvecs::<L>(&self.limbs[skip..])
    }

    #[inline(never)]
    fn p2_rows(&mut self, b0: usize, b1: usize, w: &mut [core::mem::MaybeUninit<[u64; L]>]) {
        let (n1, o) = (triangle(self.v), self.o);
        // the stream goes into `w` in place: `P1` and each row of `P2` of MAYO_1 and MAYO_2 are
        // whole blocks of it (`triangle(v)·MB` and `o·MB` multiples of 16), so that the rows
        // start a block
        let start = (n1 + b0 * o) * MB;
        assert!(
            start.is_multiple_of(16) && w.len() == (b1 - b0) * o,
            "rows of P2 from the start of a block"
        );
        // SAFETY: `w` is `8 L` bytes an m-vector, and `MaybeUninit<u8>` has alignment 1 and no
        // invalid values.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                w.as_mut_ptr().cast::<core::mem::MaybeUninit<u8>>(),
                w.len() * 8 * L,
            )
        };
        self.ctr.seek(start / 16);
        self.ctr.fill_uninit(bytes);
        if cfg!(target_endian = "big") {
            for e in w.iter_mut() {
                // SAFETY: the stream wrote every byte of the m-vector.
                let e = unsafe { e.assume_init_mut() };
                for limb in e.iter_mut() {
                    *limb = u64::from_le(*limb);
                }
            }
        }
    }
}

/// The most elements of a target (`m`, MAYO_5's), for the buffers of verification on the stack.
const M_MAX: usize = Params::MAYO_5.m();

/// The most elements of the vector `s` of a signature (`k·n`, MAYO_5's).
const S_MAX: usize = Params::MAYO_5.k() * Params::MAYO_5.n();

/// `t` and the m-vectors $`\lambda_i`$, the columns of Λ, `n` of `L` limbs one after the other,
/// from `SHAKE256(digest ‖ salt)`: `m/2` bytes of `t`, then the key and the IV of `AES-128-CTR` for
/// the `n·m/2` bytes of Λ (`Decode_Λ` reads them column by column). Where an m-vector is its limbs
/// without padding (`MB = 8 L`) the stream goes into the limbs in place, elsewhere into memory that
/// need not be initialized, then unpacked: no zeroed buffer of the whole stream, and no buffer of
/// it on the stack (sixteen m-vectors of MAYO_5, 1,136 bytes, deepened signing by as much). `t`
/// stays on the heap, as signing wipes the stack below its frame.
fn target_and_lambda<const L: usize, const MB: usize>(
    p: &Params,
    digest: &[u8],
    salt: &[u8],
) -> (Vec<u8>, Vec<u64>) {
    let mut hash = [0u8; 71 + LAMBDA_SEED_BYTES];
    let hash = &mut hash[..p.m_bytes() + LAMBDA_SEED_BYTES];
    shake256(&[digest, salt], hash);
    let mut t = vec![0u8; p.m()];
    gf16::decode_public(hash, &mut t);
    let (key, iv) = hash[p.m_bytes()..].split_at(16);
    let mut ctr = prng::Ctr::new(
        key.try_into().expect("16 bytes"),
        iv.try_into().expect("16 bytes"),
    );
    let n = p.n();
    if MB == 8 * L {
        let mut lambda = Vec::with_capacity(n * L);
        ctr.fill_limbs(&mut lambda, n * L);
        return (t, lambda);
    }
    let mut bytes = Vec::with_capacity(n * MB);
    ctr.fill_uninit(&mut bytes.spare_capacity_mut()[..n * MB]);
    // SAFETY: `fill_uninit` initialized the first `n·MB` bytes.
    unsafe { bytes.set_len(n * MB) };
    let mut lambda = Vec::with_capacity(n);
    gf16::unpack_m_vecs_into::<L, MB>(&bytes, &mut lambda);
    (t, lambda.into_flattened())
}

/// [`target_and_lambda`] into buffers of the caller, `t` of `m` elements and the `n` m-vectors of
/// Λ, for m-vectors without padding, the stream going into the limbs of Λ in place, in memory
/// that need not be initialized: verification with fixed dimensions keeps both on the stack, the
/// products of a public signature. Returns Λ, initialized.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn target_and_lambda_into<'a, const L: usize>(
    p: &Params,
    digest: &[u8],
    salt: &[u8],
    t: &mut [u8],
    lambda: &'a mut [core::mem::MaybeUninit<[u64; L]>],
) -> &'a [[u64; L]] {
    assert!(
        p.m_bytes() == 8 * L && t.len() == p.m() && lambda.len() == p.n(),
        "m-vectors without padding, and buffers of t and Λ"
    );
    let mut hash = [0u8; 71 + LAMBDA_SEED_BYTES];
    let hash = &mut hash[..p.m_bytes() + LAMBDA_SEED_BYTES];
    shake256(&[digest, salt], hash);
    gf16::decode_public(hash, t);
    let (key, iv) = hash[p.m_bytes()..].split_at(16);
    let mut ctr = prng::Ctr::new(
        key.try_into().expect("16 bytes"),
        iv.try_into().expect("16 bytes"),
    );
    // SAFETY: Λ's memory is `8·L·n` bytes, and `MaybeUninit<u8>` has alignment 1 and no invalid
    // values.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(
            lambda.as_mut_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            8 * L * lambda.len(),
        )
    };
    ctr.fill_uninit(bytes);
    // SAFETY: `fill_uninit` initialized every byte of the m-vectors.
    let lambda = unsafe { &mut *(core::ptr::from_mut(lambda) as *mut [[u64; L]]) };
    if cfg!(target_endian = "big") {
        for limb in lambda.as_flattened_mut() {
            *limb = u64::from_le(*limb);
        }
    }
    lambda
}

/// A key pair: the compact secret key and the compact public key.
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// The secret key, the seed.
    pub secret: SecretKey,
    /// The public key, compact ([`PublicKey::expand`] gives the expanded one).
    pub public: PublicKey,
}

/// Key generation (`MAYO.CompactKeyGen`, `crypto_sign_keypair`): ONE call of `rng.fill_bytes`
/// for the secret seed of `sk_seed_bytes` bytes, as the reference's `randombytes`, then
/// [`keygen_from_seed`].
pub fn keygen<R: CryptoRng + ?Sized>(params: &Params, rng: &mut R) -> KeyPair {
    let mut seed = wipe::Secret::new([0u8; SK_SEED_BYTES_MAX]);
    let len = params.sk_seed_bytes();
    rng.fill_bytes(&mut seed[..len]);
    keygen_from_seed(params, &seed[..len]).expect("a seed of the parameter set's length")
}

/// Key generation from the secret seed.
///
/// # Errors
/// [`Error::InvalidLength`] if the seed does not have `sk_seed_bytes` bytes.
pub fn keygen_from_seed(params: &Params, seed: &[u8]) -> Result<KeyPair, Error> {
    let secret = SecretKey::from_bytes(params, seed)?;
    let public = keygen_inner(params, seed);
    key_generated();
    wipe::wipe_stack_after::<STACK_WIPE>();
    Ok(KeyPair { secret, public })
}

#[inline(never)]
fn keygen_inner(p: &Params, seed: &[u8]) -> PublicKey {
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    with_shape!(p, [L = m_vec_limbs, MB = m_bytes, O = o, R = m_vec_regs, R4 = m_vec_regs32, OP = o_pairs] => {
        keygen_core::<L, MB, O, R, R4, OP>(p, seed)
    })
}

/// Key generation with the sizes of the set as constants: `O` for the portable products, `R` and
/// `R4` (the loads of an m-vector on NEON and on AVX2) and `OP` (the tables of a row of `O`) for the
/// vector ones.
#[allow(unused_variables)]
fn keygen_core<
    const L: usize,
    const MB: usize,
    const O: usize,
    const R: usize,
    const R4: usize,
    const OP: usize,
>(
    p: &Params,
    seed: &[u8],
) -> PublicKey {
    let parts = expand_seed(p, seed);
    // the public key's bytes first, below the matrices in the heap. Allocated after the products,
    // which free `W` when they return, they took the start of the space that `W` left, between the
    // freed `P1 ‖ P2` and the top of the heap, and the first expansion of a secret key after a key
    // generation no longer fitted below them: with glibc's thresholds raised the heap grew by 368
    // and 692 KiB for MAYO_3 and MAYO_5, where it did not grow in 0.2.6, whose `W` lived to the end
    let p3_bytes = matrix::zeroed::<u8>(p.p3_bytes());
    let p3 = if MB == 8 * L {
        // MAYO_1 and MAYO_2: P1 and P2 from the stream a piece at a time ([`StreamRows`]), never
        // whole, and `W = P1 O + P2`, which depends on O, a pass at a time
        // ([`matrix::KeygenRows`]): their whole buffers made glibc's heap grow and shrink in every
        // call
        let mut rows = StreamRows::<L, MB>::new(p, &parts.pk_seed);
        p3_of_rows::<L, O, R, R4, OP>(p, &mut rows, &parts.o)
    } else {
        // MAYO_3 and MAYO_5: P1 and P2 whole, as up to 0.2.6 ([`matrix::WholeRows`])
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if packed_layout(p) {
            let (packed, p2) = expand_p1_packed_p2_vecs::<L, MB>(p, &parts.pk_seed);
            let mut rows = matrix::WholeRows::new(p, &[], p2, Some(&packed));
            let p3 = p3_of_rows::<L, O, R, R4, OP>(p, &mut rows, &parts.o);
            return public_key::<L, MB>(p, parts.pk_seed, &p3, p3_bytes);
        }
        let (p1, p2) = expand_p1_p2_vecs::<L, MB>(p, &parts.pk_seed);
        let mut rows = matrix::WholeRows::new(p, &p1, p2, None);
        p3_of_rows::<L, O, R, R4, OP>(p, &mut rows, &parts.o)
    };
    public_key::<L, MB>(p, parts.pk_seed, &p3, p3_bytes)
}

/// `P3 = Upper(Oᵀ (P1 O + P2))` of key generation from the rows of `P1` and `P2` that `rows` gives,
/// on the backend of the target and the processor.
#[allow(unused_variables)]
fn p3_of_rows<const L: usize, const O: usize, const R: usize, const R4: usize, const OP: usize>(
    p: &Params,
    rows: &mut dyn matrix::KeygenRows<L>,
    o: &[u8],
) -> Vec<[u64; L]> {
    let portable = |rows: &mut dyn matrix::KeygenRows<L>| {
        let om = wipe::SecretVec::from_vec(matrix::masks(o));
        matrix::p3_upper::<L, O>(p, rows, &om)
    };
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    return neon::p3_upper::<L, R, OP>(p, rows, o);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    return match avx2::detect() {
        Some(simd) => x86_p3_upper::<L, R4, OP>(simd, p, rows, o),
        None => portable(rows),
    };
    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ),
        all(target_arch = "x86_64", target_feature = "sse2")
    )))]
    portable(rows)
}

/// `P3` of key generation on x86-64 with AVX2: the products of the GFNI backend where the processor
/// has GFNI and AVX-512, else those of AVX2, from the rows of `P1` and `P2` that `rows` gives.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn x86_p3_upper<const L: usize, const R4: usize, const OP: usize>(
    simd: avx2::Avx2,
    p: &Params,
    rows: &mut dyn matrix::KeygenRows<L>,
    o: &[u8],
) -> Vec<[u64; L]> {
    match gfni::detect() {
        Some(gfni) => gfni::p3_upper::<L, R4, OP>(gfni, p, rows, o),
        None => avx2::p3_upper::<L, R4, OP>(simd, p, rows, o),
    }
}

/// `L = (P1 + P1ᵀ) O + P2` in place of `P2` on x86-64 with AVX2, as [`x86_p3_upper`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn x86_p1p1t_times_o<const L: usize, const R4: usize, const OP: usize>(
    simd: avx2::Avx2,
    p: &Params,
    p1: avx2::P1<'_, L>,
    o: &[u8],
    l: &mut [[u64; L]],
) {
    match gfni::detect() {
        Some(gfni) => gfni::p1p1t_times_o::<L, R4, OP>(gfni, p, p1, o, l),
        None => avx2::p1p1t_times_o::<L, R4, OP>(simd, p, p1, o, l),
    }
}

/// `S P Sᵀ` of verification on x86-64 with AVX2, as [`x86_p3_upper`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn x86_sps<const L: usize, const R4: usize, const K: usize, const KP: usize>(
    simd: avx2::Avx2,
    p: &Params,
    p12: avx2::P12<'_, L>,
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    match gfni::detect() {
        Some(gfni) => {
            let mut sps = matrix::zeroed::<[u64; L]>(K * K);
            gfni::sps::<L, R4, K, KP>(gfni, p, p12, p3, s, lambda, &mut sps);
            sps
        }
        None => avx2::sps::<L, R4, KP>(simd, p, p12, p3, s, lambda),
    }
}

/// The compact public key `seed_pk ‖ P3` from the m-vectors of `P3`, encoded into `p3_bytes`, the
/// `p3_bytes` zero bytes that key generation allocates before its matrices. Not inlined into key
/// generation: `tools/doit` reads it with the functions of public data.
#[inline(never)]
fn public_key<const L: usize, const MB: usize>(
    p: &Params,
    pk_seed: [u8; PK_SEED_BYTES],
    p3: &[[u64; L]],
    mut p3_bytes: Vec<u8>,
) -> PublicKey {
    assert!(p3_bytes.len() == p.p3_bytes(), "the bytes of P3");
    gf16::pack_m_vecs::<L, MB>(p3, &mut p3_bytes);
    // the public key, derived from the secret seed (ctgrind)
    ctgrind::public(&mut p3_bytes[..]);
    PublicKey {
        params: *p,
        pk_seed,
        p3: p3_bytes,
    }
}

/// A compact secret key: the secret seed `seed_sk` (`csk`). Wiped on drop ([`wipe`]).
#[derive(Clone)]
pub struct SecretKey {
    params: Params,
    /// The seed in its first `sk_seed_bytes` bytes, zeros after.
    seed: [u8; SK_SEED_BYTES_MAX],
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        wipe::wipe(&mut self.seed);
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
    /// Compares the seeds without an early exit (`subtle`): only the parameter sets, which are
    /// public, may end the comparison. With the feature `constant-time` under DIT on AArch64.
    /// (Up to 0.2.6 the seeds were compared with an early exit without that feature, which with
    /// `-C target-cpu` set to a processor with AVX but without AVX2 compiled to AVX's
    /// floating-point logic, off Intel's list.)
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let same = bool::from(self.seed.ct_eq(&other.seed));
        self.params == other.params && same
    }
}

impl Eq for SecretKey {}

impl SecretKey {
    /// Decodes the compact secret key, the seed of `sk_seed_bytes` bytes. Every byte string of
    /// that length is a key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.sk_seed_bytes())?;
        let mut seed = [0u8; SK_SEED_BYTES_MAX];
        seed[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            params: *params,
            seed,
        })
    }

    /// The compact encoding, the seed, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        SecretBytes::new(self.seed().to_vec())
    }

    /// The secret seed `seed_sk`.
    pub fn seed(&self) -> &[u8] {
        &self.seed[..self.params.sk_seed_bytes()]
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The compact public key of this secret key, recomputed from the seed.
    pub fn public_key(&self) -> PublicKey {
        let public = keygen_inner(&self.params, self.seed());
        key_generated();
        wipe::wipe_stack_after::<STACK_WIPE>();
        public
    }

    /// The expanded secret key (`MAYO.ExpandSK`), for signing many messages.
    pub fn expand(&self) -> ExpandedSecretKey {
        let key = self.expand_inner();
        wipe::wipe_stack_after::<STACK_WIPE>();
        key
    }

    #[inline(never)]
    fn expand_inner(&self) -> ExpandedSecretKey {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        with_shape!(self.params, [L = m_vec_limbs, MB = m_bytes, O = o, R = m_vec_regs, R4 = m_vec_regs32, OP = o_pairs] => {
            self.expand_core::<L, MB, O, R, R4, OP>()
        })
    }

    #[allow(unused_variables)]
    fn expand_core<
        const L: usize,
        const MB: usize,
        const O: usize,
        const R: usize,
        const R4: usize,
        const OP: usize,
    >(
        &self,
    ) -> ExpandedSecretKey {
        let p = &self.params;
        let mut parts = expand_seed(p, self.seed());
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if packed_layout(p)
            && let Some(simd) = avx2::detect()
        {
            // P1 stays packed, as MAYO-C's `mayo_expand_sk` reads it
            let (packed, p2) = expand_p1_packed_p2::<L, MB>(p, &parts.pk_seed);
            let mut l = wipe::Secret::new(p2);
            let p1 = avx2::P1::Packed(&packed);
            x86_p1p1t_times_o::<L, R4, OP>(simd, p, p1, &parts.o, mvecs_mut::<L>(&mut l));
            // the bytes read past each m-vector of P1 land in the padding of L: zeroed, as an
            // expanded key decoded from its bytes has it
            matrix::clear_tails(mvecs_mut::<L>(&mut l), p.m());
            return ExpandedSecretKey {
                params: *p,
                seed: self.seed,
                o_bytes: core::mem::take(&mut parts.o_bytes),
                o_mats: o_matrices(p, &parts.o),
                o: core::mem::take(&mut parts.o),
                p1: P1Store::Packed(packed),
                l: core::mem::take(&mut *l),
            };
        }
        // P1 and P2 (`P1Store::Limbs`), then L = (P1 + P1ᵀ) O + P2 over P2, secret from there on
        let (p1_len, l_len) = (triangle(p.v()) * L, p.v() * p.o() * L);
        let heap = KeyHeap::before(p, NextOp::Sign, 8 * (p1_len + l_len), 8 * p1_len);
        let (p1, p2) = expand_p1_p2::<L, MB>(p, &parts.pk_seed);
        drop(heap);
        let mut l = wipe::Secret::new(p2);
        let p1_ref = &p1[..];
        let portable = |l: &mut [[u64; L]]| {
            let om = wipe::SecretVec::from_vec(matrix::masks(&parts.o));
            matrix::p1p1t_times_o::<L, O>(p, mvecs::<L>(p1_ref), &om, l);
        };
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ))]
        neon::p1p1t_times_o::<L, R, OP>(p, mvecs::<L>(p1_ref), &parts.o, mvecs_mut::<L>(&mut l));
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        match avx2::detect() {
            Some(simd) => x86_p1p1t_times_o::<L, R4, OP>(
                simd,
                p,
                avx2::P1::Limbs(mvecs::<L>(p1_ref)),
                &parts.o,
                mvecs_mut::<L>(&mut l),
            ),
            None => portable(mvecs_mut::<L>(&mut l)),
        }
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                not(quadric_mayo_backend = "portable")
            ),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        portable(mvecs_mut::<L>(&mut l));
        ExpandedSecretKey {
            params: *p,
            seed: self.seed,
            o_bytes: core::mem::take(&mut parts.o_bytes),
            o_mats: o_matrices(p, &parts.o),
            o: core::mem::take(&mut parts.o),
            p1: P1Store::Limbs(p1),
            l: core::mem::take(&mut *l),
        }
    }

    /// Signs `msg` (`crypto_sign_signature`): ONE call of `rng.fill_bytes` for the randomizer
    /// `R` of `salt_bytes` bytes, as the reference's `randombytes`, then
    /// [`Self::sign_with_randomness`].
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if every counter gives a system of rank below `m`.
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let mut r = wipe::Secret::new([0u8; SK_SEED_BYTES_MAX]);
        let len = self.params.salt_bytes();
        rng.fill_bytes(&mut r[..len]);
        self.sign_with_randomness(msg, &r[..len])
    }

    /// Signs `msg` with the randomizer `R` of `salt_bytes` bytes (`MAYO.ExpandSK` without `L`,
    /// then `MAYO.Sign`). Deterministic: `R` all zeros gives the deterministic signatures that the
    /// specification allows.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] if `R` does not have `salt_bytes` bytes, [`Error::SigningFailed`]
    /// if every counter gives a system of rank below `m`.
    pub fn sign_with_randomness(&self, msg: &[u8], r: &[u8]) -> Result<Signature, Error> {
        check_length(r, self.params.salt_bytes())?;
        let signature = self.sign_inner(msg, r);
        wipe::wipe_stack_after::<STACK_WIPE>();
        signature
    }

    #[inline(never)]
    fn sign_inner(&self, msg: &[u8], r: &[u8]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let p = &self.params;
        with_shape!(p, [
            L = m_vec_limbs, MB = m_bytes, VL = v_limbs, W = row_words,
            K = k, O = o, R = m_vec_regs, R4 = m_vec_regs32, KP = k_pairs, OP = o_pairs,
        ] => {
            let parts = expand_seed(p, self.seed());
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if packed_layout(p) {
                let (packed, p2) = expand_p1_packed_p2::<L, MB>(p, &parts.pk_seed);
                let p1 = P1View::Packed(&packed);
                return sign_core::<L, MB, VL, W, K, O, R, R4, KP, OP>(p, self.seed(), &parts.o, None, p1, &p2, false, msg, r);
            }
            let (p1, p2) = expand_p1_p2::<L, MB>(p, &parts.pk_seed);
            let p1 = P1View::Limbs(&p1);
            sign_core::<L, MB, VL, W, K, O, R, R4, KP, OP>(p, self.seed(), &parts.o, None, p1, &p2, false, msg, r)
        })
    }
}

/// An expanded secret key `seed_sk ‖ O ‖ P1 ‖ L` (`esk`, `sk_t`). The seed, `O` and `L` are wiped
/// on drop ([`wipe`]). `P1` is not: the public key determines it.
#[derive(Clone)]
pub struct ExpandedSecretKey {
    params: Params,
    seed: [u8; SK_SEED_BYTES_MAX],
    o_bytes: Vec<u8>,
    o: Vec<u8>,
    /// `P1`, in whole limbs or packed ([`P1Store`]).
    p1: P1Store,
    /// `L`, `v·o` m-vectors in whole limbs, apart from `P1` in both layouts ([`KeyHeap`]).
    l: Vec<u64>,
    /// Where the GFNI backend signs, the matrix of each element of `O` (`gfni::o_matrices`), which
    /// signing would otherwise make, and wipe, for each signature. Empty elsewhere. Wiped on drop.
    o_mats: Vec<u64>,
}

impl core::fmt::Debug for ExpandedSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandedSecretKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

/// The matrices of the elements of `O` that an expanded secret key keeps where the GFNI backend
/// signs ([`ExpandedSecretKey`]'s `o_mats`), else none.
#[allow(unused_variables)]
fn o_matrices(p: &Params, o: &[u8]) -> Vec<u64> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(simd) = gfni::detect() {
        return gfni::o_matrices(simd, p, o);
    }
    Vec::new()
}

impl ExpandedSecretKey {
    /// The matrices of `O` for the GFNI backend, where the key keeps them.
    fn kept_o_mats(&self) -> Option<&[u64]> {
        (!self.o_mats.is_empty()).then_some(&self.o_mats[..])
    }

    /// `L`, `v·o` m-vectors in whole limbs.
    fn l(&self) -> &[u64] {
        &self.l
    }
}

impl Zeroize for ExpandedSecretKey {
    fn zeroize(&mut self) {
        wipe::wipe(&mut self.seed);
        wipe::wipe_vec(&mut self.o_bytes);
        wipe::wipe_vec(&mut self.o);
        // `L`, not `P1`: `P1` is public, and wiping it too made the expansion of a secret key of
        // MAYO_1, whose benchmark drops each key, take 1.09 times 0.2.6's time on an AMD EPYC Milan
        // and 1.12 on an AMD EPYC 9B14 (toolkit 0.2.2)
        wipe::wipe_vec(&mut self.l);
        wipe::wipe_vec(&mut self.o_mats);
    }
}

impl Drop for ExpandedSecretKey {
    fn drop(&mut self) {
        // the sizes before the wipe, which empties `L`
        let sizes = self.p1.limbs().map(|p1| (8 * p1.len(), 8 * self.l.len()));
        if wipe::ENABLED {
            self.zeroize();
        }
        // after the wipe, so that a failed allocation in `keep_heap` leaves no secret behind: the
        // fields go back to the allocator after `drop` returns, with the thresholds raised
        if let Some((p1, l)) = sizes {
            key_heap_release(&self.params, NextOp::Sign, p1 + l, p1);
        }
    }
}

#[cfg(feature = "zeroize")]
impl ZeroizeOnDrop for ExpandedSecretKey {}

impl PartialEq for ExpandedSecretKey {
    /// Compares every component, as a decoded key need not be the expansion of its seed, without
    /// an early exit in the secret ones (`subtle`), as [`SecretKey`]'s comparison.
    fn eq(&self, other: &Self) -> bool {
        if self.params != other.params || self.p1 != other.p1 {
            return false;
        }
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        bool::from(
            self.seed.ct_eq(&other.seed)
                & self.o_bytes.ct_eq(&other.o_bytes)
                & self.l().ct_eq(other.l()),
        )
    }
}

impl Eq for ExpandedSecretKey {}

impl ExpandedSecretKey {
    /// Decodes `seed_sk ‖ O ‖ P1 ‖ L` (section 2.1.5, `MAYO.ExpandSK`). Every byte string of the
    /// right length is accepted, as by the reference's `MAYO.Sign`: whether the components belong
    /// together is not checked (see [`Self::is_consistent`]).
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.esk_bytes())?;
        let p = params;
        let (seed_bytes, rest) = bytes.split_at(p.sk_seed_bytes());
        let (o_bytes, rest) = rest.split_at(p.o_bytes());
        let (p1_bytes, l_bytes) = rest.split_at(p.p1_bytes());
        let mvl = p.m_vec_limbs();
        let mut seed = [0u8; SK_SEED_BYTES_MAX];
        seed[..seed_bytes.len()].copy_from_slice(seed_bytes);
        let mut o = vec![0u8; p.v() * p.o()];
        gf16::decode(o_bytes, &mut o);
        // `P1` and `L` in whole limbs, as the expansion makes them, or `P1` packed where the
        // expansion keeps it packed
        let limbs = || {
            let (p1_len, l_len) = (triangle(p.v()) * mvl, p.v() * p.o() * mvl);
            let heap = KeyHeap::before(p, NextOp::Sign, 8 * (p1_len + l_len), 8 * p1_len);
            with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => {
                // `P1`, public and written whole, without zeroing: glibc clears a block of its
                // heap, which a block mapped afresh, as 0.2.7's, did not need (4.7 % of MAYO_1's
                // first decoding). `L` zeroed, first where the key takes the threshold of `mmap`
                // or more ([`KeyHeap`]): where its `calloc` grows the heap glibc does not clear the
                // fresh pages, and with `P1` first MAYO_1's first decoding and drop took 1.08
                // times 0.2.7's time against 0.98 on an AMD EPYC 9B14. After `P1` for smaller keys:
                // MAYO_2's first decoding took 1.00 times 0.2.7's time there against 1.10 with
                // `L` first, and on an AMD EPYC Milan 1.05 either way, where its second decoding
                // took 0.40 against 0.90 (2026-12-19).
                let small = 8 * (p1_len + l_len) < MMAP_THRESHOLD;
                let mut l = if small { Vec::new() } else { vec![0u64; l_len] };
                let mut p1 = Vec::with_capacity(p1_len / L);
                gf16::unpack_m_vecs_into::<L, MB>(p1_bytes, &mut p1);
                if small {
                    l = vec![0u64; l_len];
                }
                drop(heap);
                gf16::unpack_m_vecs::<L, MB>(l_bytes, mvecs_mut::<L>(&mut l));
                (P1Store::Limbs(p1.into_flattened()), l)
            })
        };
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let (p1, l) = if packed_layout(p) {
            let mut l = vec![0u64; p.v() * p.o() * mvl];
            let packed = with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => {
                gf16::unpack_m_vecs::<L, MB>(l_bytes, mvecs_mut::<L>(&mut l));
                let mut packed = Vec::with_capacity(p1_bytes.len() + avx2::packed_slack::<L>(MB));
                packed.extend_from_slice(p1_bytes);
                packed.resize(p1_bytes.len() + avx2::packed_slack::<L>(MB), 0);
                packed
            });
            (P1Store::Packed(packed), l)
        } else {
            limbs()
        };
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let (p1, l) = limbs();
        // the bytes of `O` after the buffers, as 0.3.0 had them: freed first on drop, into glibc's
        // cache of small chunks, they keep the buffers from the top of the heap, which then is not
        // trimmed (MAYO_2's first decoding and drop took 1.14 times 0.2.7's time with them first)
        Ok(Self {
            params: *p,
            seed,
            o_bytes: o_bytes.to_vec(),
            o_mats: o_matrices(p, &o),
            o,
            p1,
            l,
        })
    }

    /// The encoding `seed_sk ‖ O ‖ P1 ‖ L`, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        let p = &self.params;
        let mut out = SecretBytes::new(vec![0u8; p.esk_bytes()]);
        let (seed, rest) = out.split_at_mut(p.sk_seed_bytes());
        let (o_bytes, rest) = rest.split_at_mut(p.o_bytes());
        let (p1, l) = rest.split_at_mut(p.p1_bytes());
        seed.copy_from_slice(&self.seed[..p.sk_seed_bytes()]);
        o_bytes.copy_from_slice(&self.o_bytes);
        with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => {
            match &self.p1 {
                P1Store::Limbs(limbs) => gf16::pack_m_vecs::<L, MB>(mvecs::<L>(limbs), p1),
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                P1Store::Packed(packed) => p1.copy_from_slice(&packed[..p1.len()]),
            }
            gf16::pack_m_vecs::<L, MB>(mvecs::<L>(self.l()), l);
        });
        out
    }

    /// The secret seed `seed_sk`.
    pub fn seed(&self) -> &[u8] {
        &self.seed[..self.params.sk_seed_bytes()]
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Whether `O`, `P1` and `L` are those the seed expands to.
    pub fn is_consistent(&self) -> bool {
        SecretKey {
            params: self.params,
            seed: self.seed,
        }
        .expand()
            == *self
    }

    /// Signs `msg`: ONE call of `rng.fill_bytes` for the randomizer `R` of `salt_bytes` bytes,
    /// then [`Self::sign_with_randomness`].
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if every counter gives a system of rank below `m`.
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let mut r = wipe::Secret::new([0u8; SK_SEED_BYTES_MAX]);
        let len = self.params.salt_bytes();
        rng.fill_bytes(&mut r[..len]);
        self.sign_with_randomness(msg, &r[..len])
    }

    /// Signs `msg` with the randomizer `R` of `salt_bytes` bytes (`MAYO.Sign`,
    /// `mayo_sign_signature_esk`): the signature of [`SecretKey::sign_with_randomness`] with the
    /// same seed, `msg` and `R`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] if `R` does not have `salt_bytes` bytes, [`Error::SigningFailed`]
    /// if every counter gives a system of rank below `m`.
    pub fn sign_with_randomness(&self, msg: &[u8], r: &[u8]) -> Result<Signature, Error> {
        check_length(r, self.params.salt_bytes())?;
        let signature = self.sign_inner(msg, r);
        wipe::wipe_stack_after::<STACK_WIPE>();
        signature
    }

    #[inline(never)]
    fn sign_inner(&self, msg: &[u8], r: &[u8]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let p = &self.params;
        with_shape!(p, [
            L = m_vec_limbs, MB = m_bytes, VL = v_limbs, W = row_words,
            K = k, O = o, R = m_vec_regs, R4 = m_vec_regs32, KP = k_pairs, OP = o_pairs,
        ] => {
            let p1 = self.p1.view();
            sign_core::<L, MB, VL, W, K, O, R, R4, KP, OP>(p, self.seed(), &self.o, self.kept_o_mats(), p1, self.l(), true, msg, r)
        })
    }
}

#[cfg(test)]
thread_local! {
    /// The attempts of the signatures of this thread, for the tests.
    static ATTEMPTS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// How the attempts of signing multiply: with the tables of `O` and of `V` on a vector backend, or
/// with their masks in the portable products.
enum SignProducts<'a, const K: usize, const O: usize, const KP: usize, const OP: usize> {
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    Neon {
        ot: wipe::SecretVec<[[u8; 16]; OP]>,
        vt: wipe::SecretVec<[[u8; 16]; KP]>,
    },
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2 {
        simd: avx2::Avx2,
        ot: wipe::SecretVec<[[u8; 16]; OP]>,
        vt: wipe::SecretVec<[[u8; 16]; KP]>,
    },
    /// The matrices of `O` and the room for those of `V` and for `P1 Vᵀ` (`gfni::SignState`).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Gfni {
        simd: gfni::Gfni,
        state: gfni::SignState<'a, KP, OP>,
    },
    #[cfg_attr(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ),
        allow(dead_code)
    )]
    /// The masks of `O`, and of `V` in the order of `Vᵀ` ([`matrix::masks_transposed`]).
    Portable {
        om: wipe::SecretVec<gf16::Masks>,
        vt: wipe::SecretVec<gf16::Masks>,
        /// The lifetime of the matrices of `O` that the GFNI state borrows, for every target.
        kept: core::marker::PhantomData<&'a [u64]>,
    },
}

impl<'a, const K: usize, const O: usize, const KP: usize, const OP: usize>
    SignProducts<'a, K, O, KP, OP>
{
    /// The tables of `O` for the backend of this target and processor, or its masks. `kept`: the
    /// matrices of `O` of an expanded key on GFNI (`ExpandedSecretKey::o_mats`), if it has them.
    #[allow(unreachable_code, unused_variables)]
    fn new(p: &Params, o: &[u8], kept: Option<&'a [u64]>) -> Self {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ))]
        return Self::Neon {
            ot: neon::o_multabs::<OP>(p, o),
            vt: wipe::SecretVec::with_capacity(p.v()),
        };
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(simd) = gfni::detect() {
            return Self::Gfni {
                simd,
                state: match kept {
                    Some(os) => gfni::SignState::with_matrices(simd, os),
                    None => gfni::SignState::new(simd, p, o),
                },
            };
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(simd) = avx2::detect() {
            return Self::Avx2 {
                simd,
                ot: avx2::o_multabs::<OP>(simd, p, o),
                vt: wipe::SecretVec::with_capacity(p.v()),
            };
        }
        Self::Portable {
            om: wipe::SecretVec::from_vec(matrix::masks(o)),
            vt: wipe::SecretVec::from_vec(vec![gf16::Masks::default(); p.k() * p.v()]),
            kept: core::marker::PhantomData,
        }
    }

    /// Whether the portable products run, which need `P1ᵀ Vᵀ` apart.
    fn is_portable(&self) -> bool {
        matches!(self, Self::Portable { .. })
    }

    /// The buffers of an attempt: the GFNI backend keeps `P1 Vᵀ` in its own state and stores every
    /// m-vector of `M` and `V P1 Vᵀ` before adding to it.
    fn buffers(&self, p: &Params, use_l: bool) -> matrix::SignBuffers {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if matches!(self, Self::Gfni { .. }) {
            return matrix::SignBuffers::without_pv(p);
        }
        matrix::SignBuffers::new(p, use_l, self.is_portable())
    }

    /// `M` and `V P Vᵀ` of one attempt into `buf`, with the vinegar vectors `vdec`.
    #[allow(clippy::too_many_arguments, unused_variables)]
    fn m_and_vpv<const L: usize, const MB: usize, const R: usize, const R4: usize>(
        &mut self,
        p: &Params,
        p1: P1View<'_>,
        p2_or_l: &[[u64; L]],
        use_l: bool,
        vdec: &[u8],
        lambda: &[[u64; L]],
        buf: &mut matrix::SignBuffers,
    ) {
        // P1 is packed only where the AVX2 or the GFNI products run ([`packed_layout`]). Elsewhere,
        // which is not reached, it goes into whole limbs first
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let unpacked;
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let p1 = match p1 {
            P1View::Packed(bytes) if matches!(self, Self::Avx2 { .. }) => {
                let p1 = avx2::P1::Packed(bytes);
                return self.m_and_vpv_avx2::<L, R4>(p, p1, p2_or_l, use_l, vdec, lambda, buf);
            }
            P1View::Packed(bytes) if matches!(self, Self::Gfni { .. }) => {
                let p1 = avx2::P1::Packed(bytes);
                return self.m_and_vpv_gfni::<L, R4>(p, p1, p2_or_l, use_l, vdec, lambda, buf);
            }
            P1View::Packed(bytes) => {
                let mut v = Vec::with_capacity(triangle(p.v()));
                gf16::unpack_m_vecs_into::<L, MB>(&bytes[..p.p1_bytes()], &mut v);
                unpacked = v;
                &unpacked[..]
            }
            P1View::Limbs(p1) => mvecs::<L>(p1),
        };
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let P1View::Limbs(p1) = p1;
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let p1 = mvecs::<L>(p1);
        match self {
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                not(quadric_mayo_backend = "portable")
            ))]
            Self::Neon { ot, vt } => {
                neon::v_multabs::<KP>(p, vdec, vt);
                neon::m_and_vpv::<L, R, KP, OP>(p, p1, p2_or_l, use_l, ot, vt, lambda, buf);
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx2 { .. } => {
                let p1 = avx2::P1::Limbs(p1);
                self.m_and_vpv_avx2::<L, R4>(p, p1, p2_or_l, use_l, vdec, lambda, buf);
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Gfni { .. } => {
                let p1 = avx2::P1::Limbs(p1);
                self.m_and_vpv_gfni::<L, R4>(p, p1, p2_or_l, use_l, vdec, lambda, buf);
            }
            Self::Portable { om, vt, .. } => {
                matrix::masks_transposed(vdec, K, vt);
                matrix::m_and_vpv::<L, K, O>(p, p1, p2_or_l, use_l, om, vt, lambda, buf);
            }
        }
    }

    /// [`Self::m_and_vpv`] on AVX2.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[allow(clippy::too_many_arguments)]
    fn m_and_vpv_avx2<const L: usize, const R4: usize>(
        &mut self,
        p: &Params,
        p1: avx2::P1<'_, L>,
        p2_or_l: &[[u64; L]],
        use_l: bool,
        vdec: &[u8],
        lambda: &[[u64; L]],
        buf: &mut matrix::SignBuffers,
    ) {
        if let Self::Avx2 { simd, ot, vt } = self {
            avx2::v_multabs::<KP>(*simd, p, vdec, vt);
            avx2::m_and_vpv::<L, R4, KP, OP>(*simd, p, p1, p2_or_l, use_l, ot, vt, lambda, buf);
        }
    }

    /// The linear system of an attempt and a solution of it into `x`, or `false` if `A` has rank
    /// below `m`: on GFNI `A` with `y − A r` in its last column (`gfni::compute_a`), elsewhere
    /// `A` ([`matrix::compute_a`]) and then [`solve::sample_solution`].
    fn solve<const L: usize, const W: usize>(
        &mut self,
        p: &Params,
        buf: &mut matrix::SignBuffers,
        y: &[u8],
        r: &[u8],
        a: &mut [u8],
        x: &mut [u8],
    ) -> bool {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Self::Gfni { simd, state } = self {
            gfni::compute_a::<L, KP, OP>(*simd, p, mvecs::<L>(&buf.m), y, r, state, a);
            return solve::sample_solution_prepared::<W>(p, a, r, x);
        }
        matrix::compute_a(p, mvecs_mut::<L>(&mut buf.m), a);
        solve::sample_solution::<W>(p, a, y, r, x)
    }

    /// The vectors of the signature, `s_i = (v_i + O x_i) ‖ x_i`, into `s`: on GFNI from the
    /// matrices of `O` (`gfni::signature_vectors`), elsewhere from the columns of `O` with their
    /// multiples ([`matrix::o_columns`], [`matrix::o_times_x`]).
    fn vectors<const VL: usize>(&self, p: &Params, o: &[u8], x: &[u8], vdec: &[u8], s: &mut [u8]) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Self::Gfni { simd, state } = self {
            gfni::signature_vectors::<KP, OP>(*simd, p, state, x, vdec, s);
            return;
        }
        let (n, v, od) = (p.n(), p.v(), p.o());
        let ocols = matrix::o_columns::<VL>(p, o);
        for i in 0..p.k() {
            let xi = &x[i * od..(i + 1) * od];
            let ox = wipe::Secret::new(matrix::o_times_x(&ocols, xi));
            let si = &mut s[i * n..(i + 1) * n];
            // the elements of O x_i, a vector at a time, then v_i added
            gf16::decode_limbs(&ox[..], &mut si[..v]);
            gf16::xor_bytes(&mut si[..v], &vdec[i * v..][..v]);
            si[v..].copy_from_slice(xi);
        }
    }

    /// [`Self::m_and_vpv`] on the GFNI backend.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[allow(clippy::too_many_arguments)]
    fn m_and_vpv_gfni<const L: usize, const R4: usize>(
        &mut self,
        p: &Params,
        p1: avx2::P1<'_, L>,
        p2_or_l: &[[u64; L]],
        use_l: bool,
        vdec: &[u8],
        lambda: &[[u64; L]],
        buf: &mut matrix::SignBuffers,
    ) {
        if let Self::Gfni { simd, state } = self {
            let (m, vpv) = (mvecs_mut::<L>(&mut buf.m), mvecs_mut::<L>(&mut buf.vpv));
            gfni::m_and_vpv::<L, R4, K, O, KP, OP>(
                *simd, p, p1, p2_or_l, use_l, state, vdec, lambda, m, vpv,
            );
        }
    }
}

/// `MAYO.Sign` (`sign_signature_internal`) for a key that holds `L` (`use_l`) or `P2`, with the
/// sizes of the parameter set as constants ([`with_shape`]): `L` limbs and `MB` bytes an m-vector,
/// `VL` limbs a vector of `v` elements, `W` words a row of the linear system, `K` and `O` the
/// shapes of the portable products, and for the vector backends `R` and `R4` loads an m-vector
/// (NEON, AVX2), `KP` and `OP` tables `k` and `o` scalars.
#[allow(clippy::too_many_arguments)]
fn sign_core<
    const L: usize,
    const MB: usize,
    const VL: usize,
    const W: usize,
    const K: usize,
    const O: usize,
    const R: usize,
    const R4: usize,
    const KP: usize,
    const OP: usize,
>(
    p: &Params,
    seed: &[u8],
    o: &[u8],
    o_mats: Option<&[u64]>,
    p1: P1View<'_>,
    p2_or_l: &[u64],
    use_l: bool,
    msg: &[u8],
    r: &[u8],
) -> Result<Signature, Error> {
    let (n, k, v, od) = (p.n(), p.k(), p.v(), p.o());
    let mut digest_buf = [0u8; 64];
    let digest = &mut digest_buf[..p.digest_bytes()];
    shake256(&[msg], digest);
    let mut salt = vec![0u8; p.salt_bytes()];
    shake256(&[digest, r, seed], &mut salt);
    // the salt is published with the signature (the reference marks it public, too)
    ctgrind::public(&mut salt[..]);
    let (t, lambda) = target_and_lambda::<L, MB>(p, digest, &salt);

    // V = SHAKE256(digest ‖ salt ‖ seed_sk ‖ ctr): k vinegar vectors, then r
    let mut h = Shake256::default();
    h.update(digest);
    h.update(&salt);
    h.update(seed);
    // the tables of O and of V (vector backends), or their masks (portable)
    let mut products = SignProducts::<K, O, KP, OP>::new(p, o, o_mats);
    let mut buf = products.buffers(p, use_l);
    let cols = k * od + 1;
    // the secret bytes of the attempts in one buffer, one allocation and one wipe on drop in place
    // of seven: the bytes of V and r, V decoded, the linear system, y, r, its solution and the
    // vectors of the signature. Allocated here and not in side-channel-toolkit's
    // `Scratch::zeroed`, which is not inlined: with its frame between this one and the
    // allocator's, signing reached 128 to 176 bytes deeper into the stack on AArch64 macOS
    // (2026-12-11).
    let lens = [
        k * p.v_bytes() + p.r_bytes(),
        k * v,
        p.m() * cols,
        p.m(),
        k * od,
        k * od + 1,
        k * n,
    ];
    let mut scratch = wipe::Scratch::from_vec(vec![0u8; lens.iter().sum()]);
    let (vbytes, rest) = scratch.split_at_mut(lens[0]);
    let (vdec, rest) = rest.split_at_mut(lens[1]);
    let (a, rest) = rest.split_at_mut(lens[2]);
    let (y, rest) = rest.split_at_mut(lens[3]);
    let (rand, rest) = rest.split_at_mut(lens[4]);
    let (x, s) = rest.split_at_mut(lens[5]);
    for ctr in 0..MAX_ATTEMPTS {
        let mut hv = h.clone();
        // MAX_ATTEMPTS = 256: the counter is one byte
        hv.update(&[ctr as u8]);
        hv.finalize_xof().read(vbytes);
        #[cfg(test)]
        ATTEMPTS.with(|a| a.set(a.get() + 1));
        for (i, vi) in vdec.chunks_exact_mut(v).enumerate() {
            gf16::decode(&vbytes[i * p.v_bytes()..], vi);
        }
        let p2_or_l = mvecs::<L>(p2_or_l);
        let lambda = mvecs::<L>(&lambda);
        products.m_and_vpv::<L, MB, R, R4>(p, p1, p2_or_l, use_l, vdec, lambda, &mut buf);
        matrix::compute_rhs(p, mvecs_mut::<L>(&mut buf.vpv), &t, y);
        gf16::decode(&vbytes[k * p.v_bytes()..], rand);
        if !products.solve::<L, W>(p, &mut buf, y, rand, a, x) {
            continue;
        }
        // s_i = (v_i + O x_i) ‖ x_i
        products.vectors::<VL>(p, o, x, vdec, s);
        let mut packed = vec![0u8; (k * n).div_ceil(2)];
        gf16::encode(s, &mut packed);
        return Ok(Signature { s: packed, salt });
    }
    Err(Error::SigningFailed)
}

/// A compact public key `seed_pk ‖ P3` (`cpk`), the public key of the NIST API.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    params: Params,
    pk_seed: [u8; PK_SEED_BYTES],
    /// `P3` as encoded, `o(o+1)/2` m-vectors of `m/2` bytes.
    p3: Vec<u8>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("params", &self.params.name())
            .field("pk_seed", &self.pk_seed)
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Decodes `seed_pk ‖ P3`. Every byte string of the right length is a key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.cpk_bytes())?;
        let (seed, p3) = bytes.split_at(PK_SEED_BYTES);
        Ok(Self {
            params: *params,
            pk_seed: seed.try_into().expect("16 bytes"),
            p3: p3.to_vec(),
        })
    }

    /// The encoding `seed_pk ‖ P3`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.cpk_bytes());
        out.extend_from_slice(&self.pk_seed);
        out.extend_from_slice(&self.p3);
        out
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The public seed.
    pub fn pk_seed(&self) -> &[u8; PK_SEED_BYTES] {
        &self.pk_seed
    }

    /// The expanded public key (`MAYO.ExpandPK`): `P1 ‖ P2` from the seed, then `P3`.
    pub fn expand(&self) -> ExpandedPublicKey {
        let p = &self.params;
        with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => {
            let limbs = || {
                let (n1, n2) = (triangle(p.v()) * L, p.v() * p.o() * L);
                let heap = KeyHeap::before(p, NextOp::Verify, 8 * (n1 + n2), 8 * n1);
                let (p1, p2) = expand_p1_p2::<L, MB>(p, &self.pk_seed);
                drop(heap);
                P12::Limbs { p1, p2 }
            };
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let p12 = if packed_layout(p) {
                P12::Packed(expand_p1_p2_packed::<L>(p, &self.pk_seed))
            } else {
                limbs()
            };
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let p12 = limbs();
            // `P3` after the buffers, as 0.3.0 had it: freed last on drop, into glibc's cache of
            // small chunks, it keeps them from the top of the heap, which then is not trimmed
            let mut p3 = Vec::with_capacity(triangle(p.o()));
            gf16::unpack_m_vecs_into::<L, MB>(&self.p3, &mut p3);
            ExpandedPublicKey {
                params: *p,
                p12,
                p3: p3.into_flattened(),
            }
        })
    }

    /// Verifies a signature (`crypto_sign_verify`), expanding the key first. A verifier of many
    /// signatures expands once and keeps the [`ExpandedPublicKey`].
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        self.expand().verify(msg, sig)
    }
}

/// An expanded public key `P1 ‖ P2 ‖ P3` (`epk`).
#[derive(Clone, PartialEq, Eq)]
pub struct ExpandedPublicKey {
    params: Params,
    p12: P12,
    p3: Vec<u64>,
}

impl Drop for ExpandedPublicKey {
    fn drop(&mut self) {
        if let Some((p1, p2)) = self.p12.as_limbs() {
            let (p1, p2) = (8 * p1.len(), 8 * p2.len());
            key_heap_release(&self.params, NextOp::Verify, p1 + p2, p1);
        }
    }
}

/// `P1` and `P2` of an expanded public key, as the verification of this processor reads them.
#[derive(Clone, PartialEq, Eq)]
enum P12 {
    /// `P1` and `P2`, each m-vector in `L` whole limbs, its padding zero, in two buffers
    /// ([`KeyHeap`]), where MAYO-C's expanded key holds them in one.
    Limbs { p1: Vec<u64>, p2: Vec<u64> },
    /// The bytes of `P1 ‖ P2` as the stream of AES-128-CTR gives them, `MB` bytes an m-vector, then
    /// the zero bytes that the products read past the last one (`avx2::packed_slack`): where an
    /// m-vector has padding (MAYO_3 and MAYO_5) and the processor AVX2, whose products read the
    /// m-vectors in place, as MAYO-C's `PINV`. The expansion is then the stream alone.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Packed(Vec<u8>),
}

impl P12 {
    /// `P1` and `P2` in whole limbs, where the key keeps them so.
    fn as_limbs(&self) -> Option<(&[u64], &[u64])> {
        match self {
            Self::Limbs { p1, p2 } => Some((p1, p2)),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Packed(_) => None,
        }
    }
}

/// `P1` of an expanded secret key, as the products of signing on this processor read it.
#[derive(Clone)]
enum P1Store {
    /// Each m-vector in `L` whole limbs, its padding zero, `L` apart ([`KeyHeap`]).
    Limbs(Vec<u64>),
    /// The `MB` bytes of each m-vector as the stream gives them, then `avx2::packed_slack` zero
    /// bytes, where [`packed_layout`] holds.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Packed(Vec<u8>),
}

/// `P1`, which is public: `L` is compared apart, without an early exit ([`ExpandedSecretKey`]'s
/// comparison).
impl PartialEq for P1Store {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Limbs(a), Self::Limbs(b)) => a == b,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            (Self::Packed(a), Self::Packed(b)) => a == b,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            _ => false,
        }
    }
}

impl Eq for P1Store {}

impl P1Store {
    /// `P1` in whole limbs, where the key keeps it so.
    fn limbs(&self) -> Option<&[u64]> {
        match self {
            Self::Limbs(p1) => Some(p1),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Packed(_) => None,
        }
    }

    fn view(&self) -> P1View<'_> {
        match self {
            Self::Limbs(p1) => P1View::Limbs(p1),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Packed(bytes) => P1View::Packed(bytes),
        }
    }
}

/// `P1` as signing reads it: from an expanded secret key ([`P1Store`]) or expanded for one
/// signature.
#[derive(Clone, Copy)]
enum P1View<'a> {
    Limbs(&'a [u64]),
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Packed(&'a [u8]),
}

/// `P1` packed and `P2` in whole limbs, from one pass of the stream: the products of key
/// generation and of the secret key read `P1` in place and accumulate into `P2`, as MAYO-C's
/// `expand_P1_P2` with `keep_p2_packed = 0`. `P1` keeps the slack that its readers need, zeroed.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn expand_p1_packed_p2<const L: usize, const MB: usize>(
    p: &Params,
    pk_seed: &[u8; PK_SEED_BYTES],
) -> (Vec<u8>, Vec<u64>) {
    let (packed, p2) = expand_p1_packed_p2_vecs::<L, MB>(p, pk_seed);
    (packed, p2.into_flattened())
}

/// [`expand_p1_packed_p2`] with `P2` as m-vectors, for key generation's whole `P1` and `P2`
/// ([`matrix::WholeRows`]). Not inlined: `tools/doit` reads it with the functions of public data.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(never)]
fn expand_p1_packed_p2_vecs<const L: usize, const MB: usize>(
    p: &Params,
    pk_seed: &[u8; PK_SEED_BYTES],
) -> (Vec<u8>, Vec<[u64; L]>) {
    let mut packed = expand_p1_p2_packed::<L>(p, pk_seed);
    let (n1, n2) = (triangle(p.v()) * MB, p.v() * p.o() * MB);
    let mut p2 = Vec::with_capacity(p.v() * p.o());
    gf16::unpack_m_vecs_into::<L, MB>(&packed[n1..n1 + n2], &mut p2);
    let slack = avx2::packed_slack::<L>(MB);
    packed.truncate(n1 + slack);
    packed[n1..].fill(0);
    (packed, p2)
}

/// Whether expanded public keys keep `P1 ‖ P2` packed ([`P12::Packed`]): where an m-vector has
/// padding and the products of verification run on AVX2, detected at run time as theirs.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn packed_layout(p: &Params) -> bool {
    p.m_bytes() < 8 * p.m_vec_limbs() && avx2::detect().is_some()
}

/// `P1 ‖ P2` packed ([`P12::Packed`]): the `MB` bytes of the m-vectors as the stream gives them,
/// then the zero slack.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn expand_p1_p2_packed<const L: usize>(p: &Params, pk_seed: &[u8; PK_SEED_BYTES]) -> Vec<u8> {
    let mb = p.m_bytes();
    let len = (triangle(p.v()) + p.v() * p.o()) * mb;
    let slack = avx2::packed_slack::<L>(mb);
    let mut out = Vec::with_capacity(len + slack);
    let mut ctr = prng::Ctr::new(pk_seed, &[0u8; 16]);
    ctr.fill_uninit(&mut out.spare_capacity_mut()[..len]);
    // SAFETY: the stream wrote the first `len` bytes, inside the capacity.
    unsafe { out.set_len(len) };
    out.resize(len + slack, 0);
    out
}

impl core::fmt::Debug for ExpandedPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandedPublicKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl ExpandedPublicKey {
    /// Decodes `P1 ‖ P2 ‖ P3` (section 2.1.5, `MAYO.ExpandPK`). Every byte string of the right
    /// length is a key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.epk_bytes())?;
        let p = params;
        let (b1, rest) = bytes.split_at(p.p1_bytes());
        let (b2, b3) = rest.split_at(p.p2_bytes());
        with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => {
            let unpack = |bytes: &[u8]| {
                let mut vecs = Vec::with_capacity(bytes.len() / MB);
                gf16::unpack_m_vecs_into::<L, MB>(bytes, &mut vecs);
                vecs.into_flattened()
            };
            // P1 and P2 in whole limbs
            let limbs = || {
                let (n1, n2) = (b1.len() / MB, b2.len() / MB);
                let heap = KeyHeap::before(p, NextOp::Verify, 8 * L * (n1 + n2), 8 * L * n1);
                let (mut v1, mut v2) = (Vec::with_capacity(n1), Vec::with_capacity(n2));
                drop(heap);
                gf16::unpack_m_vecs_into::<L, MB>(b1, &mut v1);
                gf16::unpack_m_vecs_into::<L, MB>(b2, &mut v2);
                P12::Limbs { p1: v1.into_flattened(), p2: v2.into_flattened() }
            };
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let p12 = if packed_layout(p) {
                let len = b1.len() + b2.len();
                let mut packed = Vec::with_capacity(len + avx2::packed_slack::<L>(MB));
                packed.extend_from_slice(b1);
                packed.extend_from_slice(b2);
                packed.resize(len + avx2::packed_slack::<L>(MB), 0);
                P12::Packed(packed)
            } else {
                limbs()
            };
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let p12 = limbs();
            Ok(Self {
                params: *p,
                p12,
                p3: unpack(b3),
            })
        })
    }

    /// The encoding `P1 ‖ P2 ‖ P3`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let p = &self.params;
        let mut out = vec![0u8; p.epk_bytes()];
        let (b1, rest) = out.split_at_mut(p.p1_bytes());
        let (b2, b3) = rest.split_at_mut(p.p2_bytes());
        with_shape!(p, [L = m_vec_limbs, MB = m_bytes] => {
            match &self.p12 {
                P12::Limbs { p1, p2 } => {
                    gf16::pack_m_vecs::<L, MB>(mvecs::<L>(p1), b1);
                    gf16::pack_m_vecs::<L, MB>(mvecs::<L>(p2), b2);
                }
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                P12::Packed(packed) => {
                    b1.copy_from_slice(&packed[..b1.len()]);
                    b2.copy_from_slice(&packed[b1.len()..][..b2.len()]);
                }
            }
            gf16::pack_m_vecs::<L, MB>(mvecs::<L>(&self.p3), b3);
        });
        out
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Verifies a signature (`MAYO.Verify`, `mayo_verify_epk`).
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        let p = &self.params;
        if sig.s.len() != (p.k() * p.n()).div_ceil(2) || sig.salt.len() != p.salt_bytes() {
            return false;
        }
        with_shape!(p, [L = m_vec_limbs, MB = m_bytes, K = k, R = m_vec_regs, R4 = m_vec_regs32, KP = k_pairs, N = n, V = v, O = o] => {{
            const KK: usize = K * K;
            self.verify_core::<L, MB, K, R, R4, KP, N, V, O, KK>(msg, sig)
        }})
    }

    fn verify_core<
        const L: usize,
        const MB: usize,
        const K: usize,
        const R: usize,
        const R4: usize,
        const KP: usize,
        const N: usize,
        const V: usize,
        const O: usize,
        const KK: usize,
    >(
        &self,
        msg: &[u8],
        sig: &Signature,
    ) -> bool {
        let p = &self.params;
        let mut digest_buf = [0u8; 64];
        let digest = &mut digest_buf[..p.digest_bytes()];
        shake256(&[msg], digest);
        let m = p.m();
        let mut s_buf = [0u8; S_MAX];
        let s = &mut s_buf[..p.k() * p.n()];
        gf16::decode_public(&sig.s, s);
        let p3 = mvecs::<L>(&self.p3);
        // MAYO_2 on AVX2: the products with the dimensions fixed at compile time, and `t`, Λ and
        // `S P Sᵀ` on the stack, the products' own buffers too (on GFNI, `gfni::sps` keeps `P S`
        // on the heap)
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if avx2::fixed_shape::<L, KP>()
            && MB == 8 * L
            && let (Some((p1, p2)), Some(simd)) = (self.p12.as_limbs(), avx2::detect())
        {
            let mut t = [0u8; M_MAX];
            let mut lambda = [const { core::mem::MaybeUninit::<[u64; L]>::uninit() }; N];
            let lambda =
                target_and_lambda_into::<L>(p, digest, &sig.salt, &mut t[..m], &mut lambda);
            let mut sps = [[0u64; L]; KK];
            let (p1, p2) = (mvecs::<L>(p1), mvecs::<L>(p2));
            match gfni::detect() {
                Some(gfni) => {
                    let p12 = avx2::P12::Limbs(p1, p2);
                    gfni::sps::<L, R4, K, KP>(gfni, p, p12, p3, s, lambda, &mut sps);
                }
                None => {
                    avx2::sps_fixed::<L, KP, N, V, O, K, KK>(simd, p1, p2, p3, s, lambda, &mut sps)
                }
            }
            let mut y = [0u8; M_MAX];
            matrix::compute_rhs_public(p, &mut sps, &[0u8; M_MAX][..m], &mut y[..m]);
            return bool::from(y[..m].ct_eq(&t[..m]));
        }
        let (t, lambda) = target_and_lambda::<L, MB>(p, digest, &sig.salt);
        let lambda = mvecs::<L>(&lambda);
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ))]
        let mut sps = {
            let P12::Limbs { p1, p2 } = &self.p12;
            neon::sps::<L, R, KP>(p, mvecs::<L>(p1), mvecs::<L>(p2), p3, s, lambda)
        };
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let mut sps = match (&self.p12, avx2::detect()) {
            (P12::Limbs { p1, p2 }, Some(simd)) => {
                let p12 = avx2::P12::Limbs(mvecs::<L>(p1), mvecs::<L>(p2));
                x86_sps::<L, R4, K, KP>(simd, p, p12, p3, s, lambda)
            }
            (P12::Packed(packed), Some(simd)) => {
                x86_sps::<L, R4, K, KP>(simd, p, avx2::P12::Packed(packed), p3, s, lambda)
            }
            (P12::Limbs { p1, p2 }, None) => {
                matrix::sps::<L, K>(p, mvecs::<L>(p1), mvecs::<L>(p2), p3, s, lambda)
            }
            // not reached: a key is packed only where AVX2 was detected, as it is here
            (P12::Packed(packed), None) => {
                let (p1, p2) = packed[..p.p1_bytes() + p.p2_bytes()].split_at(p.p1_bytes());
                let (mut v1, mut v2) = (Vec::new(), Vec::new());
                gf16::unpack_m_vecs_into::<L, MB>(p1, &mut v1);
                gf16::unpack_m_vecs_into::<L, MB>(p2, &mut v2);
                matrix::sps::<L, K>(p, &v1, &v2, p3, s, lambda)
            }
        };
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                not(quadric_mayo_backend = "portable")
            ),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        let mut sps = {
            let P12::Limbs { p1, p2 } = &self.p12;
            matrix::sps::<L, K>(p, mvecs::<L>(p1), mvecs::<L>(p2), p3, s, lambda)
        };
        let mut y = [0u8; M_MAX];
        matrix::compute_rhs_public(p, &mut sps, &[0u8; M_MAX][..m], &mut y[..m]);
        bool::from(y[..m].ct_eq(&t))
    }
}

/// A signature `(s, salt)`, $`s = (s_0, \dots, s_{k-1}) \in \mathbb{F}_{16}^{kn}`$, encoded
/// `Encode_vec(s) ‖ salt`. Public as a signature, but it can be wiped ([`Zeroize`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    s: Vec<u8>,
    salt: Vec<u8>,
}

impl Zeroize for Signature {
    fn zeroize(&mut self) {
        wipe::wipe_vec(&mut self.s);
        wipe::wipe_vec(&mut self.salt);
    }
}

impl Signature {
    /// Decodes `Encode_vec(s) ‖ salt`. Every byte string of the right length is a signature (`k·n`
    /// is even in every parameter set, so no padding nibble needs checking).
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.sig_bytes())?;
        let (s, salt) = bytes.split_at((params.k() * params.n()).div_ceil(2));
        Ok(Self {
            s: s.to_vec(),
            salt: salt.to_vec(),
        })
    }

    /// The encoding `Encode_vec(s) ‖ salt`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.s.clone();
        out.extend_from_slice(&self.salt);
        out
    }

    /// `Encode_vec(s)`, the `k` vectors of `n` elements, two to a byte.
    pub fn s(&self) -> &[u8] {
        &self.s
    }

    /// The salt.
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stream written into the limbs in place (MAYO_1, MAYO_2) gives the vectors of the
    /// unpacking path.
    #[test]
    fn p1_p2_in_place_is_unpacked() {
        let seed: [u8; PK_SEED_BYTES] = core::array::from_fn(|i| (31 * i + 5) as u8);
        for p in [Params::MAYO_1, Params::MAYO_2] {
            with_shape!(&p, [L = m_vec_limbs, MB = m_bytes] => {
                assert_eq!(MB, 8 * L, "{}", p.name());
                let in_place = expand_p1_p2::<L, MB>(&p, &seed);
                let unpacked = expand_p1_p2_unpacked::<L, MB>(&p, &seed);
                assert_eq!(in_place, unpacked, "{}", p.name());
            });
        }
    }
    /// The rows of the stream of MAYO_1 and MAYO_2 ([`StreamRows`]) are those of the whole `P1` and
    /// `P2`: the pieces of `P1` from every row, of one row, three and all the rest (MAYO_1's from
    /// the second limb of a block where the first entry is odd), and the rows of `P2` one, two and
    /// all at a time, into places never written and into places that hold other values.
    #[test]
    fn stream_rows_are_the_whole_rows() {
        use matrix::KeygenRows;
        let seed: [u8; PK_SEED_BYTES] = core::array::from_fn(|i| (13 * i + 7) as u8);
        for p in [Params::MAYO_1, Params::MAYO_2] {
            with_shape!(&p, [L = m_vec_limbs, MB = m_bytes] => {
                let (name, v, o) = (p.name(), p.v(), p.o());
                let (p1, p2) = expand_p1_p2_vecs::<L, MB>(&p, &seed);
                let mut rows = StreamRows::<L, MB>::new(&p, &seed);
                let mut second_limb = 0;
                for r0 in 0..v {
                    for r1 in [r0 + 1, (r0 + 3).min(v), v] {
                        let (e0, e1) = (matrix::row_start(v, r0), matrix::row_start(v, r1));
                        second_limb += usize::from(e0 * MB % 16 == 8);
                        assert_eq!(rows.p1_limbs(r0, r1), &p1[e0..e1], "{name} P1 {r0}..{r1}");
                    }
                }
                assert_eq!(second_limb > 0, MB % 16 == 8, "{name}");
                for step in [1, 2, v] {
                    for b0 in (0..v).step_by(step) {
                        let b1 = (b0 + step).min(v);
                        let n = (b1 - b0) * o;
                        let mut fresh = Vec::<[u64; L]>::with_capacity(n);
                        rows.p2_rows(b0, b1, &mut fresh.spare_capacity_mut()[..n]);
                        // SAFETY: `p2_rows` wrote a value into each of the n places
                        // (`KeygenRows`'s contract).
                        unsafe { fresh.set_len(n) };
                        assert_eq!(fresh, p2[b0 * o..b1 * o], "{name} P2 {b0}..{b1}");
                        let mut held = vec![[u64::MAX; L]; n];
                        // SAFETY: `MaybeUninit<T>` has the layout of `T`, and `p2_rows` writes
                        // values only (`KeygenRows`'s contract).
                        let places = unsafe {
                            &mut *(core::ptr::from_mut(&mut held[..])
                                as *mut [core::mem::MaybeUninit<[u64; L]>])
                        };
                        rows.p2_rows(b0, b1, places);
                        assert_eq!(held, p2[b0 * o..b1 * o], "{name} P2 {b0}..{b1} over");
                    }
                }
            });
        }
    }

    use crate::kat_support as support;

    /// The systems of MAYO_1 are square (`k·o = m = 80`) and singular about one time in fifteen,
    /// so some of its 100 known-answer vectors need a second counter, and the known answers then
    /// cover the retry. Replays their signatures and counts them.
    #[test]
    fn known_answers_cover_the_retry() {
        let p = Params::MAYO_1;
        let mut retried = 0;
        for (seed, msg) in support::kat_seeds_and_messages() {
            let mut rng = support::NistDrbg::new(&seed);
            let pair = keygen(&p, &mut rng);
            ATTEMPTS.with(|a| a.set(0));
            let sig = pair.secret.sign(&msg, &mut rng).expect("sign");
            if ATTEMPTS.with(|a| a.get()) > 1 {
                retried += 1;
            }
            assert!(pair.public.verify(&msg, &sig));
        }
        eprintln!("MAYO_1 known answers that took more than one attempt: {retried} of 100");
        assert!(retried > 0);
    }

    /// The report names the backend that the dispatch takes: NEON wherever the target has it, GFNI
    /// where the processor has it with AVX-512 and AVX2 (unless built with
    /// `--cfg quadric_mayo_backend="avx2"`), AVX2 where the processor has it (or the target enables
    /// them, without `std`), the portable products otherwise, and always with
    /// `--cfg quadric_mayo_backend="portable"`.
    #[test]
    fn backend_report_follows_the_dispatch() {
        let selected = Backend::selected();
        let forced = cfg!(any(
            quadric_mayo_backend = "portable",
            all(target_arch = "x86_64", quadric_mayo_backend = "sse2")
        ));
        let expected = if forced {
            Backend::Portable
        } else if cfg!(all(target_arch = "aarch64", target_feature = "neon")) {
            Backend::Neon
        } else {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let (avx2, gfni) = (avx2::detect().is_some(), gfni::detect().is_some());
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let (avx2, gfni) = (false, false);
            if gfni {
                Backend::Gfni
            } else if avx2 {
                Backend::Avx2
            } else {
                Backend::Portable
            }
        };
        assert_eq!(selected, expected);
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if !forced {
            use std::arch::is_x86_feature_detected as has;
            let gfni = has!("avx512f") && has!("avx512bw") && has!("avx512vl") && has!("gfni");
            let kept = cfg!(quadric_mayo_backend = "avx2");
            assert_eq!(selected == Backend::Gfni, has!("avx2") && gfni && !kept);
            assert_eq!(selected == Backend::Avx2, has!("avx2") && (!gfni || kept));
        }
        assert_eq!(format!("{selected}"), selected.name());
        assert_eq!(
            [
                Backend::Neon,
                Backend::Avx2,
                Backend::Gfni,
                Backend::Portable
            ]
            .map(Backend::name),
            ["neon", "avx2", "gfni", "portable"]
        );
        eprintln!("backend: {selected}");
    }

    /// The feature `zeroize` reaches side-channel-toolkit, where it decides what wipes by
    /// itself, and nothing else in this repository's builds turns it on.
    #[test]
    fn zeroize_takes_effect_in_side_channel_toolkit() {
        assert_eq!(wipe::ENABLED, cfg!(feature = "zeroize"));
    }

    /// Signing with the compact key (L folded in) and with the expanded key (L held) gives the
    /// same signature, which verifies under both forms of the public key.
    #[test]
    fn compact_and_expanded_signers_agree() {
        for &p in Params::ALL {
            let seed: Vec<u8> = (0..p.sk_seed_bytes()).map(|i| i as u8).collect();
            let pair = keygen_from_seed(&p, &seed).expect("seed");
            let esk = pair.secret.expand();
            assert!(esk.is_consistent());
            let epk = pair.public.expand();
            for (i, msg) in [&b""[..], b"x", &[0x5a; 333]].into_iter().enumerate() {
                let r = vec![i as u8; p.salt_bytes()];
                let compact = pair.secret.sign_with_randomness(msg, &r).expect("sign");
                let expanded = esk.sign_with_randomness(msg, &r).expect("sign");
                assert_eq!(compact, expanded, "{}", p.name());
                assert!(pair.public.verify(msg, &compact));
                assert!(epk.verify(msg, &expanded));
            }
        }
    }

    /// [`STACK_WIPE`] covers the stack that key generation, the expansion of a secret key and both
    /// signers use, with [`STACK_MARGIN`] to spare: the deepest byte that each writes below its
    /// caller, measured by side-channel-toolkit's paint ([`wipe::stack_depth`]), each in a new
    /// thread (a first call in a thread can go deeper), for every parameter set. Only in an
    /// optimized build, and without the feature `zeroize`, whose own overwriting of `STACK_WIPE`
    /// bytes the paint would count:
    /// `cargo test --release -p quadric-mayo --no-default-features --features std --lib
    /// stack_wipe_covers_the_operations -- --nocapture`, which keeps the run-time detection of the
    /// vector backends (`std`) and prints the depths.
    #[test]
    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x"
    ))]
    #[cfg_attr(
        any(debug_assertions, feature = "zeroize"),
        ignore = "a release build without the feature zeroize only: a build with debug assertions \
                  uses more stack, and the stack wipe of zeroize writes STACK_WIPE bytes itself"
    )]
    fn stack_wipe_covers_the_operations() {
        use core::hint::black_box;
        let depth_of = |f: &(dyn Fn() + Sync)| {
            std::thread::scope(|s| s.spawn(|| wipe::stack_depth::<65536>(f)).join().unwrap())
        };
        let mut deepest = 0;
        for &p in Params::ALL {
            let seed = vec![7u8; p.sk_seed_bytes()];
            let pair = keygen_from_seed(&p, &seed).expect("seed");
            let esk = pair.secret.expand();
            let msg = [0x42u8; 32];
            let r = vec![5u8; p.salt_bytes()];
            let depths = [
                (
                    "key generation",
                    depth_of(&|| {
                        drop(black_box(keygen_from_seed(black_box(&p), black_box(&seed))))
                    }),
                ),
                (
                    "the expansion of the secret key",
                    depth_of(&|| drop(black_box(black_box(&pair.secret).expand()))),
                ),
                (
                    "signing with the compact key",
                    depth_of(&|| {
                        drop(black_box(
                            pair.secret.sign_with_randomness(black_box(&msg), &r),
                        ))
                    }),
                ),
                (
                    "signing with the expanded key",
                    depth_of(&|| drop(black_box(esk.sign_with_randomness(black_box(&msg), &r)))),
                ),
            ];
            for (name, depth) in depths {
                std::println!("{} {name}: {depth} bytes", p.name());
                assert!(
                    depth + STACK_MARGIN <= STACK_WIPE,
                    "{} {name}: {depth} bytes of stack, more than {} − {STACK_MARGIN}",
                    p.name(),
                    STACK_WIPE
                );
                deepest = deepest.max(depth);
            }
        }
        std::println!("deepest: {deepest} bytes, of {STACK_WIPE} wiped");
    }

    /// The room that [`stack_wipe_covers_the_operations`] demands below [`STACK_WIPE`]: about a
    /// fifth of it, more than the 520 bytes by which the depth on AArch64 macOS has changed from
    /// run to run. The deepest operation measured 5,688 bytes on x86-64 with AVX2, 5,480 with GFNI
    /// and AVX-512 and 4,352 on AArch64 macOS (2026-12-15, compact signing), so a change that
    /// deepens it by about 968 bytes (1,176 with GFNI, 2,304 on AArch64 macOS) fails the test while
    /// the wipe still covers the stack.
    const STACK_MARGIN: usize = 1536;
}
