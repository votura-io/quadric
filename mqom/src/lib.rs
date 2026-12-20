//! The MQOM signature scheme (MQ on my Mind) of the NIST round-3 specification, version 3.0
//! (August 31, 2026), for its 18 instances, byte compatible with the implementation of the
//! round-3 package:
//!
//! | instances | F, `n = m` | K | N | public key, signature (bytes) |
//! |---|---|---|---|---|
//! | L1-gf2-shorter-ct/ot | GF(2), 160 | GF(2¹⁶) | 4096 / 8192 | 52, 2,492 |
//! | L1-gf16-short-ct/ot | GF(16), 64 | GF(2¹⁶) | 2048 | 64, 2,932 |
//! | L1-gf16-fast-ct/ot | GF(16), 64 | GF(256) | 256 | 64, 3,316 |
//! | L3-gf2-shorter-ct/ot | GF(2), 240 | GF(2¹⁶) | 4096 | 78, 5,932 / 5,890 |
//! | L3-gf16-short-ct/ot | GF(16), 96 | GF(2¹⁶) | 2048 | 96, 6,556 |
//! | L3-gf16-fast-ct/ot | GF(16), 96 | GF(256) | 256 | 96, 7,564 / 7,660 |
//! | L5-gf2-shorter-ct/ot | GF(2), 320 | GF(2¹⁶) | 4096 | 104, 10,836 / 10,804 |
//! | L5-gf16-short-ct/ot | GF(16), 128 | GF(2¹⁶) | 2048 | 128, 12,100 / 11,716 |
//! | L5-gf16-fast-ct/ot | GF(16), 128 | GF(256) | 256 | 128, 13,540 / 13,380 |
//!
//! L1, L3 and L5 are the NIST categories I, III and V. `shorter`, `short` and `fast` trade
//! signature size against time, `ct` (correlated trees) and `ot` (one big tree) are the two
//! variants of the line commitment. The known-answer tests (`tests/kat.rs`) replay the NIST
//! AES-256 CTR DRBG of the package's generator and compare the digests of the keys and the
//! signatures of the 100 vectors of each instance, 1,800 in all, with the package's files.
//!
//! ```
//! use quadric_mqom::{Params, keygen, rand_core::UnwrapErr};
//! use rand::rngs::SysRng;
//!
//! let mut rng = UnwrapErr(SysRng); // the operating system's generator, which panics if it fails
//! let params = Params::L1_GF16_FAST_CT;
//! let pair = keygen(&params, &mut rng); // two requests: x, then mseed_eq
//! let sig = pair.secret.sign(b"message", &mut rng)?; // two requests: mseed, then the salt
//! assert!(pair.public.verify(b"message", &sig));
//! # Ok::<(), quadric_mqom::Error>(())
//! ```
//!
//! # The scheme
//!
//! The secret key is a solution $`x \in F^n`$ of a random MQ system
//! $`f_i(x) = x^\top A_i x + b_i^\top x - y_i`$, whose matrices are expanded from the seed
//! `mseed_eq` of the public key and packed µ at a time into equations over the extension
//! $`K \supseteq F`$. A signature is a zero-knowledge proof of knowledge of x in the
//! threshold-computation-in-the-head framework (a relative of VOLE-in-the-head), made
//! non-interactive by Fiat-Shamir. For each of τ repetitions, a GGM tree of N leaves commits
//! additive shares of x and of a random vector u, which define lines
//! $`P_x(X) = x_0 + x\,X`$ and $`P_u(X) = u_0 + u_1 X`$ over K. The prover sends the batched
//! line $`P_\alpha = P_u + \Gamma \cdot \hat F(P_x)`$ through its hash and its leading
//! coefficient, whose degree is 1 exactly when x solves the system. The challenge, after a
//! proof of work of w bits (grinding), hides one leaf per repetition, and the opening of all the
//! other leaves lets the verifier evaluate the lines at $`r = \omega_{i^*}`$ and recompute
//! $`P_\alpha(r)`$. Seeds are derived, committed and expanded with the block cipher of the
//! category in a Davies-Meyer mode: AES-128, or Rijndael with 256-bit blocks (truncated to 192
//! bits for category III). The hashes are SHAKE-128 (category I) and SHAKE-256.
//!
//! # Pre-signatures
//!
//! Most of a signature does not depend on the message (the commitment and the PIOP). A
//! pre-signature ([`SecretKey::pre_sign`], `PreSign`, section 4.3 of the specification) computes
//! that part ahead of time, and [`SecretKey::finalize_sign`] completes it once the message is
//! known, with the challenge and the opening only. The signature is the one that
//! [`SecretKey::sign_with_randomness`] gives with the same master seed and salt.
//!
//! ```
//! use quadric_mqom::{Params, keygen, rand_core::UnwrapErr};
//! use rand::rngs::SysRng;
//!
//! let mut rng = UnwrapErr(SysRng);
//! let pair = keygen(&Params::L1_GF16_FAST_OT, &mut rng);
//! let presig = pair.secret.pre_sign(&mut rng); // mseed, the salt, then rnd (256 bits)
//! let sig = pair.secret.finalize_sign(presig, b"message")?;
//! assert!(pair.public.verify(b"message", &sig));
//! # Ok::<(), quadric_mqom::Error>(())
//! ```
//!
//! A pre-signature must sign one message at most: two signatures from one pre-signature reveal
//! the secret key. [`SecretKey::finalize_sign`] takes it by value and wipes it, and
//! [`PreSignature`] has no `Clone`. Its bytes are masked by `XOF(sk ‖ rnd)` and may be stored
//! where others read them, as the package's `Sign_Prepare` writes them, and whoever stores them
//! must finalize each one once.
//!
//! # Side channels
//!
//! The block cipher encrypts secret seeds. It runs on the AES instructions where the processor has
//! them (`AESE` and `AESMC` on AArch64, data-independent-time instructions under DIT, and AES-NI on
//! x86-64, with VAES and AVX2 two AES blocks or one Rijndael-256 block a register, with AVX-512
//! four AES blocks, and two keys and two blocks a register where each block has its own key,
//! detected at run time with the feature `std`), Rijndael-256 as two halves with a fixed byte
//! permutation per round. Elsewhere, and with `RUSTFLAGS='--cfg quadric_mqom_backend="portable"'`,
//! it is bitsliced (the "ct64" representation of BearSSL, after the package's `rijndael_ct64`), on
//! AArch64 on NEON and on x86-64 and x86 on SSE2, two states at once, the blocks loaded into and
//! stored from the vector registers, so that on AArch64 no secret moves between general and vector
//! registers by `FMOV` (general), which DIT does not cover. Neither reads a table or branches on
//! the data. Its keys are public (the salt with a tweak, and the seeds of the equations), so the
//! bitsliced key schedule reads the S-box, and on the AES instructions the key schedules run on
//! them (`AESE` or `AESENCLAST` of a state of four equal columns). The products of the public
//! matrices by secret vectors form, for each secret vector, its 256 multiples, from which each
//! public entry selects one: the addresses depend on the public matrices only. With GFNI on x86-64
//! each public entry, broadcast to every lane, multiplies the secret lanes by `VGF2P8MULB` instead,
//! the matrices kept row by row. Signing multiplies x, lifted into K, as one more lane of the τ
//! repetitions. Key generation reads each equation once against planes of masks of x (the bits of
//! the products `x_j·x_k`), by ANDs and XORs, the sums leaving the vector registers by `UMOV`, and
//! with GFNI over GF(16) multiplies it by the lifted products `lift(x_j)·lift(x_k)` by
//! `VGF2P8MULB`. The products of the PIOP run lane by lane over the τ repetitions, on NEON by
//! `PMULL` with the sums reduced once, with AVX2 32 lanes a register by shift and add, with GFNI by
//! `VGF2P8MULB`, elsewhere by shift and add on eight lanes in a word. SHAKE hashes the leaf
//! commitments of four repetitions at once where the processor has AVX2 (Keccak-f\[1600\] on four
//! states, with AVX-512 by `VPTERNLOGQ` and `VPROLQ`), and of two with the SHA-3 instructions of
//! AArch64, and SHAKE of one call is the crate's own on x86-64, x86 and little-endian AArch64 (with
//! the SHA-3 instructions by the two-way permutation, each lane in both halves of its register).
//! The folding of the shares takes no product of secrets (bits, masked constants, and
//! Horner's rule by ξ and ν). The portable configuration above turns the SHA-3 instructions, AVX2
//! and VAES off too. Every other product of secrets is branch-free, on AArch64 a carry-less product
//! in assembly whose instructions are all data-independent-time ones (the compiler's form of shift
//! and add moved operands with `FMOV` (general), which DIT does not cover). In the low-memory mode
//! the products of the PIOP by factors that are the same in every lane broadcast them from memory
//! (`LD1R`) and load and multiply the words of the lanes in assembly, only 128-bit registers
//! passing in and out, and key generation doubles the masks of GF(2¹⁶) by `ST2` of a 128-bit
//! register: the compiler had copied 64-bit vector registers holding secrets by `FMOV` (register),
//! which DIT does not cover either, where its copy of a 128-bit one is `ORR` (vector). In the 12
//! builds of the crate's AArch64 audit (`tools/doit --aarch64`: macOS and Linux with
//! `constant-time`, both memory modes, the release build with the processor's paths and with the
//! portable backend, and one codegen unit with fat LTO, rustc 1.100.1) no instruction outside Arm's
//! list of data-independent-time instructions touches a secret (`docs/side-channels.md` gives the
//! audit). With the feature `constant-time`, key generation, signing and pre-signatures run with
//! Arm's DIT set where the processor has it ([`dit`](side_channel_toolkit::dit)), and secret keys
//! compare without an early exit (on x86-64 and x86 in every build). The grinding works on public
//! values: its number of trials, which the signature shows, depends on nothing secret (spec,
//! section 4.5).
//!
//! On x86-64 and 32-bit x86 no instruction outside Intel's list of data-operand-independent-timing
//! instructions takes a secret in the 52 builds of the crate's audit (`tools/doit`: eight target
//! CPUs of x86-64 and three of i686, with and without `constant-time`, both memory modes, the
//! default CPUs with fat LTO too, Cargo.lock's dependencies): where the compiler took the
//! floating-point twins of integer operations
//! (`VXORPS`, `VSHUFPS` and others), merged shuffles into `VPERMB`, vectorized stores into
//! `VPSCATTERQQ` or fused a shift and a mask into `BEXTR`, the crate gives it single instructions
//! in assembly, keeps the values or the masks in general registers, and on x86-64 and x86 hashes
//! with a SHAKE of its own. `docs/side-channels.md` gives the builds, what the audit does not
//! cover, the allowed moves and the exceptions on public values, and the conditions of Intel's
//! list.
//!
//! The secrets (x, the trees, the shares, the lines) are wiped on drop, and key generation and
//! signing overwrite the stack below their frames, with the feature `zeroize`, on by default
//! ([`wipe`]). The test `tests/ctgrind.rs` runs key generation and signing under Valgrind's
//! Memcheck with every secret marked undefined ([`ctgrind`], the feature `ctgrind`), which then
//! reports each branch and each memory address that depends on a secret. Valgrind runs none of
//! the AVX-512, GFNI and VAES instructions of x86-64 and hides them from the program, so there it
//! checks the AVX2 paths, and the others by their sources and by the audit of their instructions
//! above.
//!
//! # The `signature` crate
//!
//! With the feature `signature`, the keys and signatures implement the traits of the `signature`
//! crate 3.0, re-exported as `quadric_mqom::signature`: `Verifier` for [`PublicKey`],
//! `RandomizedSigner` for [`SecretKey`] and [`KeyPair`], `Keypair` for [`KeyPair`], and
//! `SignatureEncoding` for [`Signature`]. Randomized signing makes the inherent `sign`'s two
//! requests to the generator, so the same generator gives the same signature. There is no
//! deterministic `Signer`: the specification draws the master seed and the salt at random and
//! defines no deterministic signing. A signature decodes from bytes alone when its length belongs
//! to one instance. A `ct` and an `ot` instance share four lengths, and those signatures decode
//! with their instance only ([`Signature::from_bytes`]). The inherent `sign`, `verify` and
//! `to_bytes` keep their names, so the trait methods of those names are called through the trait,
//! as `Verifier::verify(&public, msg, &sig)`.
//!
//! # Backends
//!
//! [`Backend::selected`] tells which code multiplies on this processor: NEON on AArch64, on x86-64
//! GFNI with AVX2, or else AVX2, on processors that have them, and the portable products
//! elsewhere. [`CipherBackend::selected`] tells which code runs the block cipher on the secret
//! seeds: the AES instructions of AArch64, on x86-64 AES-NI, with VAES for runs of blocks (on
//! 512-bit registers with AVX-512 F for those of AES-128 under one key), and the bitsliced code
//! elsewhere. All give the same outputs. `--cfg quadric_mqom_backend="portable"` forces the
//! bitsliced cipher, SHAKE one input at a time (without the SHA-3 instructions of AArch64 and
//! without AVX2) and on x86-64 the portable products, and `"avx2"` keeps the AVX2 paths (VAES on
//! 256-bit registers) on x86-64 processors that have AVX-512 or GFNI. Valgrind hides AVX-512, GFNI
//! and VAES from the program, so under it the crate runs, and reports, its AVX2 products and
//! AES-NI.
//!
//! # `no_std`
//!
//! The crate needs `alloc` and, with the feature `std` (on by default), the standard library,
//! which detects the AES instructions and DIT at run time. Without `std` the crate is `no_std`
//! and uses only what the target enables at compile time, for example with
//! `-C target-feature=+aes` or `-C target-cpu=native`.
//!
//! # The low-memory mode
//!
//! Built with `RUSTFLAGS='--cfg quadric_mqom_memory="low"'`, a configuration of the final build
//! rather than a feature, signing, pre-signatures and verification take a few dozen kilobytes of
//! heap instead of up to a few megabytes, as section 4.2 of the specification describes, and key
//! generation a few kilobytes instead of up to 205. The trees are walked depth first and derived a
//! piece of 32 leaves at a time, each leaf committed, expanded and folded as it comes, the
//! commitments of each repetition absorbed into a sponge of its own, the trees of two repetitions
//! walked together and their sponges in lockstep (AArch64 with the SHA-3 instructions, and x86-64
//! with AVX2, there on 128-bit registers), the openings derived again from the master seed
//! (Algorithms 40 and 42), and the verifier's big tree expanded along the opening (Algorithm 43).
//! The PIOP reads each equation row by row from its PRG and applies it to every repetition at once,
//! the sums of its columns standing in for the products of its rows (with GFNI each entry
//! multiplies the lanes by `VGF2P8MULB`, without the tables of multiples), and reads the batching
//! matrices Γ a row at a time, those of four repetitions at once on AVX2. Key generation reads each
//! equation row by row as well, as the package's memory-efficient key generation does, each row
//! against planes of masks of the bits of x that serve every row (the lift of GF(16) into the
//! extension being a field embedding, the products `x_j·x_k` need no masks of their own). The keys
//! and the signatures are the same bytes, the signatures made more slowly (`docs/low-memory.md`
//! gives the memory and the time of each instance). The completion of a pre-signature is the same
//! in both modes.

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
mod blc;
mod field;
mod ggm;
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod keccak2;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod keccak4;
mod mq;
mod params;
mod piop;
/// Functions for side-channel-toolkit's `ct-asmcheck` (the repository's `tools/sites`), only with
/// `--cfg quadric_mqom_probes`: not part of the API.
#[cfg(quadric_mqom_probes)]
#[doc(hidden)]
pub mod probes;
mod rijndael;
mod secret_bytes;
#[cfg(feature = "signature")]
mod traits;
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
mod x86;
mod xof;
mod xor;

pub use crate::params::Params;
pub use crate::secret_bytes::SecretBytes;
/// `rand_core` 0.10, whose [`CryptoRng`] key generation and signing take, re-exported so that
/// callers can name its traits and wrappers without depending on it.
pub use rand_core;
/// The `signature` crate 3.0, whose traits the keys and signatures implement with the feature
/// `signature` (`RandomizedSigner`, `Verifier`, `Keypair`, `SignatureEncoding`), re-exported so
/// that callers can name them without depending on it.
#[cfg(feature = "signature")]
pub use signature;

#[cfg(not(quadric_mqom_memory = "low"))]
use crate::mq::Equations;
use crate::rijndael::Cipher;
use crate::xof::{domain, hash, xof};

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
    /// The grinding found no valid challenge in 2³² nonces (probability below 2⁻¹⁰⁰⁰, spec
    /// section 2.4.2).
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "input of {actual} bytes, expected {expected}")
            }
            Self::SigningFailed => write!(f, "no valid challenge in 2^32 nonces"),
        }
    }
}

impl core::error::Error for Error {}

/// The code that multiplies on this processor ([`Backend::selected`]): the products of the fields
/// in key generation (the rows of the equations against the masks of x), in signing and
/// pre-signatures (the public matrices by the secret lanes of the τ repetitions, and the products
/// of the lanes of the PIOP) and in verification. Every backend gives the same outputs and runs
/// on secrets without a branch or a memory address that depends on them (see the side channels
/// above). The block cipher, which encrypts the secret seeds, has its own ([`CipherBackend`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Backend {
    /// NEON on AArch64, in every build: the products of the lanes by `PMULL`, eight lanes a
    /// register, the sums reduced once, and key generation's sums of masked rows on 128-bit
    /// registers (on big-endian targets the products of the lanes only). SHAKE hashes the
    /// commitments of two repetitions at once by the SHA-3 instructions where the processor has
    /// them (enabled by the target, or detected at run time with the feature `std`), unless built
    /// with `--cfg quadric_mqom_backend="portable"`, and one input at a time otherwise.
    Neon,
    /// AVX2 on x86-64 processors that have it: the products of the lanes by shift and add, 32
    /// lanes a register, and key generation's masked sums 32 bytes a register. SHAKE hashes four
    /// inputs at once on AVX2 registers, by `VPTERNLOGQ` and `VPROLQ` where the processor has
    /// AVX-512 F and VL too, unless built with `--cfg quadric_mqom_backend="avx2"`.
    Avx2,
    /// GFNI with AVX2 on x86-64 processors that have both, unless built with
    /// `--cfg quadric_mqom_backend="avx2"`: the products of the lanes and of the public matrices
    /// by the secret lanes by `VGF2P8MULB` on 256-bit registers, each public entry broadcast to
    /// the lanes (the equations kept row by row, without the tables of multiples), and in the
    /// default memory mode key generation's products over GF(16) of the lifted elements of x, the
    /// rest of the vector code on AVX2. SHAKE as with [`Backend::Avx2`].
    Gfni,
    /// The portable products, eight lanes in a 64-bit word by shift and add: x86-64 without AVX2,
    /// 32-bit x86, the targets without a backend of their own, and x86-64 built with
    /// `--cfg quadric_mqom_backend="portable"`. SHAKE one input at a time.
    Portable,
}

impl Backend {
    /// The backend of this build on this processor: NEON on AArch64 targets with NEON, on x86-64
    /// GFNI with AVX2 where the processor has both, unless built with
    /// `--cfg quadric_mqom_backend="avx2"`, or else AVX2 where it has it (each detected at run
    /// time with the feature `std`, otherwise only if the target enables it), and the portable
    /// products elsewhere and on x86-64 with `--cfg quadric_mqom_backend="portable"`.
    #[must_use]
    pub fn selected() -> Self {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        return Self::Neon;
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if crate::x86::proof::Gfni::detect().is_some() {
                return Self::Gfni;
            }
            if crate::x86::proof::Avx2::detect().is_some() {
                return Self::Avx2;
            }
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

/// The code of the block cipher on this processor ([`CipherBackend::selected`]), which encrypts
/// the secret seeds of the trees under public keys (AES-128 at level 1, Rijndael-256 at levels 3
/// and 5). Every backend gives the same outputs, and none reads a table at an address that
/// depends on the data or branches on it (see the side channels above).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CipherBackend {
    /// The AES instructions of AArch64 (`AESE` and `AESMC`) on little-endian targets where the
    /// processor has them: Rijndael-256 as two halves of a block with a fixed byte permutation
    /// before each round.
    Armv8,
    /// AES-NI (with SSSE3) on x86-64 processors without VAES: Rijndael-256 as two halves, as on
    /// AArch64.
    AesNi,
    /// AES-NI, and VAES with AVX2 for runs of blocks, on x86-64 processors that have them: two
    /// AES blocks or one Rijndael-256 block a 256-bit register, and two keys and two blocks a
    /// register where each block has a key of its own.
    Vaes,
    /// [`CipherBackend::Vaes`], with the runs of AES-128 blocks under one key four a 512-bit
    /// register (AVX-512 F), unless built with `--cfg quadric_mqom_backend="avx2"`. Rijndael-256
    /// and the blocks with keys of their own stay on 256-bit registers.
    Vaes512,
    /// Bitsliced (the "ct64" representation of BearSSL) where the processor has no AES
    /// instructions or the target neither of those sets, and everywhere with
    /// `--cfg quadric_mqom_backend="portable"`: two states at once on NEON and on SSE2 (x86-64 and
    /// 32-bit x86), one in 64-bit words elsewhere.
    Bitsliced,
}

impl CipherBackend {
    /// The backend of this build on this processor: the AES instructions of AArch64, or AES-NI
    /// with SSSE3 on x86-64, refined by VAES with AVX2 and by AVX-512 F, where the processor has
    /// them (each detected at run time with the feature `std`, otherwise only if the target
    /// enables it), and the bitsliced code elsewhere and with
    /// `--cfg quadric_mqom_backend="portable"`.
    #[must_use]
    pub fn selected() -> Self {
        match rijndael::Backend::detect() {
            rijndael::Backend::Bitsliced => Self::Bitsliced,
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            rijndael::Backend::Armv8(_) => Self::Armv8,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            rijndael::Backend::AesNi(_) => {
                if crate::x86::proof::Vaes512::detect().is_some() {
                    Self::Vaes512
                } else if crate::x86::proof::Vaes::detect().is_some() {
                    Self::Vaes
                } else {
                    Self::AesNi
                }
            }
        }
    }

    /// The name of the backend: `"armv8"`, `"aesni"`, `"vaes"`, `"vaes512"` or `"bitsliced"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Armv8 => "armv8",
            Self::AesNi => "aesni",
            Self::Vaes => "vaes",
            Self::Vaes512 => "vaes512",
            Self::Bitsliced => "bitsliced",
        }
    }
}

impl core::fmt::Display for CipherBackend {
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

/// A public key `mseed_eq ‖ ŷ`.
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
    /// Decodes a public key. Every byte string of the right length is a key.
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

    /// The encoding `mseed_eq ‖ ŷ`.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }

    fn mseed_eq(&self) -> &[u8] {
        &self.bytes[..2 * self.params.lambda()]
    }

    /// Verifies a signature of `msg` (`Verif`, Algorithm 4).
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        let params = &self.params;
        if sig.params != *params {
            return false;
        }
        let lambda = params.lambda();
        let bytes = &sig.bytes;
        let sig_id = &bytes[..2 * lambda];
        let salt = &bytes[2 * lambda..3 * lambda];
        let nonce = u32::from_le_bytes(bytes[3 * lambda..3 * lambda + 4].try_into().expect("4"));
        let opening = &bytes[3 * lambda + 4..];
        let Some(i_star) = derive_challenge(params, &Grinding::new(params, sig_id), sig_id, nonce)
        else {
            return false;
        };
        let y = &self.bytes[2 * lambda..];
        #[cfg(all(
            not(quadric_mqom_memory = "low"),
            target_os = "linux",
            target_env = "gnu"
        ))]
        keep_heap(params, false);
        #[cfg(not(quadric_mqom_memory = "low"))]
        let (com1, alpha0, alpha1) = {
            let evals = blc::eval(params, salt, opening, &i_star);
            let eqs = Equations::expand(params, self.mseed_eq());
            let alpha0 = piop::recompute_alpha0(params, &eqs, y, &evals, &i_star);
            let alpha1: Vec<Vec<u8>> = evals.iter().map(|ev| ev.alpha1.clone()).collect();
            let com1: Vec<Vec<u8>> = evals.into_iter().map(|ev| ev.com1).collect();
            (com1, alpha0, alpha1)
        };
        // the low-memory mode: the trees walked and the equations streamed
        #[cfg(quadric_mqom_memory = "low")]
        let (com1, alpha0, alpha1) = {
            let evals = blc::eval(params, salt, opening, &i_star);
            let alpha0 = piop::recompute_alpha0(params, self.mseed_eq(), y, &evals, &i_star);
            (evals.com1, alpha0, evals.alpha1)
        };
        let com2 = com2(params, &alpha0, &alpha1);
        signature_id(self, &com1, &com2, msg) == sig_id
    }
}

/// A signature `sig_id ‖ salt ‖ nonce ‖ opening`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    params: Params,
    bytes: Vec<u8>,
}

impl Signature {
    /// Decodes a signature. Every byte string of the right length decodes; verification checks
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

/// Keeps the heap of signing and verification between calls under glibc's `malloc`. It gives a
/// freed block of `M_MMAP_THRESHOLD` bytes or more back to the system at once, and the top of its
/// heap once `M_TRIM_THRESHOLD` bytes or more are free there, 128 KiB each unless the program set
/// them, and it raises both by itself: when a block that `mmap(2)` served is freed, the first to
/// the size of that block and the second to twice that (`mallopt(3)`, "dynamic mmap threshold").
/// The default mode frees buffers of a few hundred kilobytes at the end of every call, the
/// largest of them often only a little above 128 KiB, so the heap shrank at every call and its
/// pages were faulted in again in the next one (183 minor faults a signature of
/// L1-gf2-shorter-ct on an AMD EPYC, which then signed in 1.05 times the time of the package's
/// build, against 0.1 with the thresholds raised). So both first take and give back at
/// once one block of a lower bound of their peak (the buffers of the commitment,
/// [`blc::heap_bytes`], or the expanded equations and the vectors of their products,
/// [`piop::heap_bytes`]): in the first call `mmap(2)` serves it and the thresholds rise to
/// its size, later calls take it from the heap, and the heap that a call frees then stays below
/// the threshold of trimming. No byte of the block is written, so no page of it is touched but
/// the one of its header, and a counting allocator sees no higher peak. Elsewhere than on glibc
/// nothing is reserved.
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    target_os = "linux",
    target_env = "gnu"
))]
fn keep_heap(params: &Params, signing: bool) {
    // signing keeps the big tree (`ot`) for the opening, through the products
    let tree = if signing { blc::tree_bytes(params) } else { 0 };
    let bytes = blc::heap_bytes(params)
        .max(tree + Equations::heap_bytes(params) + piop::heap_bytes(params));
    // `black_box`: the compiler may remove an allocation that nothing uses
    drop(core::hint::black_box(Vec::<u8>::with_capacity(bytes)));
}

/// `com2 = Hash_1(α0[0], α1[0], α0[1], …)`.
fn com2(params: &Params, alpha0: &[Vec<u8>], alpha1: &[Vec<u8>]) -> Vec<u8> {
    let parts: Vec<&[u8]> = alpha0
        .iter()
        .zip(alpha1)
        .flat_map(|(a, b)| [a.as_slice(), b.as_slice()])
        .collect();
    hash(params.lambda(), domain::COM2, &parts)
}

/// `sig_id = Hash_4(Hash_2(pk, com1, com2), Hash_3(msg))`.
fn signature_id(pk: &PublicKey, com1: &[Vec<u8>], com2: &[u8], msg: &[u8]) -> Vec<u8> {
    let presig_id = presignature_id(pk, com1, com2);
    signature_id_of(pk.params.lambda(), &presig_id, msg)
}

/// `presig_id = Hash_2(pk, com1[0], …, com1[τ − 1], com2)`, the part of `sig_id` before the
/// message (Algorithms 3, 4 and 44).
fn presignature_id(pk: &PublicKey, com1: &[Vec<u8>], com2: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = vec![&pk.bytes];
    parts.extend(com1.iter().map(Vec::as_slice));
    parts.push(com2);
    hash(pk.params.lambda(), domain::PRESIG_ID, &parts)
}

/// `sig_id = Hash_4(presig_id, Hash_3(msg))` (Algorithms 3, 4 and 45).
fn signature_id_of(lambda: usize, presig_id: &[u8], msg: &[u8]) -> Vec<u8> {
    let msg_hash = hash(lambda, domain::MSG_HASH, &[msg]);
    hash(lambda, domain::SIG_ID, &[presig_id, &msg_hash])
}

/// The nonce-independent part of `DeriveChallenge` (Algorithm 9, Remark 6): the two keys and
/// plaintext prefixes from `XOF_5(sig_id)`. Public.
struct Grinding {
    c0: Cipher,
    c1: Cipher,
    g0: Vec<u8>,
    g1: Vec<u8>,
}

impl Grinding {
    fn new(params: &Params, sig_id: &[u8]) -> Self {
        let lambda = params.lambda();
        let g = lambda - 4;
        let bytes = xof(lambda, domain::CHALLENGE, &[sig_id], 4 * lambda - 8);
        let mut k0 = bytes[2 * g..2 * g + lambda].to_vec();
        let mut k1 = bytes[2 * g + lambda..2 * g + 2 * lambda].to_vec();
        // the two top bits of the keys, 10 and 11, set them apart from every tweaked salt
        k0[lambda - 1] = (k0[lambda - 1] & 0x3f) ^ 0x80;
        k1[lambda - 1] = (k1[lambda - 1] & 0x3f) ^ 0xc0;
        Self {
            c0: Cipher::new(&k0),
            c1: Cipher::new(&k1),
            g0: bytes[..g].to_vec(),
            g1: bytes[g..2 * g].to_vec(),
        }
    }

    /// `c0` and `c1` for the nonces `first, first + 1, …`, as many as `out0` and `out1` hold.
    fn encrypt(&self, first: u32, out0: &mut [u8], out1: &mut [u8]) {
        self.plaintexts(first, out0, out1);
        self.c0.encrypt_blocks(out0);
        self.c1.encrypt_blocks(out1);
    }

    /// The plaintexts `g0 ‖ nonce` and `g1 ‖ nonce` of the nonces `first, first + 1, …` into
    /// `out0` and `out1` ([`Grinding::fill`]).
    fn plaintexts(&self, first: u32, out0: &mut [u8], out1: &mut [u8]) {
        match self.c0.lambda() {
            16 => self.fill::<16>(first, out0, out1),
            24 => self.fill::<24>(first, out0, out1),
            32 => self.fill::<32>(first, out0, out1),
            _ => unreachable!("λ is 16, 24 or 32 bytes"),
        }
    }

    /// The blocks `g ‖ nonce` of [`Grinding::encrypt`], of a size known at compile time, so that
    /// each copy is a few moves rather than a call of `memcpy` (four calls a nonce were 7 % of
    /// signing).
    fn fill<const L: usize>(&self, first: u32, out0: &mut [u8], out1: &mut [u8]) {
        let (b0s, _) = out0.as_chunks_mut::<L>();
        let (b1s, _) = out1.as_chunks_mut::<L>();
        for (t, (b0, b1)) in b0s.iter_mut().zip(b1s).enumerate() {
            let nonce = first.wrapping_add(t as u32).to_le_bytes();
            b0[..L - 4].copy_from_slice(&self.g0[..L - 4]);
            b0[L - 4..].copy_from_slice(&nonce);
            b1[..L - 4].copy_from_slice(&self.g1[..L - 4]);
            b1[L - 4..].copy_from_slice(&nonce);
        }
    }
}

/// `i*` from the ciphertexts of a nonce, if the grinding value is zero and the challenge valid.
fn challenge_of(
    params: &Params,
    sig_id: &[u8],
    nonce: u32,
    c0: &[u8],
    c1: &[u8],
) -> Option<Vec<usize>> {
    let val = u32::from(c0[0] ^ c1[0])
        | (u32::from(c0[1] ^ c1[1]) << 8)
        | (u32::from(c0[2] ^ c1[2]) << 16);
    if val & ((1 << (params.grinding_bits() - 1)) - 1) != 0 {
        return None;
    }
    let tau = params.tau();
    let unreduced = xof(
        params.lambda(),
        domain::I_STAR,
        &[sig_id, &nonce.to_le_bytes(), c0, c1],
        2 * tau,
    );
    let i_star: Vec<usize> = unreduced
        .chunks(2)
        .map(|c| usize::from(u16::from_le_bytes([c[0], c[1]])) % params.n_evals())
        .collect();
    blc::is_valid_challenge(params, &i_star).then_some(i_star)
}

/// `DeriveChallenge(sig_id, nonce)` (Algorithm 9).
fn derive_challenge(
    params: &Params,
    grinding: &Grinding,
    sig_id: &[u8],
    nonce: u32,
) -> Option<Vec<usize>> {
    let lambda = params.lambda();
    let (mut c0, mut c1) = (vec![0u8; lambda], vec![0u8; lambda]);
    grinding.encrypt(nonce, &mut c0, &mut c1);
    challenge_of(params, sig_id, nonce, &c0, &c1)
}

/// `SampleChallenge(sig_id)` (Algorithm 10): the first nonce, from 0, with a valid challenge.
/// The nonces are tried as many at a time as the block cipher encrypts together
/// ([`Cipher::batch`]): several groups on the AES instructions, and with the bitsliced cipher one
/// state under each key ([`sample_challenge_bitsliced`]).
fn sample_challenge(params: &Params, sig_id: &[u8]) -> Result<(Vec<usize>, u32), Error> {
    let lambda = params.lambda();
    let grinding = Grinding::new(params, sig_id);
    if grinding.c0.is_bitsliced() {
        return sample_challenge_bitsliced(params, sig_id, &grinding);
    }
    let per = grinding.c0.batch();
    let (mut c0, mut c1) = (vec![0u8; per * lambda], vec![0u8; per * lambda]);
    let mut first = 0u32;
    loop {
        grinding.encrypt(first, &mut c0, &mut c1);
        if let Some(found) = first_valid(params, sig_id, first, per, &c0, &c1) {
            return found;
        }
        first = first.wrapping_add(per as u32);
    }
}

/// [`sample_challenge`] with the bitsliced cipher: the two keys expanded once
/// ([`rijndael::BitslicedPair`], on this function's frame, about 2 KiB that the frames of the AES
/// instructions' paths do not take), each batch of nonces one state under each key in one call.
#[inline(never)]
fn sample_challenge_bitsliced(
    params: &Params,
    sig_id: &[u8],
    grinding: &Grinding,
) -> Result<(Vec<usize>, u32), Error> {
    let lambda = params.lambda();
    let pair = rijndael::BitslicedPair::of(&grinding.c0, &grinding.c1).expect("bitsliced keys");
    let per = pair.batch();
    // a state holds 64 bytes of blocks at most (four of 16 or two of 32)
    let (mut c0, mut c1) = ([0u8; 64], [0u8; 64]);
    let (c0, c1) = (&mut c0[..per * lambda], &mut c1[..per * lambda]);
    let mut first = 0u32;
    loop {
        grinding.plaintexts(first, c0, c1);
        pair.encrypt(lambda, c0, c1);
        if let Some(found) = first_valid(params, sig_id, first, per, c0, c1) {
            return found;
        }
        first = first.wrapping_add(per as u32);
    }
}

/// The first of the nonces `first, …, first + per − 1`, whose ciphertexts `c0` and `c1` hold
/// (λ bytes a nonce), with a valid challenge, `Err` past the last nonce, `None` to go on. On
/// x86-64 the grinding value of each nonce is tested here, and `challenge_of` called only for
/// those that pass (one in 2^(w − 1)): the call for every nonce took a tenth of signing where w
/// is 18, on an AMD EPYC 9B14. Inlined into both loops of the grinding, as the test was before it
/// moved here (out of line it took 58 % more instructions a nonce). The loop stops at the last
/// nonce, `u32::MAX`, and the batch that holds it ends with `Err` once its nonces are tested:
/// the test of every nonce against it took one instruction a nonce more than in 0.1.6, 0.14 % of
/// the instructions of completing a pre-signature of L1-gf16-fast-ot. The values are public.
#[inline(always)]
fn first_valid(
    params: &Params,
    sig_id: &[u8],
    first: u32,
    per: usize,
    c0: &[u8],
    c1: &[u8],
) -> Option<Result<(Vec<usize>, u32), Error>> {
    let lambda = params.lambda();
    #[cfg(target_arch = "x86_64")]
    let zero_bits = (1u32 << (params.grinding_bits() - 1)) - 1;
    // the nonces up to u32::MAX: all of the batch, or those up to the last
    let room = u32::MAX - first;
    let count = if (room as usize) < per {
        room as usize + 1
    } else {
        per
    };
    for t in 0..count {
        let nonce = first + t as u32;
        let block = t * lambda..(t + 1) * lambda;
        #[cfg(target_arch = "x86_64")]
        let candidate = {
            let (a, b) = (&c0[block.start..], &c1[block.start..]);
            let val = u32::from(a[0] ^ b[0])
                | (u32::from(a[1] ^ b[1]) << 8)
                | (u32::from(a[2] ^ b[2]) << 16);
            val & zero_bits == 0
        };
        #[cfg(not(target_arch = "x86_64"))]
        let candidate = true;
        if candidate
            && let Some(i_star) =
                challenge_of(params, sig_id, nonce, &c0[block.clone()], &c1[block])
        {
            return Some(Ok((i_star, nonce)));
        }
    }
    // the batch holds u32::MAX (room < per): no nonce is left
    ((room as usize) < per).then_some(Err(Error::SigningFailed))
}

/// A secret key `pk ‖ x`, whose `x` is wiped on drop ([`wipe`]).
#[derive(Clone)]
pub struct SecretKey {
    params: Params,
    public: PublicKey,
    x: Vec<u8>,
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        wipe::wipe_vec(&mut self.x);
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
    /// Compares the public keys, then `x` without an early exit with the feature `constant-time`,
    /// and on x86-64 and x86 in every build.
    fn eq(&self, other: &Self) -> bool {
        if self.public != other.public {
            return false;
        }
        #[cfg(feature = "constant-time")]
        {
            bool::from(self.x.ct_eq(&other.x))
        }
        #[cfg(all(
            not(feature = "constant-time"),
            any(target_arch = "x86_64", target_arch = "x86")
        ))]
        {
            xor::equal(&self.x, &other.x)
        }
        #[cfg(not(any(feature = "constant-time", target_arch = "x86_64", target_arch = "x86")))]
        {
            self.x == other.x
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
    /// Decodes a secret key `pk ‖ x`. Every byte string of the right length is a key, whether or
    /// not `x` solves the equations of `pk`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.sk_bytes())?;
        let (pk, x) = bytes.split_at(params.pk_bytes());
        Ok(Self {
            params: *params,
            public: PublicKey::from_bytes(params, pk)?,
            x: x.to_vec(),
        })
    }

    /// The encoding `pk ‖ x`, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        let mut out = Vec::with_capacity(self.public.bytes.len() + self.x.len());
        out.extend_from_slice(&self.public.bytes);
        out.extend_from_slice(&self.x);
        SecretBytes::new(out)
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Signs `msg` (`Sign`, Algorithm 3): two requests to `rng`, the master seed `mseed`, then
    /// the salt, λ bits each.
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if the grinding finds no challenge (probability below 2⁻¹⁰⁰⁰).
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let lambda = self.params.lambda();
        let mut mseed = wipe::SecretVec::from_vec(vec![0u8; lambda]);
        rng.fill_bytes(&mut mseed);
        let mut salt = vec![0u8; lambda];
        rng.fill_bytes(&mut salt);
        self.sign_with_randomness(msg, &mseed, &salt)
    }

    /// Signs `msg` with the given master seed and salt, λ/8 bytes each: deterministic, for tests
    /// and known answers. A master seed must never sign twice.
    ///
    /// # Errors
    /// [`Error::InvalidLength`], [`Error::SigningFailed`].
    pub fn sign_with_randomness(
        &self,
        msg: &[u8],
        mseed: &[u8],
        salt: &[u8],
    ) -> Result<Signature, Error> {
        let lambda = self.params.lambda();
        check_length(mseed, lambda)?;
        check_length(salt, lambda)?;
        let sig = self.sign_inner(msg, mseed, salt);
        wipe::wipe_stack_after::<STACK_WIPE>();
        sig
    }

    #[inline(never)]
    fn sign_inner(&self, msg: &[u8], mseed: &[u8], salt: &[u8]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        // the salt is published in the signature (`ctgrind`)
        let mut salt = salt.to_vec();
        ctgrind::public(&mut salt[..]);
        let (key, alpha1, presig_id) = self.commit_and_prove(mseed, &salt);
        self.finish(&key, &alpha1, &presig_id, &salt, msg)
    }

    /// The part of signing before the message (`Sign`, Algorithm 3, up to `presig_id`, as
    /// `PreSign`, Algorithm 44): the opening key, α1 and `presig_id = Hash_2(pk, com1, com2)`, for
    /// a public salt.
    fn commit_and_prove(&self, mseed: &[u8], salt: &[u8]) -> (blc::Key, Vec<Vec<u8>>, Vec<u8>) {
        let params = &self.params;
        let x = &self.x[..];
        #[cfg(all(
            not(quadric_mqom_memory = "low"),
            target_os = "linux",
            target_env = "gnu"
        ))]
        keep_heap(params, true);
        #[cfg(not(quadric_mqom_memory = "low"))]
        let (mut com, alpha0, mut alpha1) = {
            // the equations expanded once the commitment has freed its trees and the inputs of
            // its hashes, so that the two never take the heap together
            let com = blc::commit(params, mseed, salt, x);
            let eqs = Equations::expand(params, self.public.mseed_eq());
            let (alpha0, alpha1) = piop::compute_alpha(params, &eqs, x, &com);
            (com, alpha0, alpha1)
        };
        // the low-memory mode: the trees walked and the equations streamed
        #[cfg(quadric_mqom_memory = "low")]
        let (mut com, alpha0, mut alpha1) = {
            let mut com = blc::commit(params, mseed, salt, x);
            let (alpha0, alpha1) = piop::compute_alpha(params, self.public.mseed_eq(), x, &mut com);
            (com, alpha0, alpha1)
        };
        // what the verifier recomputes or receives is public (`ctgrind`)
        for c in com.com1.iter_mut() {
            ctgrind::public(&mut c[..]);
        }
        for a in alpha1.iter_mut() {
            ctgrind::public(&mut a[..]);
        }
        com.key.declassify_delta_x();
        let mut com2 = com2(params, &alpha0, &alpha1);
        ctgrind::public(&mut com2[..]);
        let presig_id = presignature_id(&self.public, &com.com1, &com2);
        (com.key, alpha1, presig_id)
    }

    /// The part of signing with the message (`FinalizeSign`, Algorithm 45, from line 6):
    /// `sig_id`, the challenge and the opening, the signature `sig_id ‖ salt ‖ nonce ‖ opening`.
    fn finish(
        &self,
        key: &blc::Key,
        alpha1: &[Vec<u8>],
        presig_id: &[u8],
        salt: &[u8],
        msg: &[u8],
    ) -> Result<Signature, Error> {
        let params = &self.params;
        let sig_id = signature_id_of(params.lambda(), presig_id, msg);
        let (i_star, nonce) = sample_challenge(params, &sig_id)?;
        let opening = blc::open(params, key, &i_star, alpha1);
        let mut bytes = sig_id;
        bytes.extend_from_slice(salt);
        bytes.extend_from_slice(&nonce.to_le_bytes());
        bytes.extend_from_slice(&opening);
        Ok(Signature {
            params: *params,
            bytes,
        })
    }

    /// Computes a pre-signature (`PreSign`, Algorithm 44): the part of a signature that does not
    /// depend on the message, most of the work, for [`SecretKey::finalize_sign`] to complete once
    /// the message is known. Three requests to `rng`: the master seed `mseed` and the salt, λ
    /// bits each, then `rnd`, 256 bits, which masks the pre-signature ([`PreSignature`]).
    pub fn pre_sign<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> PreSignature {
        let lambda = self.params.lambda();
        let mut mseed = wipe::SecretVec::from_vec(vec![0u8; lambda]);
        rng.fill_bytes(&mut mseed);
        let mut salt = vec![0u8; lambda];
        rng.fill_bytes(&mut salt);
        let mut rnd = [0u8; PRESIGNATURE_RND_BYTES];
        rng.fill_bytes(&mut rnd);
        let presig = self.pre_sign_inner(&mseed, &salt, &rnd);
        wipe::wipe_stack_after::<STACK_WIPE>();
        presig
    }

    /// [`SecretKey::pre_sign`] with the given master seed and salt (λ/8 bytes each) and `rnd` (32
    /// bytes): deterministic, for tests. A master seed must never sign twice, and the signature
    /// that [`SecretKey::finalize_sign`] makes of this pre-signature and a message is the one of
    /// [`SecretKey::sign_with_randomness`] with the same master seed and salt.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn pre_sign_with_randomness(
        &self,
        mseed: &[u8],
        salt: &[u8],
        rnd: &[u8],
    ) -> Result<PreSignature, Error> {
        let lambda = self.params.lambda();
        check_length(mseed, lambda)?;
        check_length(salt, lambda)?;
        check_length(rnd, PRESIGNATURE_RND_BYTES)?;
        let presig = self.pre_sign_inner(mseed, salt, rnd);
        wipe::wipe_stack_after::<STACK_WIPE>();
        Ok(presig)
    }

    #[inline(never)]
    fn pre_sign_inner(&self, mseed: &[u8], salt: &[u8], rnd: &[u8]) -> PreSignature {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let params = &self.params;
        let mut salt = salt.to_vec();
        ctgrind::public(&mut salt[..]);
        let (key, alpha1, presig_id) = self.commit_and_prove(mseed, &salt);
        let ckey = key.ckey();
        drop(key);
        // rnd ‖ (presig_id ‖ salt ‖ α1 ‖ ckey) ⊕ XOF(sk ‖ rnd), the layout of the package's
        // `Sign_Prepare`
        let mut bytes = Vec::with_capacity(params.presignature_bytes());
        bytes.extend_from_slice(rnd);
        bytes.extend_from_slice(&presig_id);
        bytes.extend_from_slice(&salt);
        for a in &alpha1 {
            bytes.extend_from_slice(a);
        }
        bytes.extend_from_slice(&ckey);
        debug_assert_eq!(bytes.len(), params.presignature_bytes());
        let mask = self.presignature_mask(rnd, bytes.len() - PRESIGNATURE_RND_BYTES);
        crate::xor::xor_in(&mut bytes[PRESIGNATURE_RND_BYTES..], &mask);
        // masked, the pre-signature may be stored where others read (`ctgrind`)
        ctgrind::public(&mut bytes[..]);
        PreSignature {
            params: *params,
            bytes,
        }
    }

    /// `XOF(sk ‖ rnd)`, `len` bytes, without a domain byte (Algorithms 44 and 45).
    fn presignature_mask(&self, rnd: &[u8], len: usize) -> wipe::Scratch {
        let sk = self.to_bytes();
        let mut mask = wipe::Scratch::zeroed(len);
        xof::xof_untagged_into(self.params.lambda(), &[&sk, rnd], &mut mask);
        mask
    }

    /// Signs `msg` with a pre-signature (`FinalizeSign`, Algorithm 45): the challenge and the
    /// opening, little work but the grinding. The pre-signature is consumed and wiped, whether
    /// the signature succeeds or not: it must sign one message at most, since two signatures from
    /// one pre-signature reveal the secret key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] for a pre-signature of another instance (whose length differs),
    /// [`Error::SigningFailed`] if the grinding finds no challenge (probability below 2⁻¹⁰⁰⁰,
    /// and the pre-signature is spent then too).
    pub fn finalize_sign(&self, presig: PreSignature, msg: &[u8]) -> Result<Signature, Error> {
        check_length(&presig.bytes, self.params.presignature_bytes())?;
        let sig = self.finalize_inner(&presig.bytes, msg);
        drop(presig);
        wipe::wipe_stack_after::<STACK_WIPE>();
        sig
    }

    #[inline(never)]
    fn finalize_inner(&self, presig: &[u8], msg: &[u8]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let params = &self.params;
        let (lambda, tau, u_bytes) = (params.lambda(), params.tau(), params.u_bytes());
        let (rnd, masked) = presig.split_at(PRESIGNATURE_RND_BYTES);
        let mask = self.presignature_mask(rnd, masked.len());
        let mut data = wipe::Scratch::zeroed(masked.len());
        crate::xor::xor_to(&mut data, masked, &mask);
        let (presig_id, rest) = data.split_at_mut(2 * lambda);
        let (salt, rest) = rest.split_at_mut(lambda);
        let (alpha1, ckey) = rest.split_at_mut(tau * u_bytes);
        // what the signature publishes is public (`ctgrind`): all but the master seed
        ctgrind::public(presig_id);
        ctgrind::public(salt);
        ctgrind::public(alpha1);
        ctgrind::public(&mut ckey[lambda..]);
        let key = blc::Key::from_ckey(params, salt, ckey, &self.x[..lambda]);
        let alpha1: Vec<Vec<u8>> = alpha1.chunks_exact(u_bytes).map(<[u8]>::to_vec).collect();
        self.finish(&key, &alpha1, presig_id, salt, msg)
    }
}

/// The bytes of the random string `rnd` of a pre-signature (Algorithm 44: 256 bits at every
/// level).
const PRESIGNATURE_RND_BYTES: usize = 32;

/// A pre-signature (`PreSign`, Algorithm 44, section 4.3 of the specification): the part of a
/// signature that does not depend on the message, `rnd ‖ masked data`, the data
/// `presig_id ‖ salt ‖ α1 ‖ mseed ‖ ∆x` masked by `XOF(sk ‖ rnd)`, the layout of the package's
/// `Sign_Prepare`. [`SecretKey::finalize_sign`] completes it into the signature of a message.
///
/// A pre-signature must sign one message at most: two signatures from one pre-signature reveal
/// the secret key. [`SecretKey::finalize_sign`] takes it by value and wipes it, and it has no
/// `Clone`, but its bytes ([`PreSignature::to_bytes`]) can be kept and decoded again
/// ([`PreSignature::from_bytes`]), and whoever keeps them must make sure that each one is
/// finalized once. The mask lets the bytes be stored where others read them without revealing
/// the key. It does not authenticate them, so a changed pre-signature only makes a signature
/// that fails to verify.
pub struct PreSignature {
    params: Params,
    bytes: Vec<u8>,
}

impl PreSignature {
    /// Decodes a pre-signature that [`PreSignature::to_bytes`] encoded.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.presignature_bytes())?;
        Ok(Self {
            params: *params,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoding `rnd ‖ masked data`, [`Params::presignature_bytes`] long.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The instance.
    pub fn params(&self) -> &Params {
        &self.params
    }
}

impl Drop for PreSignature {
    fn drop(&mut self) {
        if wipe::ENABLED {
            wipe::wipe_vec(&mut self.bytes);
        }
    }
}

impl core::fmt::Debug for PreSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreSignature")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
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

/// Generates a key pair (`KeyGen`, Algorithm 1): two requests to `rng`, `bitstr_x` of
/// `n·log2|F|` bits, then `mseed_eq` of 2λ bits.
pub fn keygen<R: CryptoRng + ?Sized>(params: &Params, rng: &mut R) -> KeyPair {
    let mut x = wipe::SecretVec::from_vec(vec![0u8; params.x_bytes()]);
    rng.fill_bytes(&mut x);
    let mut mseed_eq = vec![0u8; 2 * params.lambda()];
    rng.fill_bytes(&mut mseed_eq);
    keygen_from_randomness(params, &x, &mseed_eq).expect("lengths of the instance")
}

/// Key generation from its random inputs: `x` serialized (`n·log2|F|/8` bytes) and `mseed_eq`
/// (2λ/8 bytes).
///
/// # Errors
/// [`Error::InvalidLength`].
pub fn keygen_from_randomness(
    params: &Params,
    x: &[u8],
    mseed_eq: &[u8],
) -> Result<KeyPair, Error> {
    check_length(x, params.x_bytes())?;
    check_length(mseed_eq, 2 * params.lambda())?;
    let pair = keygen_inner(params, x, mseed_eq);
    wipe::wipe_stack_after::<STACK_WIPE>();
    Ok(pair)
}

/// The bytes of stack that key generation and signing overwrite below their frames once they
/// return, with the feature `zeroize` ([`wipe::wipe_stack`]).
const STACK_WIPE: usize = 32 * 1024;

#[inline(never)]
fn keygen_inner(params: &Params, x: &[u8], mseed_eq: &[u8]) -> KeyPair {
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let mut mseed_eq = mseed_eq.to_vec();
    // the seed of the equations goes into the public key (`ctgrind`)
    ctgrind::public(&mut mseed_eq[..]);
    // y_i = xᵀÂ_i x + b̂_iᵀx, the equations streamed
    let mut y = mq::public_values(params, &mseed_eq, x);
    // ŷ is published
    ctgrind::public(&mut y[..]);
    let mut pk = mseed_eq;
    pk.extend_from_slice(&y);
    let public = PublicKey {
        params: *params,
        bytes: pk,
    };
    KeyPair {
        secret: SecretKey {
            params: *params,
            public: public.clone(),
            x: x.to_vec(),
        },
        public,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`STACK_WIPE`] covers the stack that key generation, signing, a pre-signature and its
    /// completion use, with [`STACK_MARGIN`] to spare: the deepest byte that each writes below its
    /// caller, measured by side-channel-toolkit's paint ([`wipe::stack_depth`]), each in a new
    /// thread (a first call in a thread can go deeper), for every instance, in the memory mode of
    /// the build. Only in an optimized build, and without the feature `zeroize`, whose own
    /// overwriting of `STACK_WIPE` bytes the paint would count:
    /// `cargo test --release -p quadric-mqom --no-default-features --features std --lib
    /// stack_wipe_covers_the_operations -- --nocapture`, which keeps the run-time detection of the
    /// AES instructions and the vector units (`std`) and prints the depths, and the same with
    /// `RUSTFLAGS='--cfg quadric_mqom_memory="low"'` for the low-memory mode.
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
            let lambda = p.lambda();
            let x = vec![0x5au8; p.x_bytes()];
            let mseed_eq = vec![0x33u8; 2 * lambda];
            let pair = keygen_from_randomness(&p, &x, &mseed_eq).expect("lengths");
            let (mseed, salt, rnd) = (vec![7u8; lambda], vec![5u8; lambda], [9u8; 32]);
            let msg = [0x42u8; 32];
            let presig = pair
                .secret
                .pre_sign_with_randomness(&mseed, &salt, &rnd)
                .expect("lengths")
                .to_bytes();
            let depths = [
                (
                    "key generation",
                    depth_of(&|| {
                        drop(black_box(keygen_from_randomness(
                            black_box(&p),
                            black_box(&x),
                            &mseed_eq,
                        )))
                    }),
                ),
                (
                    "signing",
                    depth_of(&|| {
                        drop(black_box(pair.secret.sign_with_randomness(
                            black_box(&msg),
                            &mseed,
                            &salt,
                        )))
                    }),
                ),
                (
                    "a pre-signature",
                    depth_of(&|| {
                        drop(black_box(pair.secret.pre_sign_with_randomness(
                            black_box(&mseed),
                            &salt,
                            &rnd,
                        )))
                    }),
                ),
                (
                    "the signature from a pre-signature",
                    depth_of(&|| {
                        let presig = PreSignature::from_bytes(&p, &presig).expect("length");
                        drop(black_box(
                            pair.secret.finalize_sign(presig, black_box(&msg)),
                        ))
                    }),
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

    /// The room that [`stack_wipe_covers_the_operations`] demands below [`STACK_WIPE`]: a quarter
    /// of it.
    const STACK_MARGIN: usize = 8 * 1024;

    /// The reports name the code that the dispatch takes, recomputed here from the processor's
    /// features (detected with `std`, otherwise those of the target) and the build's
    /// configuration: NEON on AArch64 in every build, on x86-64 GFNI with AVX2, or else AVX2,
    /// the portable products otherwise and always on x86-64 with
    /// `--cfg quadric_mqom_backend="portable"`, which `"avx2"` keeps from GFNI. The block cipher
    /// on the AES instructions of AArch64 or on AES-NI with SSSE3, refined by VAES with AVX2 and
    /// by AVX-512 F (not with `"avx2"`), bitsliced otherwise and always with `"portable"`. In both
    /// memory modes.
    #[test]
    fn backend_report_follows_the_dispatch() {
        let portable = cfg!(quadric_mqom_backend = "portable");
        let avx2_only = cfg!(quadric_mqom_backend = "avx2");
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let (avx2, gfni, aes, vaes, avx512) = (
            has_x86_feature!("avx2"),
            has_x86_feature!("gfni"),
            has_x86_feature!("aes") && has_x86_feature!("ssse3"),
            has_x86_feature!("vaes"),
            has_x86_feature!("avx512f"),
        );
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        let (avx2, gfni, aes, vaes, avx512) =
            (false, false, has_aarch64_feature!("aes"), false, false);
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        )))]
        let (avx2, gfni, aes, vaes, avx512) = (false, false, false, false, false);
        let expected = if cfg!(all(target_arch = "aarch64", target_feature = "neon")) {
            Backend::Neon
        } else if !portable && !avx2_only && avx2 && gfni {
            Backend::Gfni
        } else if !portable && avx2 {
            Backend::Avx2
        } else {
            Backend::Portable
        };
        assert_eq!(Backend::selected(), expected);
        let expected_cipher = if portable || !aes {
            CipherBackend::Bitsliced
        } else if cfg!(target_arch = "aarch64") {
            CipherBackend::Armv8
        } else if !avx2_only && avx2 && vaes && avx512 {
            CipherBackend::Vaes512
        } else if avx2 && vaes {
            CipherBackend::Vaes
        } else {
            CipherBackend::AesNi
        };
        assert_eq!(CipherBackend::selected(), expected_cipher);
        // with `std` and no configuration on x86-64, against the standard library's detection
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if !portable && !avx2_only {
            let has = |f: &str| match f {
                "avx2" => std::arch::is_x86_feature_detected!("avx2"),
                "gfni" => std::arch::is_x86_feature_detected!("gfni"),
                "vaes" => std::arch::is_x86_feature_detected!("vaes"),
                "avx512f" => std::arch::is_x86_feature_detected!("avx512f"),
                _ => unreachable!(),
            };
            assert_eq!(
                Backend::selected() == Backend::Gfni,
                has("avx2") && has("gfni")
            );
            assert_eq!(
                CipherBackend::selected() == CipherBackend::Vaes512,
                std::arch::is_x86_feature_detected!("aes")
                    && std::arch::is_x86_feature_detected!("ssse3")
                    && has("avx2")
                    && has("vaes")
                    && has("avx512f")
            );
        }
        // the names, as `Display` writes them, are distinct
        let names = [
            Backend::Neon,
            Backend::Avx2,
            Backend::Gfni,
            Backend::Portable,
        ]
        .map(|b| {
            assert_eq!(b.to_string(), b.name());
            b.name()
        });
        let cipher_names = [
            CipherBackend::Armv8,
            CipherBackend::AesNi,
            CipherBackend::Vaes,
            CipherBackend::Vaes512,
            CipherBackend::Bitsliced,
        ]
        .map(|b| {
            assert_eq!(b.to_string(), b.name());
            b.name()
        });
        for (i, a) in names.iter().enumerate() {
            assert!(!names[i + 1..].contains(a));
        }
        for (i, a) in cipher_names.iter().enumerate() {
            assert!(!cipher_names[i + 1..].contains(a));
        }
        std::println!(
            "backend {}, block cipher {}",
            Backend::selected(),
            CipherBackend::selected()
        );
    }

    /// The grinding's last nonce ([`first_valid`]): a batch that holds `u32::MAX` tests its
    /// nonces up to it and then ends in `Err`, without the nonces past it, and a batch short of it
    /// goes on, for every batch of the ciphers. A block whose first byte differs in `c0` and `c1`
    /// has a nonzero grinding value: no nonce passes but the blocks made equal.
    #[test]
    fn grinding_ends_at_the_last_nonce() {
        let params = *Params::ALL
            .iter()
            .find(|p| p.variant() == params::Variant::Ct)
            .expect("a correlated-tree instance");
        let lambda = params.lambda();
        let sig_id = vec![0u8; 2 * lambda];
        for per in [1usize, 2, 4, 8, 16] {
            let blocks = |valid: &[usize]| {
                let c0 = vec![0u8; per * lambda];
                let mut c1 = vec![0u8; per * lambda];
                for t in (0..per).filter(|t| !valid.contains(t)) {
                    c1[t * lambda] = 1;
                }
                (c0, c1)
            };
            let (c0, c1) = blocks(&[]);
            let at = |first: u32| first_valid(&params, &sig_id, first, per, &c0, &c1);
            let last = u32::MAX - (per as u32 - 1);
            for first in [last, u32::MAX] {
                assert!(
                    matches!(at(first), Some(Err(Error::SigningFailed))),
                    "{per} {first}"
                );
            }
            assert!(at(last.wrapping_sub(1)).is_none(), "{per}");
            assert!(at(0).is_none(), "{per}");
            if per > 1 {
                // the last nonce tested and passing, the nonces past it never tested
                let first = u32::MAX - 1;
                let (c0, c1) = blocks(&[1]);
                let found = first_valid(&params, &sig_id, first, per, &c0, &c1);
                assert!(matches!(found, Some(Ok((_, u32::MAX)))), "{per}");
                if per > 2 {
                    let (c0, c1) = blocks(&[2]);
                    let found = first_valid(&params, &sig_id, first, per, &c0, &c1);
                    assert!(matches!(found, Some(Err(Error::SigningFailed))), "{per}");
                }
            }
        }
    }
}
