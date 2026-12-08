//! The UOV (unbalanced oil and vinegar) signature scheme of the NIST round-3 specification, for
//! the GF(256) parameter sets uov-Ip, uov-III and uov-V, byte compatible with the reference
//! implementation of the round-3 package in its three key formats:
//!
//! | format | public key | secret key |
//! |---|---|---|
//! | classic | [`PublicKey`] (`P1 ‖ P2 ‖ P3`, 321,300 B for uov-Ip) | [`SecretKey::to_bytes`] (`sk_seed ‖ O ‖ P1 ‖ S`, 278,087 B) |
//! | pkc | [`CompressedPublicKey`] (`pk_seed ‖ P3`, 46,591 B) | the same as classic |
//! | pkc-skc | [`CompressedPublicKey`] | [`CompressedSecretKey`] (the seed, 32 B) |
//!
//! [`CompressedSecretKey`] signs from the seed with `S` left implicit, as the package's pkc-skc
//! signing, in far less time than [`SecretKey::from_seed`] followed by [`SecretKey::sign`], with
//! the same signatures.
//!
//! The known-answer tests (`tests/kat.rs`) replay the NIST AES-256 CTR DRBG of the reference
//! package and compare digests of the keys and the signatures of all nine variants with vectors
//! generated from the reference code (`tools/kat/`).
//!
//! ```
//! use quadric_uov::{Params, keygen, rand_core::UnwrapErr};
//! use rand::rngs::SysRng;
//!
//! let mut rng = UnwrapErr(SysRng); // the operating system's generator, which panics if it fails
//! let pair = keygen(&Params::IP, &mut rng); // one 32-byte request for the seed
//! let sig = pair.secret.sign(b"message", &mut rng)?; // one 16-byte request for the salt
//! let pk = pair.public.expand(); // P1 and P2 from the seed, then P3
//! assert!(pk.verify(b"message", &sig));
//! # Ok::<(), quadric_uov::Error>(())
//! ```
//!
//! # The scheme
//!
//! The public key is a quadratic map $`P\colon \mathbb{F}_{256}^n \to \mathbb{F}_{256}^m`$,
//! $`P(x)_e = x^\top P_e x`$, with upper triangular
//! $`P_e = \begin{pmatrix} P^{(1)}_e & P^{(2)}_e \\ 0 & P^{(3)}_e \end{pmatrix}`$, whose blocks the
//! encodings call `P1`, `P2` and `P3`. The secret oil matrix
//! $`O \in \mathbb{F}_{256}^{v \times m}`$ spans the oil space $`\{(Oy, y)\}`$, on which $`P`$
//! vanishes: $`P^{(3)}_e = \mathrm{Upper}(O^\top P^{(1)}_e O + O^\top P^{(2)}_e)`$. To sign
//! `msg`, draw a salt, set `t = SHAKE256(msg ‖ salt)[..m]`, derive a vinegar vector
//! `vin = SHAKE256(msg ‖ salt ‖ sk_seed ‖ ctr)[..v]`, and solve the linear system
//! $`Lx = \bigl(t_e - \mathit{vin}^\top P^{(1)}_e\, \mathit{vin}\bigr)_e`$ whose rows are
//! $`\mathit{vin}^\top S_e`$, with $`S_e = (P^{(1)}_e + P^{(1)\top}_e)\, O + P^{(2)}_e`$. The
//! signature is $`s = (\mathit{vin} + Ox,\ x)`$ with the salt. Verification checks
//! $`P(s) = t`$.
//!
//! Beyond the standard API, [`PublicKey::row`] exposes the coefficients of $`P`$ for proof
//! systems that constrain the map, [`PublicKey::eval`] evaluates it, and every randomized function
//! takes the caller's generator, a [`rand_core::CryptoRng`] of `rand_core` 0.10, the version of
//! `rand` 0.10.
//!
//! # Side channels
//!
//! With the feature `constant-time`, no branch and no memory address depends on a secret. The
//! scalar field arithmetic is that of the reference, and the Gaussian elimination that of the
//! package's NEON build: whole vectors of padded rows, with the pivot search under masks. Vector
//! products use table lookups in registers, not memory: NEON's `TBL` on AArch64, and on x86-64
//! AVX2's `VPSHUFB` or else SSSE3's `PSHUFB`, detected at run time with the feature `std` (see
//! `no_std` below), and the elimination builds
//! the table of each multiplier in registers too (`PMUL` and `TBL` with NEON, masks and `PSHUFB`
//! on x86-64). The portable path of other targets multiplies without tables, eight bytes at a
//! time, and its elimination is the reference's. Its masks pass through an optimization barrier,
//! without which LLVM made the mask of the top bit a branch on x86-64. Building with
//! `RUSTFLAGS='--cfg quadric_uov_backend="portable"'` forces the portable path and the `aes`
//! crate on every target, and `"ssse3"` keeps x86-64 from AVX2 and VAES: a configuration of the
//! final build, for the tests and the constant-time check of these paths on processors that have
//! more. All paths compute the same bytes.
//! Secret keys compare without an early exit. Key generation, the expansion of a seed, signing and
//! the comparison of secret keys run with Arm's DIT set where the processor has it
//! ([`dit`](side_channel_toolkit::dit)), under which Arm requires the time of every
//! data-independent-time instruction not to depend on its data (DDI 0487 M.d, section B1.5.6).
//! Every instruction that these operations apply to secrets is one, `TBL` included, as the
//! assembly of the release build for aarch64-apple-darwin showed. Others (`UDIV`, `FMOV`,
//! branches) appear only on public values. Without the feature, the pivot search, the comparison
//! of secret keys and the portable products run in variable time, and no guard sets DIT. Signing
//! retries a vinegar vector exactly when its linear system is singular, which reveals the number
//! of attempts, as in the reference.
//!
//! The secrets are wiped on drop, eight bytes at a time, and key generation, the expansion of a
//! seed and signing overwrite the stack below their frames, with the feature `zeroize`, on by
//! default ([`wipe`]). The test `tests/ctgrind.rs` runs key
//! generation, signing and the public map at a secret point under Valgrind's Memcheck with every
//! secret marked undefined ([`ctgrind`], the feature `ctgrind`),
//! which then reports each branch and each memory address that depends on a secret.
//!
//! # Backends
//!
//! [`Backend::selected`] tells which code multiplies on this processor: NEON on AArch64, AVX2 or
//! else SSSE3 on x86-64 processors that have them, and the portable products elsewhere. All give
//! the same outputs. AES-128-CTR, whose inputs are all public, uses the AES instructions where the
//! processor has them (FEAT_AES, AES-NI, VAES) and the `aes` crate elsewhere.
//!
//! # `no_std`
//!
//! The crate needs `alloc` and, with the feature `std` (on by default), the standard library,
//! which detects AVX2, SSSE3, AES-NI, VAES, the AES instructions of AArch64 and DIT at run time.
//! Without `std` the crate is `no_std` and uses only what the target enables at compile time, for
//! example with `-C target-feature=+avx2,+aes` or `-C target-cpu=native`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

use alloc::{vec, vec::Vec};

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

mod gf256;
mod matrix;
mod params;
mod prng;

use side_channel_toolkit::{ctgrind, wipe};

use rand_core::CryptoRng;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use subtle::ConstantTimeEq;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;
use zeroize::{Zeroize, Zeroizing};

pub use crate::params::{MAX_ATTEMPTS, PK_SEED_BYTES, Params, SALT_BYTES, SK_SEED_BYTES, triangle};
/// `rand_core` 0.10, whose [`CryptoRng`] key generation and signing take,
/// re-exported so that callers can name its traits and wrappers without depending on it.
pub use rand_core;

/// The field arithmetic, for proof systems that evaluate the public map (GF(256) with the AES
/// polynomial `0x11b`).
pub mod field {
    pub use crate::gf256::{MulTable, add, inv, madd, madd_table, mul, portable, scale, xtime};
}

/// The errors of this crate. More may come in a minor version, so a `match` needs a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An encoding of the wrong length.
    InvalidLength {
        /// The length the parameter set requires.
        expected: usize,
        /// The length received.
        actual: usize,
    },
    /// All [`MAX_ATTEMPTS`] vinegar vectors gave a singular system (the reference returns
    /// `-1`).
    SigningFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "encoding of {actual} bytes, expected {expected}")
            }
            Self::SigningFailed => {
                write!(f, "no invertible linear system in {MAX_ATTEMPTS} attempts")
            }
        }
    }
}

impl core::error::Error for Error {}

/// The code that multiplies on this processor ([`Backend::selected`]): the products of vectors by
/// field elements in key generation, the expansion of a secret seed, signing and verification,
/// and the Gaussian elimination of signing. Every backend gives the same outputs. With the feature
/// `constant-time`, each runs on secrets without a branch or a memory address that depends on
/// them (see the side channels above).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Backend {
    /// NEON on AArch64: table lookups in registers (`TBL`).
    Neon,
    /// AVX2 on x86-64 processors that have it: table lookups in registers (`VPSHUFB`), 32 bytes at
    /// a time.
    Avx2,
    /// SSSE3 on x86-64 processors that have it but not AVX2: table lookups in registers
    /// (`PSHUFB`), 16 bytes at a time.
    Ssse3,
    /// The portable products, eight bytes at a time in a `u64`.
    Portable,
}

impl Backend {
    /// The backend of this build on this processor: NEON on AArch64 targets with NEON, on x86-64
    /// AVX2 or else SSSE3 where the processor has them (detected at run time with the feature
    /// `std`, otherwise only if the target enables them), and the portable products elsewhere.
    /// `--cfg quadric_uov_backend="portable"` forces the portable products everywhere, and
    /// `"ssse3"` keeps x86-64 from AVX2.
    #[must_use]
    pub fn selected() -> Self {
        match gf256::Backend::detect() {
            gf256::Backend::Portable => Self::Portable,
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            gf256::Backend::Neon => Self::Neon,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            gf256::Backend::Ssse3(_) => Self::Ssse3,
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            gf256::Backend::Avx2(_) => Self::Avx2,
        }
    }

    /// The name of the backend: `"neon"`, `"avx2"`, `"ssse3"` or `"portable"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Neon => "neon",
            Self::Avx2 => "avx2",
            Self::Ssse3 => "ssse3",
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

/// `SHAKE256(msg ‖ salt)[..m]`, the target of a signature (`_ov_verify`): `m` field elements.
pub fn target(params: &Params, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(msg);
    h.update(salt);
    let mut t = vec![0u8; params.m()];
    h.finalize_xof().read(&mut t);
    t
}

/// `pk_seed ‖ O = SHAKE256(sk_seed)`.
fn expand_seed(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> ([u8; PK_SEED_BYTES], Vec<u8>) {
    let mut h = Shake256::default();
    h.update(seed);
    let mut reader = h.finalize_xof();
    let mut pk_seed = [0u8; PK_SEED_BYTES];
    reader.read(&mut pk_seed);
    let mut o = vec![0u8; params.o_bytes()];
    reader.read(&mut o);
    (pk_seed, o)
}

/// `P1` and `P2`, expanded from the public seed, each written in place.
fn expand_p1_p2(params: &Params, pk_seed: &[u8; PK_SEED_BYTES]) -> (Vec<u8>, Vec<u8>) {
    let mut stream = prng::Ctr::new(pk_seed);
    let mut p1 = Vec::with_capacity(params.p1_bytes());
    stream.append(&mut p1, params.p1_bytes());
    let mut p2 = Vec::with_capacity(params.p2_bytes());
    stream.append(&mut p2, params.p2_bytes());
    (p1, p2)
}

/// A key pair: the expanded secret key and the compressed public key.
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// The secret key.
    pub secret: SecretKey,
    /// The public key, compressed ([`CompressedPublicKey::expand`] gives the classic one).
    pub public: CompressedPublicKey,
}

/// Key generation (`crypto_sign_keypair`): ONE call of `rng.fill_bytes` for the 32-byte secret
/// seed, as the reference's `randombytes`, then [`keygen_from_seed`].
pub fn keygen<R: CryptoRng + ?Sized>(params: &Params, rng: &mut R) -> KeyPair {
    let mut seed = wipe::Secret::new([0u8; SK_SEED_BYTES]);
    rng.fill_bytes(seed.as_mut());
    keygen_from_seed(params, &seed)
}

/// The bytes of stack that key generation, the expansion of a seed and signing overwrite after
/// they return ([`wipe::wipe_stack`]): about three times what they use in an optimized build,
/// which was at most 2,592 bytes on AArch64 macOS (signing from the seed) and 2,760 on x86-64 Linux
/// with AVX2 (key generation): rustc 1.100, 2026-12-05, the deepest word changed below the
/// caller's frame, which a probe had filled with a pattern, over eight probes on AArch64. A larger
/// wipe would only cost stack: a thread that runs these needs about this much more.
const STACK_WIPE: usize = 8 * 1024;

/// Key generation from the secret seed (`generate_keypair_pkc`).
pub fn keygen_from_seed(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> KeyPair {
    let pair = keygen_inner(params, seed);
    wipe::wipe_stack_after::<STACK_WIPE>();
    pair
}

#[inline(never)]
fn keygen_inner(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> KeyPair {
    #[cfg(feature = "constant-time")]
    let _dit = side_channel_toolkit::dit::DitGuard::new();
    let (mut pk_seed, o) = expand_seed(params, seed);
    // the public seed and `P3` are the public key, derived from the secret seed (`ctgrind`)
    ctgrind::public(&mut pk_seed);
    let (p1, p2) = expand_p1_p2(params, &pk_seed);
    let mut p3 = vec![0u8; params.p3_bytes()];
    let s = matrix::s_and_p3(gf256::Backend::detect(), params, &p1, p2, &o, Some(&mut p3));
    ctgrind::public(&mut p3[..]);
    KeyPair {
        secret: SecretKey {
            params: *params,
            seed: *seed,
            o,
            p1,
            s,
        },
        public: CompressedPublicKey {
            params: *params,
            pk_seed,
            p3,
        },
    }
}

/// An expanded secret key `(sk_seed, O, P1, S)` (`sk_t`). Wiped on drop, eight bytes at a time
/// ([`wipe`]): about 280 KB for uov-Ip.
#[derive(Clone)]
pub struct SecretKey {
    params: Params,
    seed: [u8; SK_SEED_BYTES],
    o: Vec<u8>,
    p1: Vec<u8>,
    s: Vec<u8>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl Zeroize for Signature {
    fn zeroize(&mut self) {
        wipe::wipe_vec(&mut self.s);
        wipe::wipe(&mut self.salt);
    }
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        wipe::wipe(&mut self.seed);
        wipe::wipe_vec(&mut self.o);
        wipe::wipe_vec(&mut self.p1);
        wipe::wipe_vec(&mut self.s);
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
    /// Compares every component, as a decoded key need not be the expansion of its seed, without
    /// an early exit with the feature `constant-time`: only the parameter sets, which are public,
    /// may end the comparison.
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        #[cfg(feature = "constant-time")]
        let same = bool::from(
            self.seed.ct_eq(&other.seed)
                & self.o.ct_eq(&other.o)
                & self.p1.ct_eq(&other.p1)
                & self.s.ct_eq(&other.s),
        );
        // without the feature `constant-time`, with early exits
        #[cfg(not(feature = "constant-time"))]
        let same = self.seed == other.seed
            && self.o == other.o
            && self.p1 == other.p1
            && self.s == other.s;
        self.params == other.params && same
    }
}

impl Eq for SecretKey {}

impl SecretKey {
    /// The expanded secret key of a seed (`expand_sk`), the key of the pkc-skc format.
    pub fn from_seed(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> Self {
        let key = Self::from_seed_inner(params, seed);
        wipe::wipe_stack_after::<STACK_WIPE>();
        key
    }

    #[inline(never)]
    fn from_seed_inner(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> Self {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let (mut pk_seed, o) = expand_seed(params, seed);
        ctgrind::public(&mut pk_seed);
        let (p1, p2) = expand_p1_p2(params, &pk_seed);
        let s = matrix::s_and_p3(gf256::Backend::detect(), params, &p1, p2, &o, None);
        Self {
            params: *params,
            seed: *seed,
            o,
            p1,
            s,
        }
    }

    /// Decodes the classic and pkc format `sk_seed ‖ O ‖ P1 ‖ S`. Every byte string of the right
    /// length is accepted, as by the reference: whether the components belong together is not
    /// checked (see [`Self::is_consistent`]).
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.expanded_sk_bytes())?;
        let (seed, rest) = bytes.split_at(SK_SEED_BYTES);
        let (o, rest) = rest.split_at(params.o_bytes());
        let (p1, s) = rest.split_at(params.p1_bytes());
        Ok(Self {
            params: *params,
            seed: seed.try_into().expect("32 bytes"),
            o: o.to_vec(),
            p1: p1.to_vec(),
            s: s.to_vec(),
        })
    }

    /// The classic and pkc format `sk_seed ‖ O ‖ P1 ‖ S`, in a buffer wiped on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Vec::with_capacity(self.params.expanded_sk_bytes());
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.o);
        out.extend_from_slice(&self.p1);
        out.extend_from_slice(&self.s);
        Zeroizing::new(out)
    }

    /// The secret seed, the pkc-skc format.
    pub fn seed(&self) -> &[u8; SK_SEED_BYTES] {
        &self.seed
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Whether `O`, `P1` and `S` are those the seed expands to.
    pub fn is_consistent(&self) -> bool {
        Self::from_seed(&self.params, &self.seed) == *self
    }

    /// The compressed public key of this secret key, recomputed from the seed.
    pub fn public_key(&self) -> CompressedPublicKey {
        keygen_from_seed(&self.params, &self.seed).public
    }

    /// Signs `msg` (`crypto_sign_signature`): ONE call of `rng.fill_bytes` for the 16-byte salt,
    /// as the reference's `randombytes`, then [`Self::sign_with_salt`].
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if every vinegar vector gives a singular system.
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let mut salt = [0u8; SALT_BYTES];
        rng.fill_bytes(&mut salt);
        self.sign_with_salt(msg, &salt)
    }

    /// Signs `msg` under the given salt (`ov_sign_core`). Deterministic: the vinegar vectors are
    /// `SHAKE256(msg ‖ salt ‖ sk_seed ‖ ctr)[..v]` for `ctr = 0, 1, …, 255`.
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if every vinegar vector gives a singular system.
    pub fn sign_with_salt(&self, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Signature, Error> {
        let signature = self.sign_inner(msg, salt);
        wipe::wipe_stack_after::<STACK_WIPE>();
        signature
    }

    #[inline(never)]
    fn sign_inner(&self, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let p = &self.params;
        sign_core(p, &self.seed, &self.p1, &self.o, msg, salt, |b, vt| {
            matrix::linear_part(b, p, &self.s, vt)
        })
    }

    /// The compressed secret key of this key, its seed.
    pub fn compressed(&self) -> CompressedSecretKey {
        CompressedSecretKey::new(&self.params, &self.seed)
    }
}

/// The signing loop of `ov_sign_core`, for a key whose linear part `linear(backend, tables)` is
/// the matrix `vinegarᵀ S` of the linear system, given the tables of the vinegar values. Called
/// with DIT set.
fn sign_core(
    p: &Params,
    seed: &[u8; SK_SEED_BYTES],
    p1: &[u8],
    o: &[u8],
    msg: &[u8],
    salt: &[u8; SALT_BYTES],
    linear: impl Fn(gf256::Backend, &[gf256::MulTable]) -> Vec<u8>,
) -> Result<Signature, Error> {
    let (v, m) = (p.v(), p.m());
    let b = gf256::Backend::detect();
    let mut h = Shake256::default();
    h.update(msg);
    h.update(salt);
    let mut h_vinegar = h.clone();
    let mut t = vec![0u8; m];
    h.finalize_xof().read(&mut t);
    h_vinegar.update(seed);
    let mut vinegar = wipe::Secret::new(vec![0u8; v]);
    for attempt in 0..MAX_ATTEMPTS {
        let mut hv = h_vinegar.clone();
        // MAX_ATTEMPTS = 256: the counter is one byte
        hv.update(&[attempt as u8]);
        hv.finalize_xof().read(&mut vinegar);
        let vt = wipe::Secret::new(b.tables(&vinegar));
        let l = wipe::Scratch::from_vec(linear(b, &vt));
        let mut rhs = wipe::Scratch::from_vec(matrix::vinegar_part(b, p, p1, &vt));
        field::add(&mut rhs, &t);
        let Some(x) = matrix::solve(b, m, &l, &rhs) else {
            continue;
        };
        let x = wipe::Secret::new(x);
        // s = vinegar + O x, column j of O being o[j·v..(j + 1)·v]
        let mut s = vinegar.to_vec();
        b.dot_scalars(&mut s, o, v, &x);
        s.extend_from_slice(&x);
        return Ok(Signature { s, salt: *salt });
    }
    Err(Error::SigningFailed)
}

/// A compressed secret key: the secret seed alone, the secret key of the pkc-skc format (`csk_t`,
/// 32 bytes). Wiped on drop ([`wipe`]).
///
/// Signing expands `O`, `P1` and `P2` from the seed and leaves `S` implicit, as the package's
/// `ov_expand_and_sign`: the matrix of each linear system is
/// $`\mathit{vin}^\top P^{(2)} + \bigl(\mathit{vin}^\top (P^{(1)} + P^{(1)\top})\bigr)\, O`$,
/// about $`v^2 + 2vm`$ products of entries where forming $`S`$ takes about $`v^2 m`$. So one
/// signature takes far less time than [`SecretKey::from_seed`] followed by [`SecretKey::sign`],
/// with the same result. A signer of many messages expands the key once ([`Self::expand`]) and
/// signs with the [`SecretKey`], whose signatures take less time each.
#[derive(Clone)]
pub struct CompressedSecretKey {
    params: Params,
    seed: [u8; SK_SEED_BYTES],
}

impl core::fmt::Debug for CompressedSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompressedSecretKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl Zeroize for CompressedSecretKey {
    fn zeroize(&mut self) {
        wipe::wipe(&mut self.seed);
    }
}

impl Drop for CompressedSecretKey {
    fn drop(&mut self) {
        if wipe::ENABLED {
            self.zeroize();
        }
    }
}

#[cfg(feature = "zeroize")]
impl ZeroizeOnDrop for CompressedSecretKey {}

impl PartialEq for CompressedSecretKey {
    /// Compares the seeds without an early exit with the feature `constant-time`.
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        #[cfg(feature = "constant-time")]
        let same = bool::from(self.seed.ct_eq(&other.seed));
        #[cfg(not(feature = "constant-time"))]
        let same = self.seed == other.seed;
        self.params == other.params && same
    }
}

impl Eq for CompressedSecretKey {}

impl CompressedSecretKey {
    /// The compressed secret key of a seed.
    pub fn new(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> Self {
        Self {
            params: *params,
            seed: *seed,
        }
    }

    /// Decodes the pkc-skc format, the 32-byte seed.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, SK_SEED_BYTES)?;
        Ok(Self::new(params, bytes.try_into().expect("32 bytes")))
    }

    /// The pkc-skc format, the seed, in a buffer wiped on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.to_vec())
    }

    /// The secret seed.
    pub fn seed(&self) -> &[u8; SK_SEED_BYTES] {
        &self.seed
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The expanded secret key (`expand_sk`), which forms `S`.
    pub fn expand(&self) -> SecretKey {
        SecretKey::from_seed(&self.params, &self.seed)
    }

    /// The compressed public key, recomputed from the seed (key generation).
    pub fn public_key(&self) -> CompressedPublicKey {
        keygen_from_seed(&self.params, &self.seed).public
    }

    /// Signs `msg` (`crypto_sign_signature` of pkc-skc): ONE call of `rng.fill_bytes` for the
    /// 16-byte salt, then [`Self::sign_with_salt`].
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if every vinegar vector gives a singular system.
    pub fn sign<R: CryptoRng + ?Sized>(&self, msg: &[u8], rng: &mut R) -> Result<Signature, Error> {
        let mut salt = [0u8; SALT_BYTES];
        rng.fill_bytes(&mut salt);
        self.sign_with_salt(msg, &salt)
    }

    /// Signs `msg` under the given salt (`ov_expand_and_sign`), with the signatures of
    /// [`SecretKey::sign_with_salt`].
    ///
    /// # Errors
    /// [`Error::SigningFailed`] if every vinegar vector gives a singular system.
    pub fn sign_with_salt(&self, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Signature, Error> {
        let signature = self.sign_inner(msg, salt);
        wipe::wipe_stack_after::<STACK_WIPE>();
        signature
    }

    #[inline(never)]
    fn sign_inner(&self, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Signature, Error> {
        #[cfg(feature = "constant-time")]
        let _dit = side_channel_toolkit::dit::DitGuard::new();
        let p = &self.params;
        let (mut pk_seed, o) = expand_seed(p, &self.seed);
        let o = wipe::Secret::new(o);
        // P1 and P2 come from the public seed: public, like the public key (`ctgrind`)
        ctgrind::public(&mut pk_seed);
        let (p1, p2) = expand_p1_p2(p, &pk_seed);
        sign_core(p, &self.seed, &p1, &o, msg, salt, |b, vt| {
            matrix::linear_part_implicit(b, p, &p1, &p2, &o, vt)
        })
    }
}

/// A compressed public key `pk_seed ‖ P3` (`cpk_t`), the public key of the pkc and pkc-skc
/// formats.
#[derive(Clone, PartialEq, Eq)]
pub struct CompressedPublicKey {
    params: Params,
    pk_seed: [u8; PK_SEED_BYTES],
    p3: Vec<u8>,
}

impl core::fmt::Debug for CompressedPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompressedPublicKey")
            .field("params", &self.params.name())
            .field("pk_seed", &self.pk_seed)
            .finish_non_exhaustive()
    }
}

impl CompressedPublicKey {
    /// Decodes `pk_seed ‖ P3`. Every byte string of the right length is a key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.compressed_pk_bytes())?;
        let (seed, p3) = bytes.split_at(PK_SEED_BYTES);
        Ok(Self {
            params: *params,
            pk_seed: seed.try_into().expect("16 bytes"),
            p3: p3.to_vec(),
        })
    }

    /// The encoding `pk_seed ‖ P3`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.compressed_pk_bytes());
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

    /// The expanded public key (`expand_pk`): `P1 ‖ P2` from the seed, then `P3`. The stream
    /// goes straight into the rows of the key.
    pub fn expand(&self) -> PublicKey {
        let (n, v, m) = (self.params.n(), self.params.v(), self.params.m());
        let mut p1 = prng::Ctr::new(&self.pk_seed);
        let mut p2 = prng::Ctr::at(&self.pk_seed, self.params.p1_bytes());
        let mut upper = Vec::with_capacity(self.params.expanded_pk_bytes());
        for j in 0..v {
            p1.append(&mut upper, (v - j) * m);
            p2.append(&mut upper, m * m);
        }
        for j in v..n {
            upper.extend_from_slice(self.p3_row(j));
        }
        debug_assert_eq!(upper.len(), self.params.expanded_pk_bytes());
        PublicKey {
            params: self.params,
            upper,
        }
    }

    /// Row `j ≥ v` of the upper triangle of the public map, a row of `P3`.
    fn p3_row(&self, j: usize) -> &[u8] {
        let (n, v, m) = (self.params.n(), self.params.v(), self.params.m());
        &self.p3[matrix::tri_offset(j - v, j - v, m, m)..][..(n - j) * m]
    }

    /// Verifies a signature (`ov_expand_and_verify`). The rows of `P1 ‖ P2` are expanded one at a
    /// time into a buffer and added to the public map there, so that no expanded key is stored:
    /// a verifier of many signatures expands once ([`Self::expand`]) and keeps the [`PublicKey`].
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        if sig.s.len() != self.params.n() {
            return false;
        }
        let expected = target(&self.params, msg, &sig.salt);
        // constant time comparison, as `_ov_verify`
        bool::from(expected.ct_eq(&self.eval(&sig.s)))
    }

    /// The public map at `x`, a point of `n` elements, as [`PublicKey::eval`] of the expanded key,
    /// with the rows of `P1 ‖ P2` expanded one at a time.
    fn eval(&self, x: &[u8]) -> Vec<u8> {
        let (n, v, m) = (self.params.n(), self.params.v(), self.params.m());
        let mut eval = Evaluation::new(&self.params, x);
        let mut p1 = prng::Ctr::new(&self.pk_seed);
        let mut p2 = prng::Ctr::at(&self.pk_seed, self.params.p1_bytes());
        let mut row = Vec::with_capacity(n * m);
        for j in 0..v {
            row.clear();
            p1.append(&mut row, (v - j) * m);
            p2.append(&mut row, m * m);
            eval.add_row(j, &row);
        }
        for j in v..n {
            eval.add_row(j, self.p3_row(j));
        }
        eval.finish()
    }
}

/// The public map at a point, $`P(x) = \sum_j x_j \sum_{k \ge j} x_k P_{jk}`$, summed row by
/// row of the upper triangle. It uses no memory address that depends on `x`, which may be secret
/// (crate docs, "Side channels"): the point's tables and the partial sums are wiped.
struct Evaluation {
    b: gf256::Backend,
    xt: wipe::Secret<Vec<gf256::MulTable>>,
    y: Vec<u8>,
    tmp: wipe::Scratch,
}

impl Evaluation {
    /// The sum over no rows at `x`, a point of `n` elements.
    fn new(params: &Params, x: &[u8]) -> Self {
        let m = params.m();
        let b = gf256::Backend::detect();
        Self {
            b,
            xt: wipe::Secret::new(b.tables(x)),
            y: vec![0u8; m],
            tmp: wipe::Scratch::zeroed(m),
        }
    }

    /// Adds row `j`: the entries `(j, k)`, `k = j, …, n − 1`, each `m` bytes.
    fn add_row(&mut self, j: usize, row: &[u8]) {
        self.tmp.fill(0);
        self.b.dot(&mut self.tmp, row, self.y.len(), &self.xt[j..]);
        self.b.madd_table(&mut self.y, &self.tmp, &self.xt[j]);
    }

    /// `P(x)`, once every row is added.
    fn finish(self) -> Vec<u8> {
        self.y
    }
}

/// An expanded public key: the upper triangular matrices `P_e` of the public map, the public
/// key of the classic format.
///
/// Stored row by row over the upper triangle of the $`n \times n`$ matrix, each entry the `m` bytes of
/// the `m` equations ([`Self::row`]). The classic encoding `P1 ‖ P2 ‖ P3` orders the same
/// entries by block.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    params: Params,
    upper: Vec<u8>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    fn from_blocks(params: &Params, p1: &[u8], p2: &[u8], p3: &[u8]) -> Self {
        let (n, v, m) = (params.n(), params.v(), params.m());
        let mut upper = Vec::with_capacity(params.expanded_pk_bytes());
        for j in 0..v {
            upper.extend_from_slice(&p1[matrix::tri_offset(j, j, v, m)..][..(v - j) * m]);
            upper.extend_from_slice(&p2[j * m * m..][..m * m]);
        }
        for j in v..n {
            upper.extend_from_slice(&p3[matrix::tri_offset(j - v, j - v, m, m)..][..(n - j) * m]);
        }
        debug_assert_eq!(upper.len(), params.expanded_pk_bytes());
        Self {
            params: *params,
            upper,
        }
    }

    /// Decodes the classic format `P1 ‖ P2 ‖ P3`. Every byte string of the right length is a
    /// key.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.expanded_pk_bytes())?;
        let (p1, rest) = bytes.split_at(params.p1_bytes());
        let (p2, p3) = rest.split_at(params.p2_bytes());
        Ok(Self::from_blocks(params, p1, p2, p3))
    }

    /// The classic format `P1 ‖ P2 ‖ P3`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (n, v, m) = (self.params.n(), self.params.v(), self.params.m());
        let mut p1 = Vec::with_capacity(self.params.p1_bytes());
        let mut p2 = Vec::with_capacity(self.params.p2_bytes());
        let mut p3 = Vec::with_capacity(self.params.p3_bytes());
        for j in 0..n {
            let row = self.row(j);
            if j < v {
                let (left, right) = row.split_at((v - j) * m);
                p1.extend_from_slice(left);
                p2.extend_from_slice(right);
            } else {
                p3.extend_from_slice(row);
            }
        }
        p1.extend_from_slice(&p2);
        p1.extend_from_slice(&p3);
        p1
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Row `j` of the upper triangle: the entries `(j, k)` for `k = j, …, n − 1`, each `m`
    /// bytes, byte `e` of entry `(j, k)` being the coefficient of $`x_j x_k`$ in $`P(x)_e`$.
    pub fn row(&self, j: usize) -> &[u8] {
        let (n, m) = (self.params.n(), self.params.m());
        assert!(j < n, "row {j} of an {n}-variable key");
        &self.upper[matrix::tri_offset(j, j, n, m)..][..(n - j) * m]
    }

    /// The `m` coefficients of $`x_j x_k`$, $`j \le k`$.
    pub fn entry(&self, j: usize, k: usize) -> &[u8] {
        let m = self.params.m();
        assert!(j <= k, "entry ({j}, {k}) below the diagonal");
        &self.row(j)[(k - j) * m..][..m]
    }

    /// The public map $`P(x) = (x^\top P_e x)_e`$. It uses no memory address that depends on `x`, which
    /// may be secret (crate docs, "Side channels").
    ///
    /// # Panics
    /// If `x` does not have `n` elements.
    pub fn eval(&self, x: &[u8]) -> Vec<u8> {
        let n = self.params.n();
        assert_eq!(x.len(), n, "a point of {n} elements");
        // the point may be secret (a signature that its holder keeps secret and checks): its
        // tables and the partial sums are wiped
        let mut eval = Evaluation::new(&self.params, x);
        for j in 0..n {
            eval.add_row(j, self.row(j));
        }
        eval.finish()
    }

    /// Verifies a signature (`ov_verify`): `P(s) = SHAKE256(msg ‖ salt)[..m]`.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        if sig.s.len() != self.params.n() {
            return false;
        }
        let expected = target(&self.params, msg, &sig.salt);
        let actual = self.eval(&sig.s);
        // constant time comparison, as `_ov_verify`
        bool::from(expected.ct_eq(&actual))
    }
}

/// A signature `(s, salt)` with $`s \in \mathbb{F}_{256}^n`$, encoded `s ‖ salt`. Public as a
/// signature, but it can be wiped ([`Zeroize`]) by a user for whom it is a secret, such as a
/// holder who proves knowledge of it without showing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    s: Vec<u8>,
    salt: [u8; SALT_BYTES],
}

impl Signature {
    /// Assembles a signature from its parts.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] if `s` does not have `n` elements.
    pub fn new(params: &Params, s: Vec<u8>, salt: [u8; SALT_BYTES]) -> Result<Self, Error> {
        check_length(&s, params.n())?;
        Ok(Self { s, salt })
    }

    /// Decodes `s ‖ salt`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.signature_bytes())?;
        let (s, salt) = bytes.split_at(params.n());
        Ok(Self {
            s: s.to_vec(),
            salt: salt.try_into().expect("16 bytes"),
        })
    }

    /// The encoding `s ‖ salt`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.s.clone();
        out.extend_from_slice(&self.salt);
        out
    }

    /// The preimage `s`.
    pub fn s(&self) -> &[u8] {
        &self.s
    }

    /// The salt.
    pub fn salt(&self) -> &[u8; SALT_BYTES] {
        &self.salt
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::field::mul;

    /// The feature `zeroize` reaches side-channel-toolkit, where it decides what wipes by
    /// itself, and nothing else in this repository's builds turns it on.
    #[test]
    fn zeroize_takes_effect_in_side_channel_toolkit() {
        assert_eq!(wipe::ENABLED, cfg!(feature = "zeroize"));
    }

    /// The report names the backend that the dispatch takes: NEON wherever the target has it, on
    /// x86-64 AVX2 or else SSSE3 where the processor has them (or the target enables them, without
    /// `std`), the portable products otherwise, and always with
    /// `--cfg quadric_uov_backend="portable"`. `"ssse3"` keeps x86-64 from AVX2.
    #[test]
    fn backend_report_follows_the_dispatch() {
        let selected = Backend::selected();
        let forced = cfg!(quadric_uov_backend = "portable");
        let expected = if forced {
            Backend::Portable
        } else if cfg!(all(target_arch = "aarch64", target_feature = "neon")) {
            Backend::Neon
        } else {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let (avx2, ssse3) = (
                has_x86_feature!("avx2") && !cfg!(quadric_uov_backend = "ssse3"),
                has_x86_feature!("ssse3"),
            );
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let (avx2, ssse3) = (false, false);
            if avx2 {
                Backend::Avx2
            } else if ssse3 {
                Backend::Ssse3
            } else {
                Backend::Portable
            }
        };
        assert_eq!(selected, expected);
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if !forced && !cfg!(quadric_uov_backend = "ssse3") {
            assert_eq!(
                selected == Backend::Avx2,
                std::arch::is_x86_feature_detected!("avx2")
            );
        }
        assert_eq!(format!("{selected}"), selected.name());
        assert_eq!(
            [
                Backend::Neon,
                Backend::Avx2,
                Backend::Ssse3,
                Backend::Portable
            ]
            .map(Backend::name),
            ["neon", "avx2", "ssse3", "portable"]
        );
        eprintln!("backend: {selected}");
    }

    /// A key pair clones and prints without its secrets: the secret key's `Debug` is redacted.
    #[test]
    fn key_pair_clones_and_prints_without_secrets() {
        let pair = keygen_from_seed(&Params::IP, &[7u8; SK_SEED_BYTES]);
        let copy = pair.clone();
        assert!(copy.secret == pair.secret);
        assert_eq!(copy.public, pair.public);
        let shown = format!("{pair:?}");
        assert!(shown.contains("KeyPair"));
        assert!(!shown.contains("[7, 7, 7"));
    }

    /// A dense matrix over GF(256), row major.
    #[derive(Clone, PartialEq, Eq, Debug)]
    struct Dense {
        rows: usize,
        cols: usize,
        a: Vec<u8>,
    }

    impl Dense {
        fn zero(rows: usize, cols: usize) -> Self {
            Self {
                rows,
                cols,
                a: vec![0; rows * cols],
            }
        }
        fn at(&self, i: usize, j: usize) -> u8 {
            self.a[i * self.cols + j]
        }
        fn set(&mut self, i: usize, j: usize, x: u8) {
            self.a[i * self.cols + j] = x;
        }
        fn transpose(&self) -> Self {
            let mut t = Self::zero(self.cols, self.rows);
            for i in 0..self.rows {
                for j in 0..self.cols {
                    t.set(j, i, self.at(i, j));
                }
            }
            t
        }
        fn add(&self, other: &Self) -> Self {
            let a = self.a.iter().zip(&other.a).map(|(x, y)| x ^ y).collect();
            Self {
                rows: self.rows,
                cols: self.cols,
                a,
            }
        }
        fn mul(&self, other: &Self) -> Self {
            let mut c = Self::zero(self.rows, other.cols);
            for i in 0..self.rows {
                for k in 0..self.cols {
                    let x = self.at(i, k);
                    for j in 0..other.cols {
                        c.a[i * other.cols + j] ^= mul(x, other.at(k, j));
                    }
                }
            }
            c
        }
        /// The specification's Upper: the diagonal kept, M_ij + M_ji above it, zero below.
        fn upper(&self) -> Self {
            let mut u = Self::zero(self.rows, self.cols);
            for i in 0..self.rows {
                u.set(i, i, self.at(i, i));
                for j in i + 1..self.cols {
                    u.set(i, j, self.at(i, j) ^ self.at(j, i));
                }
            }
            u
        }
    }

    /// The relations of key generation in dense form, recomputed from the classic encodings of a
    /// uov-Ip key without the batched code: `P3_e = Upper(Oᵀ P1_e O + Oᵀ P2_e)`,
    /// `S_e = (P1_e + P1_eᵀ) O + P2_e`, and `P` vanishes on the oil space.
    #[test]
    fn key_generation_relations_hold_in_dense_form() {
        let p = Params::IP;
        let (n, v, m) = (p.n(), p.v(), p.m());
        let pair = keygen_from_seed(&p, &[7u8; 32]);
        let pk = pair.public.expand().to_bytes();
        let sk = pair.secret.to_bytes();
        let (p1, rest) = pk.split_at(p.p1_bytes());
        let (p2, p3) = rest.split_at(p.p2_bytes());
        let o_bytes = &sk[SK_SEED_BYTES..][..p.o_bytes()];
        let s_bytes = &sk[SK_SEED_BYTES + p.o_bytes() + p.p1_bytes()..];
        let mut o = Dense::zero(v, m);
        for k in 0..v {
            for j in 0..m {
                o.set(k, j, o_bytes[j * v + k]);
            }
        }
        for e in [0, 1, 17, m - 1] {
            let mut d1 = Dense::zero(v, v);
            for i in 0..v {
                for j in i..v {
                    d1.set(i, j, p1[matrix::tri_offset(i, j, v, m) + e]);
                }
            }
            let mut d2 = Dense::zero(v, m);
            let mut ds = Dense::zero(v, m);
            for i in 0..v {
                for j in 0..m {
                    d2.set(i, j, p2[(i * m + j) * m + e]);
                    ds.set(i, j, s_bytes[(i * m + j) * m + e]);
                }
            }
            let mut d3 = Dense::zero(m, m);
            for i in 0..m {
                for j in i..m {
                    d3.set(i, j, p3[matrix::tri_offset(i, j, m, m) + e]);
                }
            }
            let ot = o.transpose();
            // characteristic 2: −Oᵀ P1 O − Oᵀ P2 = Oᵀ P1 O + Oᵀ P2
            let expected_p3 = ot.mul(&d1).mul(&o).add(&ot.mul(&d2)).upper();
            assert_eq!(d3, expected_p3, "P3 of equation {e}");
            let expected_s = d1.add(&d1.transpose()).mul(&o).add(&d2);
            assert_eq!(ds, expected_s, "S of equation {e}");
        }
        // P((O y, y)) = 0 for random y
        let key = pair.public.expand();
        let mut rng = StdRng::seed_from_u64(0x6f69_6c00);
        for _ in 0..10 {
            let y: Vec<u8> = (0..m).map(|_| rng.random()).collect();
            let mut x = vec![0u8; n];
            for (k, xk) in x.iter_mut().enumerate().take(v) {
                *xk = (0..m).fold(0u8, |acc, j| acc ^ mul(o.at(k, j), y[j]));
            }
            x[v..].copy_from_slice(&y);
            assert_eq!(key.eval(&x), vec![0u8; m]);
        }
    }

    /// `eval` against the definition `xᵀ P_e x = Σ_{j ≤ k} P_e[j][k] x_j x_k`, entry by entry.
    #[test]
    fn eval_is_the_quadratic_form() {
        let p = Params::IP;
        let key = keygen_from_seed(&p, &[9u8; 32]).public.expand();
        let mut rng = StdRng::seed_from_u64(0x6576_616c);
        let x: Vec<u8> = (0..p.n()).map(|_| rng.random()).collect();
        let mut expected = vec![0u8; p.m()];
        for j in 0..p.n() {
            for k in j..p.n() {
                let xjk = mul(x[j], x[k]);
                for (e, &c) in key.entry(j, k).iter().enumerate() {
                    expected[e] ^= mul(c, xjk);
                }
            }
        }
        assert_eq!(key.eval(&x), expected);
    }

    /// The compressed key's public map, its rows expanded one at a time, is the expanded key's,
    /// for every set.
    #[test]
    fn rows_expanded_one_at_a_time_give_the_public_map() {
        let mut rng = StdRng::seed_from_u64(0x726f_7773);
        for &p in Params::ALL {
            let key = keygen_from_seed(&p, &[3u8; 32]).public;
            let expanded = key.expand();
            for _ in 0..3 {
                let x: Vec<u8> = (0..p.n()).map(|_| rng.random()).collect();
                assert_eq!(key.eval(&x), expanded.eval(&x), "{}", p.name());
            }
        }
    }

    /// The equality of secret keys, without an early exit, still sees one byte of any component,
    /// at either end.
    #[test]
    fn secret_keys_differ_in_any_byte() {
        let key = keygen_from_seed(&Params::IP, &[7u8; 32]).secret;
        assert_eq!(key, key.clone());
        assert!(key.is_consistent());
        let flips: [fn(&mut SecretKey); 5] = [
            |k| k.seed[0] ^= 1,
            |k| k.o[0] ^= 1,
            |k| *k.o.last_mut().expect("O") ^= 0x80,
            |k| *k.p1.last_mut().expect("P1") ^= 1,
            |k| *k.s.last_mut().expect("S") ^= 1,
        ];
        for flip in flips {
            let mut other = key.clone();
            flip(&mut other);
            assert_ne!(key, other);
            assert!(!other.is_consistent());
        }
    }
}
