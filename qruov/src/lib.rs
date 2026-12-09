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
//! The specification treats the rank of L as observable (Appendix A) and asks for everything
//! else to be constant time: so does this crate. The rank decides whether signing fails (below
//! m − ∆) and how many salts it tries. The consistency of each salt is declassified, which tells
//! nothing more than the rank, the hash of a salt being uniform. The elimination examines every
//! candidate row and uses masked row operations and inverses by exponentiation, so the pivot
//! columns stay secret. Rejection sampling of secret bytes (S', the vinegar variables, the free
//! variables and the hashes of the salts tried) runs as data-parallel compactions without
//! branches. The reductions modulo q are multiplications. Key generation computes P3 by the
//! evaluation and interpolation transform of the package's optimized code (EMI): LL products of
//! matrices over F_q in place of the products over the ring, the transform sums of products and
//! masked folds, the products dot products whose sums end with side-channel-toolkit's
//! constant-time selection. P1 and P2 are public, so the AES
//! instances expand them with the AES instructions where the processor has them (`AESE` on
//! AArch64, AES-NI on x86-64, detected at run time with the feature `std`), and with the `aes`
//! crate elsewhere. With the feature `constant-time`, key generation and signing run with Arm's
//! DIT set where the processor has it ([`dit`](side_channel_toolkit::dit)), and secret keys compare
//! without an early exit. Every instruction that the AArch64 release build applies to secrets is
//! one that DIT covers (DDI 0487 M.d): the dot products are NEON code whose sums leave the vector
//! registers by `UMOV` (assembly) and the multipliers of the row operations enter them from
//! memory, rather than by `FMOV`, the masks of the echelon form pass through optimization
//! barriers, and two scalar reductions end with [`ct::Mask`](side_channel_toolkit::ct::Mask), both
//! of which keep the compiler from turning them into branches.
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
//! # The `signature` crate
//!
//! With the feature `signature`, the keys and signatures implement the traits of the `signature`
//! crate 3.0, re-exported as `quadric_qruov::signature`: `RandomizedSigner` for [`SecretKey`] and
//! [`KeyPair`], `Keypair` for [`KeyPair`], `Verifier` for [`PublicKey`] and `SignatureEncoding`
//! for [`Signature`]. Randomized signing makes the inherent `sign`'s three requests to the
//! generator, so the same generator gives the same signature. There is no deterministic `Signer`:
//! the specification asks for random or pseudorandom values in signing (section 4.9) and defines
//! no deterministic variant. A signature decoded from bytes alone takes the AES instance of its
//! length, since the AES and SHAKE instances of a category, q and ℓ have the same signatures, and
//! the trait's verification checks a signature under the instance of the public key when its
//! length is that instance's. The inherent `sign`, `verify` and `to_bytes` keep their names, so
//! the trait methods of those names are called through the trait, as
//! `Verifier::verify(&public, msg, &sig)`.
//!
//! # `no_std`
//!
//! The crate needs `alloc` and, with the feature `std` (on by default), the standard library,
//! which detects the AES instructions and DIT at run time. Without `std` the crate is `no_std`
//! and uses only what the target enables at compile time, for example with
//! `-C target-feature=+aes` or `-C target-cpu=native`.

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
use shake::XofReader;
use side_channel_toolkit::{ctgrind, wipe};
#[cfg(feature = "constant-time")]
use subtle::ConstantTimeEq;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;
use zeroize::{Zeroize, Zeroizing};

mod emi;
mod field;
mod pack;
mod params;
mod prg;
mod qr;
mod sample;
mod simd;
mod solve;
#[cfg(feature = "signature")]
mod traits;

pub use crate::params::{Params, Prg};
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
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "input of {actual} bytes, expected {expected}")
            }
            Self::SigningFailed => write!(f, "the linear system of signing has too low a rank"),
        }
    }
}

impl core::error::Error for Error {}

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
        sig.params == self.params && self.verify_encoding(msg, &sig.bytes)
    }

    /// [`PublicKey::verify`] of the encoding `ρ ‖ s` of a signature, read as one of this key's
    /// instance.
    fn verify_encoding(&self, msg: &[u8], bytes: &[u8]) -> bool {
        let params = &self.params;
        if bytes.len() != params.signature_bytes() {
            return false;
        }
        let q = params.q() as u8;
        let (salt, packed) = bytes.split_at(params.salt_bytes());
        let Some(s) = pack::unpack_checked(packed, params.v() + params.m(), params.q_bits(), q)
        else {
            return false;
        };
        if !is_canonical(&s, q) {
            return false;
        }
        let p3_count = params.m() * params.p3_eq_coeffs();
        let Some(p3) =
            pack::unpack_checked(&self.bytes[SEED_PK_BYTES..], p3_count, params.q_bits(), q)
        else {
            return false;
        };
        let seed_pk = self.seed_pk();
        let mu = message_representative(&seed_pk, msg);
        let t = salted_hash(params, &mu, salt, sample::public);
        qr::evaluate(params, &seed_pk, &p3, &s) == t[..]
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
/// given.
fn salted_hash(
    params: &Params,
    mu: &[u8; 64],
    salt: &[u8],
    sampler: fn(&mut [u8], usize, u8),
) -> wipe::Secret<Vec<u8>> {
    let mut t = wipe::Secret::new(vec![0u8; params.tau_m()]);
    prg::shake256(&[&mu[..], salt], &mut t);
    sampler(&mut t, params.m(), params.q() as u8);
    t.truncate(params.m());
    t
}

/// `m` elements from τ bytes of `SHAKE256(seed)` (the package's expansion of a random seed of
/// signing), sampled in constant time.
fn secret_elements(
    params: &Params,
    seed: &[u8],
    tau: usize,
    count: usize,
) -> wipe::Secret<Vec<u8>> {
    let mut out = wipe::Secret::new(vec![0u8; tau]);
    prg::shake256(&[seed], &mut out);
    sample::secret(&mut out, count, params.q() as u8);
    out.truncate(count);
    out
}

/// `Expand_sk` (Algorithm 4): the public seed `PRG_sk(seed_sk, 2)`, declassified, and S' (V × M,
/// n2 coefficients) from `PRG_sk(seed_sk, 1)`.
fn expand_sk(params: &Params, seed_sk: &[u8]) -> ([u8; SEED_PK_BYTES], wipe::Secret<Vec<u8>>) {
    let mut seed_pk = [0u8; SEED_PK_BYTES];
    prg::shake256(&[seed_sk, &[0u8, 1][..]], &mut seed_pk);
    // the public seed goes into the public key (`ctgrind`)
    ctgrind::public(&mut seed_pk[..]);
    let mut s = wipe::Secret::new(vec![0u8; params.tau_n2()]);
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
        if self.params != other.params {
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

    /// The encoding, the seed.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.clone())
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
        let mut seeds = wipe::Secret::new(vec![0u8; 3 * SEED_SK_BYTES]);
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
        let m = params.m();
        let (seed_pk, s) = expand_sk(params, &self.seed);
        let zs = qr::column_phis(&field, params, &s);
        let y = secret_elements(params, seed_y, params.tau_v(), params.v());
        let mut l = wipe::Secret::new(vec![0u8; m * m]);
        let mut u = wipe::Secret::new(vec![0u8; m]);
        qr::sign_system(params, &seed_pk, &zs, &y, &mut l, &mut u);
        let echelon = Echelon::new(field, &l, m, params.delta()).ok_or(Error::SigningFailed)?;
        let ku = echelon.kernel_products(&u);
        let mu = message_representative(&seed_pk, msg);
        let free = secret_elements(params, seed_sol, params.tau_m(), m);
        // the salts, consecutive pieces of SHAKE256(seed_r), until the system is consistent
        let mut salts = prg::shake256_reader(seed_r);
        let mut salt = vec![0u8; params.salt_bytes()];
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
        let b: wipe::Secret<Vec<u8>> = wipe::Secret::new(
            t.iter()
                .zip(u.iter())
                .map(|(&a, &c)| field.sub(a, c))
                .collect(),
        );
        let mut sig_s = wipe::Secret::new(vec![0u8; params.v() + m]);
        let (vinegar, oil) = sig_s.split_at_mut(params.v());
        echelon.solve(&b, &free, oil);
        qr::vinegar_part(params, &s, &y, oil, vinegar);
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
    let mut seed = wipe::Secret::new(vec![0u8; SEED_SK_BYTES]);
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
/// return, with the feature `zeroize` ([`wipe::wipe_stack`]).
const STACK_WIPE: usize = 16 * 1024;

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
