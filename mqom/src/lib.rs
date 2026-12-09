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
//! # Side channels
//!
//! The block cipher encrypts secret seeds. It runs on the AES instructions where the processor
//! has them (`AESE` and `AESMC` on AArch64, data-independent-time instructions under DIT, and
//! AES-NI on x86-64, with VAES and AVX2 two AES blocks or one Rijndael-256 block a register,
//! detected at run time with the feature `std`), Rijndael-256 as two halves with a fixed byte
//! permutation per round. Elsewhere, and with
//! `RUSTFLAGS='--cfg quadric_mqom_backend="portable"'`, it is bitsliced (the "ct64"
//! representation of BearSSL, after the package's `rijndael_ct64`). Neither reads a table or
//! branches on the data. Its keys are public (the salt with a tweak, and the seeds of the
//! equations), so the key schedule reads the S-box. The products of the public matrices by
//! secret vectors form, for each secret vector, its 256 multiples, from which each public entry
//! selects one: the addresses depend on the public matrices only. For x, over the base field,
//! the columns add under the masks of the bits (GF(2)) or the entries select from the multiples
//! of a coordinate's lift, sixteen or 32 at a time from tables in registers (`TBL`, `VPSHUFB`).
//! The products of the PIOP run lane by lane over the τ repetitions, on NEON by `PMULL` with the
//! sums reduced once, with AVX2 32 lanes a register by shift and add, elsewhere by shift and add
//! on eight lanes in a word. Where the processor has AVX2, SHAKE hashes the leaf commitments of
//! four repetitions at once (Keccak-f\[1600\] on four states). The portable configuration above
//! turns AVX2 and VAES off too. Every other product of secrets is branch-free, on AArch64 a
//! carry-less product in assembly whose instructions are all data-independent-time ones (the
//! compiler's form of shift and add moved operands with `FMOV` (general), which DIT does not
//! cover). With
//! the feature `constant-time`, key generation and signing run with Arm's DIT set where the
//! processor has it ([`dit`](side_channel_toolkit::dit)), and secret keys compare without an
//! early exit. The grinding works on public values: its number of trials, which the signature
//! shows, depends on nothing secret (spec, section 4.5).
//!
//! The secrets (x, the trees, the shares, the lines) are wiped on drop, and key generation and
//! signing overwrite the stack below their frames, with the feature `zeroize`, on by default
//! ([`wipe`]). The test `tests/ctgrind.rs` runs key generation and signing under Valgrind's
//! Memcheck with every secret marked undefined ([`ctgrind`], the feature `ctgrind`), which then
//! reports each branch and each memory address that depends on a secret.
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
use side_channel_toolkit::{ctgrind, wipe};
#[cfg(feature = "constant-time")]
use subtle::ConstantTimeEq;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;
use zeroize::{Zeroize, Zeroizing};

mod blc;
mod field;
mod ggm;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod keccak4;
mod mq;
mod params;
mod piop;
mod rijndael;
#[cfg(feature = "signature")]
mod traits;
mod xof;

pub use crate::params::Params;
/// `rand_core` 0.10, whose [`CryptoRng`] key generation and signing take, re-exported so that
/// callers can name its traits and wrappers without depending on it.
pub use rand_core;
/// The `signature` crate 3.0, whose traits the keys and signatures implement with the feature
/// `signature` (`RandomizedSigner`, `Verifier`, `Keypair`, `SignatureEncoding`), re-exported so
/// that callers can name them without depending on it.
#[cfg(feature = "signature")]
pub use signature;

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
        let evals = blc::eval(params, salt, opening, &i_star);
        let eqs = Equations::expand(params, self.mseed_eq());
        let y = &self.bytes[2 * lambda..];
        let alpha0 = piop::recompute_alpha0(params, &eqs, y, &evals, &i_star);
        let alpha1: Vec<Vec<u8>> = evals.iter().map(|ev| ev.alpha1.clone()).collect();
        let com1: Vec<Vec<u8>> = evals.into_iter().map(|ev| ev.com1).collect();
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
    let lambda = pk.params.lambda();
    let mut parts: Vec<&[u8]> = vec![&pk.bytes];
    parts.extend(com1.iter().map(Vec::as_slice));
    parts.push(com2);
    let presig_id = hash(lambda, domain::PRESIG_ID, &parts);
    let msg_hash = hash(lambda, domain::MSG_HASH, &[msg]);
    hash(lambda, domain::SIG_ID, &[&presig_id, &msg_hash])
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

    /// `c0` and `c1` for the nonces `first, first + 1, …`, as many as `blocks` holds.
    fn encrypt(&self, first: u32, out0: &mut [u8], out1: &mut [u8]) {
        match self.c0.lambda() {
            16 => self.fill::<16>(first, out0, out1),
            24 => self.fill::<24>(first, out0, out1),
            32 => self.fill::<32>(first, out0, out1),
            _ => unreachable!("λ is 16, 24 or 32 bytes"),
        }
        self.c0.encrypt_blocks(out0);
        self.c1.encrypt_blocks(out1);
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
/// ([`Cipher::batch`]): one bitsliced state, or several groups on the AES instructions.
fn sample_challenge(params: &Params, sig_id: &[u8]) -> Result<(Vec<usize>, u32), Error> {
    let lambda = params.lambda();
    let grinding = Grinding::new(params, sig_id);
    let per = grinding.c0.batch();
    let (mut c0, mut c1) = (vec![0u8; per * lambda], vec![0u8; per * lambda]);
    let mut first = 0u32;
    loop {
        grinding.encrypt(first, &mut c0, &mut c1);
        for t in 0..per {
            let nonce = first.wrapping_add(t as u32);
            let block = t * lambda..(t + 1) * lambda;
            if let Some(i_star) =
                challenge_of(params, sig_id, nonce, &c0[block.clone()], &c1[block])
            {
                return Ok((i_star, nonce));
            }
            if nonce == u32::MAX {
                return Err(Error::SigningFailed);
            }
        }
        first = first.wrapping_add(per as u32);
    }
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
    /// Compares the public keys, then `x` without an early exit with the feature `constant-time`.
    fn eq(&self, other: &Self) -> bool {
        if self.public != other.public {
            return false;
        }
        #[cfg(feature = "constant-time")]
        {
            bool::from(self.x.ct_eq(&other.x))
        }
        #[cfg(not(feature = "constant-time"))]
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

    /// The encoding `pk ‖ x`.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(self.public.bytes.clone());
        out.extend_from_slice(&self.x);
        out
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
        let mut mseed = wipe::Secret::new(vec![0u8; lambda]);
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
        let params = &self.params;
        // the salt is published in the signature (`ctgrind`)
        let mut salt = salt.to_vec();
        ctgrind::public(&mut salt[..]);
        let x = &self.x[..];
        let eqs = Equations::expand(params, self.public.mseed_eq());
        let mut com = blc::commit(params, mseed, &salt, x);
        let t1 = linear_rows(params, &eqs, x);
        let (alpha0, mut alpha1) = piop::compute_alpha(params, &eqs, x, &t1, &com);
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
        let sig_id = signature_id(&self.public, &com.com1, &com2, msg);
        let (i_star, nonce) = sample_challenge(params, &sig_id)?;
        let opening = blc::open(params, &com.key, &i_star, &alpha1);
        let mut bytes = sig_id;
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&nonce.to_le_bytes());
        bytes.extend_from_slice(&opening);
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

/// Generates a key pair (`KeyGen`, Algorithm 1): two requests to `rng`, `bitstr_x` of
/// `n·log2|F|` bits, then `mseed_eq` of 2λ bits.
pub fn keygen<R: CryptoRng + ?Sized>(params: &Params, rng: &mut R) -> KeyPair {
    let mut x = wipe::Secret::new(vec![0u8; params.x_bytes()]);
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
    let eqs = Equations::expand_linear(params, &mseed_eq);
    let t1 = eqs.linear(params.base(), x);
    let (m_hat, ext) = (params.m_hat(), params.ext());
    let mut y = vec![0u8; m_hat * params.ext_bytes()];
    // y_i = xᵀÂ_i x + b̂_iᵀx = Σ_j x_j (Â_i x + b̂_i)_j
    for (i, v) in t1.dot(params.base(), x).into_iter().enumerate() {
        ext.set(&mut y, i, v);
    }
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

/// `t1_i = Â_i x + b̂_i` for every equation, `m̂·n` elements, wiped on drop.
fn linear_rows(params: &Params, eqs: &Equations, x: &[u8]) -> wipe::Secret<Vec<u16>> {
    eqs.linear(params.base(), x).values()
}
