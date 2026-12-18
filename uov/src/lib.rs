//! The UOV (unbalanced oil and vinegar) signature scheme of the NIST round-3 specification, for
//! its four parameter sets, uov-Ip, uov-III and uov-V over GF(256) and uov-Is over GF(16), byte
//! compatible with the reference implementation of the round-3 package in its three key formats:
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
//! package and compare digests of the keys and the signatures of all twelve variants with vectors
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
//! The public key is a quadratic map $`P\colon \mathbb{F}_q^n \to \mathbb{F}_q^m`$,
//! $`P(x)_e = x^\top P_e x`$, with upper triangular
//! $`P_e = \begin{pmatrix} P^{(1)}_e & P^{(2)}_e \\ 0 & P^{(3)}_e \end{pmatrix}`$, whose blocks the
//! encodings call `P1`, `P2` and `P3`. The secret oil matrix
//! $`O \in \mathbb{F}_q^{v \times m}`$ spans the oil space $`\{(Oy, y)\}`$, on which $`P`$
//! vanishes: $`P^{(3)}_e = \mathrm{Upper}(O^\top P^{(1)}_e O + O^\top P^{(2)}_e)`$. To sign
//! `msg`, draw a salt, set `t = SHAKE256(msg ‖ salt)` cut to `m` elements, derive a vinegar vector
//! `vin = SHAKE256(msg ‖ salt ‖ sk_seed ‖ ctr)` cut to `v` elements, and solve the linear system
//! $`Lx = \bigl(t_e - \mathit{vin}^\top P^{(1)}_e\, \mathit{vin}\bigr)_e`$ whose rows are
//! $`\mathit{vin}^\top S_e`$, with $`S_e = (P^{(1)}_e + P^{(1)\top}_e)\, O + P^{(2)}_e`$. The
//! signature is $`s = (\mathit{vin} + Ox,\ x)`$ with the salt. Verification checks
//! $`P(s) = t`$.
//!
//! # Fields and encodings
//!
//! uov-Ip, uov-III and uov-V work over GF(256) with the AES polynomial ([`field`]), uov-Is over
//! GF(16) = GF(2)\[x\]/(x⁴ + x + 1) ([`field16`]), and [`Params::q`] tells which. The API takes and
//! gives one field element a byte in both: over GF(16) an element is a byte below 16, in the
//! vectors of [`PublicKey::row`], [`PublicKey::entry`], [`PublicKey::eval`], [`target`] and
//! [`Signature::s`]. The encodings (`to_bytes`, `from_bytes`) are the reference's, which pack two
//! GF(16) elements a byte, the element of even index in the low nibble. Inside, the secret keys
//! and the compressed public keys of uov-Is keep their encodings, and key generation, signing and
//! the public map of the compressed key work on vectors packed the same way, whose products look
//! a byte up by its two nibbles as over GF(256), in tables that give the products of both its
//! elements at once. The expanded public key keeps its rows one element a byte, as
//! [`PublicKey::row`] gives them.
//!
//! Beyond the standard API, [`PublicKey::row`] exposes the coefficients of $`P`$ for proof
//! systems that constrain the map, [`PublicKey::eval`] evaluates it, and every randomized function
//! takes the caller's generator, a [`rand_core::CryptoRng`] of `rand_core` 0.10, the version of
//! `rand` 0.10. With the feature `signature`, the keys implement the traits of the `signature`
//! crate 3.0 (`traits`, see the README).
//!
//! # Side channels
//!
//! With the feature `constant-time`, no branch and no memory address depends on a secret. The
//! scalar field arithmetic is that of the reference, and the Gaussian elimination that of the
//! package's NEON build over GF(256), whole vectors of padded rows with the pivot search under
//! masks, and over GF(16) that of its AVX2 build, rows of 64 elements packed in 32 bytes,
//! transposed from the columns, whose pivot search takes its masks for a whole column at once.
//! Vector products use table lookups in registers, not memory: NEON's `TBL` on AArch64, and on
//! x86-64 AVX2's `VPSHUFB` or else SSSE3's `PSHUFB`, detected at run time with the feature `std`
//! (see `no_std` below), or else, on x86-64 processors without SSSE3 and on 32-bit x86 targets with
//! SSE2 (`i686`), SSE2, which multiplies each byte bit by bit (the sign of the byte selects the
//! multiple of the scalar by that bit's power of x) without lookups, and the elimination builds the
//! table of each multiplier in registers too (`PMUL` and `TBL` with NEON, masks and `PSHUFB` on
//! x86-64 over GF(256), logarithms looked up by `PSHUFB` over GF(16)). On x86-64 processors with
//! AVX-512 (F, BW and VL) and GFNI, the products are the Galois-field instructions instead:
//! `VGF2P8MULB` over GF(256), the field of AES, by the scalar in every byte, `VGF2P8AFFINEQB` over
//! GF(16) packed by the matrix of the scalar, picked from sixteen in registers by `VPERMT2Q`, and
//! the inverse of a pivot by `VGF2P8AFFINEINVQB`, the last bytes of a block of a vector in a
//! register that overlaps the one before, or under a mask of their length in a block shorter than a
//! register (a short vector, or the last block of a long one). The public map of an expanded uov-Is
//! key, whose rows hold one element a byte, looks each byte up once. The portable path of other
//! targets multiplies without tables, eight bytes at a time, and its elimination is the
//! reference's. Its masks pass through an optimization barrier, without which LLVM made the mask of
//! the top bit a branch on x86-64. Building with `RUSTFLAGS='--cfg quadric_uov_backend="portable"'`
//! forces the portable path and the `aes` crate on every target, `"sse2"` keeps x86-64 from SSSE3
//! and above and gives the stream of the public seed to the `aes` crate as well, `"ssse3"` keeps it
//! from AVX2 and VAES, and `"avx2"` from AVX-512 and GFNI: a configuration of the final build, for
//! the tests and the constant-time check of these paths on processors that have more. The `aes`
//! crate still detects AES-NI and VAES at run time, unless its own `--cfg aes_backend="soft"`
//! forces its software AES too. All paths compute the same bytes. Secret keys compare
//! without an early exit. Key generation, the expansion of a seed, signing and the comparison of
//! secret keys run with Arm's DIT set where the processor has it
//! ([`dit`](side_channel_toolkit::dit)), under which Arm requires the time of every
//! data-independent-time instruction not to depend on its data (DDI 0487 M.d, section B1.5.6).
//! Every instruction that these operations apply to secrets is one, `TBL` included, as the audit of
//! the AArch64 assembly of the release builds with `constant-time` shows (`tools/doit`, README,
//! "Side channels"). Others (`UDIV`, `FMOV`, branches) appear only on public values. Without the
//! feature, the pivot search, the comparison of secret keys and the portable products run in
//! variable time, and no guard sets DIT. Signing retries a vinegar vector exactly when its linear
//! system is singular, which reveals the number of attempts, as in the reference.
//!
//! The secrets are wiped on drop, the buffers by `memset` and an empty block of inline assembly
//! that keeps the writes, and key generation, the expansion of a seed and signing overwrite the
//! stack below their frames, with the feature `zeroize`, on by default ([`wipe`]). The test
//! `tests/ctgrind.rs` runs key generation, signing and the public map at a secret point under
//! Valgrind's Memcheck with every secret marked undefined ([`ctgrind`], the feature `ctgrind`),
//! which then reports each branch and each memory address that depends on a secret. Valgrind 3.26
//! does not run AVX-512 or GFNI, and its processor reports neither, so under it the crate takes
//! AVX2. On x86-64 the instructions applied to secrets are checked instead, against Intel's list of
//! data operand independent timing instructions, in the builds for ten target processors with and
//! without the feature `constant-time`, of which the README leaves `bdver2` and `core2` out of the
//! claim (`tools/doit`, README, "Side channels"). The tests and the known answers run on riscv64
//! and 32-bit Arm under QEMU too (`tools/qemu`), where the portable path takes the forms of other
//! targets.
//!
//! # Backends
//!
//! [`Backend::selected`] tells which code multiplies on this processor: NEON on AArch64, on x86-64
//! AVX-512 with GFNI, or else AVX2, or else SSSE3, on processors that have them, or else SSE2 on
//! x86-64 and on 32-bit x86 targets that have it, and the portable products elsewhere. All give the
//! same outputs, in both fields. AES-128-CTR, whose inputs are all public, uses the AES
//! instructions where the processor has them (FEAT_AES, AES-NI, VAES, on 512-bit registers with
//! AVX-512) and the `aes` crate elsewhere.
//!
//! # `no_std`
//!
//! The crate needs `alloc` and, with the feature `std` (on by default), the standard library,
//! which detects AVX-512 (F, BW and VL), GFNI, AVX2, SSSE3, AES-NI, VAES, the AES instructions of
//! AArch64 and DIT at run time. Without `std` the crate is `no_std` and uses only what the target
//! enables at compile time, for example with `-C target-feature=+avx2,+aes` or
//! `-C target-cpu=native`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

use alloc::{borrow::Cow, vec, vec::Vec};
use core::marker::PhantomData;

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

/// `$body` with the type `$f` naming the field of the parameter set `$params` and the layout of
/// its vectors inside the keys (`gf256::Gf16Packed` for uov-Is, two elements a byte as in the
/// encodings, `gf256::Gf256` for the others), for the code generic over the field: one test of a
/// public value, then the code of that field.
macro_rules! with_field {
    ($params:expr, $f:ident => $body:expr) => {
        if $params.gf16() {
            type $f = $crate::gf256::Gf16Packed;
            $body
        } else {
            type $f = $crate::gf256::Gf256;
            $body
        }
    };
}

mod aligned;
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
mod f1600;
mod gf16;
mod gf256;
mod matrix;
mod opaque;
mod params;
mod prng;
mod secret_bytes;
// The probes of the repository's `tools/sites` (its README), only with `--cfg quadric_uov_probes`.
#[cfg(quadric_uov_probes)]
#[doc(hidden)]
pub mod probes;
mod sponge;
#[cfg(feature = "signature")]
mod traits;

use side_channel_toolkit::{ctgrind, wipe};

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
#[cfg(feature = "zeroize")]
use zeroize::ZeroizeOnDrop;

use crate::aligned::Aligned;
use crate::gf256::Field;
pub use crate::params::{MAX_ATTEMPTS, PK_SEED_BYTES, Params, SALT_BYTES, SK_SEED_BYTES, triangle};
pub use crate::secret_bytes::SecretBytes;
use crate::sponge::{Shake256, Shake256Reader};
/// `rand_core` 0.10, whose [`CryptoRng`] key generation and signing take,
/// re-exported so that callers can name its traits and wrappers without depending on it.
pub use rand_core;
/// The `signature` crate 3.0, whose traits the keys implement with the feature `signature`,
/// re-exported so that callers can name them without depending on it.
#[cfg(feature = "signature")]
pub use signature;

/// The arithmetic of GF(256), the field of uov-Ip, uov-III and uov-V, for proof systems that
/// evaluate the public map (the AES polynomial `0x11b`).
pub mod field {
    pub use crate::gf256::{MulTable, add, inv, madd, madd_table, mul, portable, scale, xtime};
}

/// The arithmetic of GF(16) = GF(2)\[x\]/(x⁴ + x + 1), the field of uov-Is (the reference's
/// `gf16.h`), for proof systems that evaluate the public map: an element is a byte below 16, its
/// bit `i` the coefficient of `xⁱ`. The sum of two elements is their XOR ([`field::add`] on
/// vectors). The functions take only the low nibbles of their operands and run in constant time:
/// the product is one integer product of the bits spread apart on x86 and AArch64, where Intel
/// lists the multiply instruction and Arm's DIT covers it, and the loop of masks of the bits,
/// shifts, AND and XOR only, on other targets, whose multiplies may take a time that depends on
/// their operands ([`field16::mul`]).
pub mod field16 {
    pub use crate::gf16::{inv, mul, xtime};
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
    /// A vector over GF(16) with a byte that is not an element, one above 15 ([`Signature::new`]
    /// for uov-Is).
    InvalidElement,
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
            Self::InvalidElement => write!(f, "a byte above 15 in a vector over GF(16)"),
        }
    }
}

impl core::error::Error for Error {}

/// The code that multiplies on this processor ([`Backend::selected`]): the products of vectors by
/// field elements in key generation, the expansion of a secret seed, signing and verification,
/// and the Gaussian elimination of signing, for every parameter set. Every backend gives the same
/// outputs. With the feature `constant-time`, each runs on secrets without a branch or a memory
/// address that depends on them (see the side channels above).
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
    /// AVX-512 (F, BW and VL) with GFNI on x86-64 processors that have them: the products of the
    /// Galois-field instructions, 32 or 64 bytes at a time by the length of the vectors,
    /// `VGF2P8MULB` over GF(256), whose field is AES's and this crate's, and over GF(16) packed two
    /// elements a byte `VGF2P8AFFINEQB` by the matrix of the scalar, both elements of a byte at
    /// once. The public map of an expanded uov-Is key, whose rows hold one element a byte, looks
    /// its bytes up in tables by `VPSHUFB`, as with AVX2.
    Avx512,
    /// SSE2 on 32-bit x86 targets that have it (`i686`) and on x86-64 processors without SSSE3:
    /// each byte multiplied bit by bit, the sign of the byte (`PCMPGTB`) selecting the multiple of
    /// the scalar by that bit's power of the generator, sixteen bytes at a time, without lookups.
    Sse2,
}

impl Backend {
    /// The backend of this build on this processor: NEON on AArch64 targets with NEON, on x86-64
    /// AVX-512 with GFNI, or else AVX2, or else SSSE3, where the processor has them (detected at
    /// run time with the feature `std`, otherwise only if the target enables them), or else SSE2,
    /// which 32-bit x86 targets such as `i686` have too, and the portable products elsewhere.
    /// `--cfg quadric_uov_backend="portable"` forces the portable products everywhere, `"sse2"`
    /// keeps x86-64 from SSSE3 and above, `"ssse3"` from AVX2 and AVX-512, and `"avx2"` from
    /// AVX-512.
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
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            gf256::Backend::Avx512(_) => Self::Avx512,
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            gf256::Backend::Sse2(_) => Self::Sse2,
        }
    }

    /// The name of the backend: `"neon"`, `"avx512"`, `"avx2"`, `"ssse3"`, `"sse2"` or
    /// `"portable"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Neon => "neon",
            Self::Avx512 => "avx512",
            Self::Avx2 => "avx2",
            Self::Ssse3 => "ssse3",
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

/// Whether every byte of `x` is an element of the field of `params`: always over GF(256), and over
/// GF(16) when every byte is below 16. The bytes may be secret: they are combined without a branch,
/// one at a time through an optimization barrier, since LLVM ends a vectorized OR of a slice on
/// AArch64 with `FMOV` (general), which Arm's DIT does not cover. Only the answer is made public
/// (`ctgrind`).
fn elements_valid(params: &Params, x: &[u8]) -> bool {
    if !params.gf16() {
        return true;
    }
    let mut all = 0u8;
    for &e in x {
        all |= core::hint::black_box(e);
    }
    ctgrind::declassify(all >> 4) == 0
}

/// The elements that `bytes` encode: the bytes themselves over GF(256), borrowed, and the nibbles
/// over GF(16), the low one of each byte first.
fn decode<'a>(params: &Params, bytes: &'a [u8]) -> Cow<'a, [u8]> {
    if params.gf16() {
        Cow::Owned(gf16::unpack(bytes))
    } else {
        Cow::Borrowed(bytes)
    }
}

/// Appends the encoding of `elements` to `out`: the elements themselves over GF(256), two to a
/// byte over GF(16). Within the capacity of `out` if it has room, so that an encoding of secrets
/// leaves no copy in a freed buffer.
fn encode_into(params: &Params, elements: &[u8], out: &mut Vec<u8>) {
    if params.gf16() {
        let start = out.len();
        out.resize(start + elements.len() / 2, 0);
        gf16::pack_into(elements, &mut out[start..]);
    } else {
        out.extend_from_slice(elements);
    }
}

/// `count` elements read from `reader`: `count` bytes over GF(256), and over GF(16) `count / 2`
/// bytes unpacked, the low nibble first (`hash_final_digest` of `_PUB_M_BYTE` or `_V_BYTE` bytes).
/// The packed bytes of a GF(16) read go through `packed`, a buffer of `count / 2` bytes that the
/// caller wipes if they are secret.
fn read_elements(params: &Params, reader: &mut Shake256Reader, out: &mut [u8], packed: &mut [u8]) {
    if params.gf16() {
        reader.read(packed);
        gf16::unpack_into(packed, out);
    } else {
        reader.read(out);
    }
}

/// `SHAKE256(msg ‖ salt)` cut to `m` field elements (`m` bytes, or `m / 2` bytes unpacked over
/// GF(16)), the target of a signature (`_ov_verify`).
pub fn target(params: &Params, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(msg);
    h.update(salt);
    let mut t = vec![0u8; params.m()];
    let mut packed = vec![0u8; params.bytes_of(params.m()) * usize::from(params.gf16())];
    read_elements(params, &mut h.finalize_xof(), &mut t, &mut packed);
    t
}

/// `pk_seed ‖ O = SHAKE256(sk_seed)`, `O` as its encoding (`o_bytes`), the layout of the keys.
fn expand_seed(params: &Params, seed: &[u8; SK_SEED_BYTES]) -> ([u8; PK_SEED_BYTES], Aligned) {
    let mut h = Shake256::default();
    h.update(seed);
    let mut reader = h.finalize_xof();
    let mut pk_seed = [0u8; PK_SEED_BYTES];
    reader.read(&mut pk_seed);
    let mut o = Aligned::zeroed(params.o_bytes());
    reader.read(&mut o);
    (pk_seed, o)
}

/// The elements of `O` from its encoding `o`, the scalars of the products by `O`: one a byte, in
/// a buffer wiped on drop.
fn oil_elements(params: &Params, o: &[u8]) -> wipe::SecretVec<u8> {
    wipe::SecretVec::from_vec(if params.gf16() {
        gf16::unpack(o)
    } else {
        o.to_vec()
    })
}

/// `P1` and `P2`, expanded from the public seed as their encodings, the layout of the keys.
fn expand_p1_p2(params: &Params, pk_seed: &[u8; PK_SEED_BYTES]) -> (Aligned, Aligned) {
    let mut stream = prng::Ctr::new(pk_seed);
    let mut p1 = Aligned::with_capacity(params.p1_bytes());
    stream.append(p1.vec(), params.p1_bytes());
    let mut p2 = Aligned::with_capacity(params.p2_bytes());
    stream.append(p2.vec(), params.p2_bytes());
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

/// The bytes of stack that key generation, the expansion of a seed and signing overwrite after they
/// return ([`wipe::wipe_stack`]): more than twice what they use in an optimized build, which was at
/// most 2,928 bytes on AArch64 macOS (signing uov-Is from the seed, 2026-12-13), 3,760 on x86-64
/// Linux with AVX2 (signing uov-Is from the seed with the feature `constant-time`, AMD EPYC Milan,
/// 2026-12-15) and 2,872 with AVX-512 and GFNI (the same, under Intel SDE as a Sapphire Rapids,
/// 2026-12-13), as the test `stack_wipe_covers_the_operations` measures them (rustc 1.100,
/// side-channel-toolkit's `stack_depth` over the four operations of the four sets, with and without
/// the feature `constant-time`, the most of three new threads, without the feature `zeroize`). A
/// larger wipe would only cost stack: a thread that runs these needs about this much more.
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
    let mut p3 = Aligned::zeroed(params.p3_bytes());
    let b = gf256::Backend::detect();
    let elements = oil_elements(params, &o);
    let s = with_field!(params, F => {
        matrix::s_and_p3::<F>(b, params, &p1, p2, &elements, Some(&mut *p3))
    });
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

/// An expanded secret key `(sk_seed, O, P1, S)` (`sk_t`), kept as its encoding (two elements a
/// byte over GF(16)). Wiped on drop by `memset` ([`wipe`]): about 280 KB for uov-Ip and 350 KB for
/// uov-Is.
#[derive(Clone)]
pub struct SecretKey {
    params: Params,
    seed: [u8; SK_SEED_BYTES],
    o: Aligned,
    p1: Aligned,
    s: Aligned,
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
        self.o.zeroize();
        self.p1.zeroize();
        self.s.zeroize();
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
        let same = equal(&self.seed, &other.seed)
            && equal(&self.o, &other.o)
            && equal(&self.p1, &other.p1)
            && equal(&self.s, &other.s);
        same_set(&self.params, &other.params) && same
    }
}

/// Whether two parameter sets, which are public, are the same, in a function of its own: their
/// names compare by the C library's `bcmp`, which the audit of the instructions applied to secrets
/// (`tools/doit`) admits here alone, outside every function that sees a secret.
#[inline(never)]
fn same_set(a: &Params, b: &Params) -> bool {
    a == b
}

/// `a == b` with early exits, for the comparison of secret keys without the feature
/// `constant-time`. On x86-64 and 32-bit x86 eight bytes at a time through an optimization barrier
/// ([`crate::opaque`]): `==` of slices calls the C library's `bcmp`, outside the binary and so
/// outside its audit (`tools/doit`).
#[cfg(not(feature = "constant-time"))]
fn equal(a: &[u8], b: &[u8]) -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let (a8, a_tail) = a.as_chunks::<8>();
        let (b8, b_tail) = b.as_chunks::<8>();
        a.len() == b.len()
            && a8
                .iter()
                .zip(b8)
                .all(|(x, y)| crate::opaque::word(u64::from_ne_bytes(*x)) == u64::from_ne_bytes(*y))
            && a_tail
                .iter()
                .zip(b_tail)
                .all(|(x, y)| crate::opaque::byte(*x) == *y)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        a == b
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
        let b = gf256::Backend::detect();
        let elements = oil_elements(params, &o);
        let s =
            with_field!(params, F => matrix::s_and_p3::<F>(b, params, &p1, p2, &elements, None));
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
            o: Aligned::from_slice(o),
            p1: Aligned::from_slice(p1),
            s: Aligned::from_slice(s),
        })
    }

    /// The classic and pkc format `sk_seed ‖ O ‖ P1 ‖ S`, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        let mut out = Vec::with_capacity(self.params.expanded_sk_bytes());
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.o);
        out.extend_from_slice(&self.p1);
        out.extend_from_slice(&self.s);
        SecretBytes::new(out)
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
    /// `SHAKE256(msg ‖ salt ‖ sk_seed ‖ ctr)` cut to `v` elements, for `ctr = 0, 1, …, 255`.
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
        with_field!(p, F => sign_core::<F>(p, &self.seed, &self.p1, &self.o, msg, salt, |b, vt| {
            matrix::linear_part::<F>(b, p, &self.s, vt)
        }))
    }

    /// The compressed secret key of this key, its seed.
    pub fn compressed(&self) -> CompressedSecretKey {
        CompressedSecretKey::new(&self.params, &self.seed)
    }
}

/// The signing loop of `ov_sign_core` over the field `F`, for a key whose linear part
/// `linear(backend, tables)` is the matrix `vinegarᵀ S` of the linear system, given the tables of
/// the vinegar values. `p1` and `o` are in the layout of the keys, the encoding: over GF(16) the
/// vectors (the target, the vinegar, the entries of `P1`, the columns of `O`, the partial sums)
/// keep two elements a byte, and only the scalars (the vinegar values that the tables are made
/// of, the solution `x`) and the signature take one a byte. Called with DIT set. Not inlined: the
/// callers hold a copy for each field, and inlined both shared one frame, 672 bytes deeper for
/// signing from the seed (AArch64, `wipe::stack_depth`, 2026-12-09).
#[inline(never)]
fn sign_core<F: Field>(
    p: &Params,
    seed: &[u8; SK_SEED_BYTES],
    p1: &[u8],
    o: &[u8],
    msg: &[u8],
    salt: &[u8; SALT_BYTES],
    linear: impl Fn(gf256::Backend, &[gf256::MulTable]) -> Vec<u8>,
) -> Result<Signature, Error> {
    debug_assert!(!F::ONE_LOOKUP, "the keys keep GF(16) packed");
    let (v, m) = (p.v(), p.m());
    let b = gf256::Backend::detect();
    let mut h = Shake256::default();
    h.update(msg);
    h.update(salt);
    let mut h_vinegar = h.clone();
    // the target as its encoding, the first bytes of the hash
    let mut t = vec![0u8; F::bytes(m)];
    h.finalize_xof().read(&mut t);
    h_vinegar.update(seed);
    // the vinegar as its encoding, and over GF(16) also one element a byte for the tables
    let mut encoded = wipe::SecretVec::from_vec(vec![0u8; F::bytes(v)]);
    let mut vinegar = wipe::SecretVec::from_vec(vec![0u8; if F::PACKED { v } else { 0 }]);
    for attempt in 0..MAX_ATTEMPTS {
        let mut hv = h_vinegar.clone();
        // MAX_ATTEMPTS = 256: the counter is one byte
        hv.update(&[attempt as u8]);
        hv.finalize_xof().read(&mut encoded);
        let values: &[u8] = if F::PACKED {
            gf16::unpack_into(&encoded, &mut vinegar);
            &vinegar
        } else {
            &encoded
        };
        // the tables in `wipe::Secret`, which wipes each by its two halves of 16 bytes (as `xt`
        // of `Evaluation`)
        let vt = wipe::Secret::new(b.tables::<F>(values));
        let l = wipe::Scratch::from_vec(linear(b, &vt));
        let mut rhs = wipe::Scratch::from_vec(matrix::vinegar_part::<F>(b, p, p1, &vt));
        field::add(&mut rhs, &t);
        let Some(x) = matrix::solve::<F>(b, m, &l, &rhs) else {
            continue;
        };
        let x = wipe::SecretVec::from_vec(x);
        // s = vinegar + O x, column j of O being the vector o[j·v..(j + 1)·v] of the layout, the
        // encoding of the first v elements of the signature
        let mut sv = encoded.to_vec();
        b.dot_scalars::<F>(&mut sv, o, F::bytes(v), &x);
        let mut s = if F::PACKED { gf16::unpack(&sv) } else { sv };
        s.extend_from_slice(&x);
        return Ok(Signature {
            params: *p,
            s,
            salt: *salt,
        });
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
        let same = equal(&self.seed, &other.seed);
        same_set(&self.params, &other.params) && same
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

    /// The pkc-skc format, the seed, in bytes wiped on drop ([`SecretBytes`]).
    pub fn to_bytes(&self) -> SecretBytes {
        SecretBytes::new(self.seed.to_vec())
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
        let elements = oil_elements(p, &o);
        // P1 and P2 come from the public seed: public, like the public key (`ctgrind`)
        ctgrind::public(&mut pk_seed);
        let (p1, p2) = expand_p1_p2(p, &pk_seed);
        with_field!(p, F => sign_core::<F>(p, &self.seed, &p1, &o, msg, salt, |b, vt| {
            matrix::linear_part_implicit::<F>(b, p, &p1, &p2, &elements, vt)
        }))
    }
}

/// The bytes of the encodings of the rows of `P1 ‖ P2` that the expansion of a uov-Is public key
/// takes from the stream before it unpacks them ([`CompressedPublicKey::expand`]). 0.2.3 stored
/// the whole key as its encoding first and unpacked it into a second buffer, which took 1.04 to
/// 1.05 times the time of 0.2.2 on the Apple M4. A row at a time took 1.03 to 1.07 times the
/// time of 0.2.3 on an AMD EPYC (Zen 3). With chunks of 64 KiB the expansion takes 0.89 to 0.90
/// times the time of 0.2.3 on the M4 and 0.97 to 0.98 on the EPYC (both versions in one process,
/// alternated call by call, 2026-12-12). Of the sizes from 4 to 384 KiB, timed in one build and
/// one process with the size read from a variable, 64 KiB came within 0.2 % of the fastest on the
/// M4 (96 KiB) and 0.7 % on the EPYC (128 KiB). 16 KiB took 1.01 to 1.02 times its time on both,
/// and every size from 192 KiB on 1.06 to 1.08 times its time on the M4.
const EXPAND_CHUNK: usize = 64 * 1024;

/// A compressed public key `pk_seed ‖ P3` (`cpk_t`), the public key of the pkc and pkc-skc
/// formats, kept as its encoding (two elements a byte over GF(16)).
#[derive(Clone, PartialEq, Eq)]
pub struct CompressedPublicKey {
    params: Params,
    pk_seed: [u8; PK_SEED_BYTES],
    p3: Aligned,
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
            p3: Aligned::from_slice(p3),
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
    /// goes straight into the rows of the key, as their encodings. Over GF(16), where the key
    /// keeps one element a byte, the rows of `P1 ‖ P2` go through a buffer of 64 KiB and are
    /// unpacked from there, and `P3` from this key.
    pub fn expand(&self) -> PublicKey {
        let p = &self.params;
        let (n, v, mb) = (p.n(), p.v(), p.bytes_of(p.m()));
        let mut p1 = prng::Ctr::new(&self.pk_seed);
        let mut p2 = prng::Ctr::at(&self.pk_seed, p.p1_bytes());
        if p.gf16() {
            let mut upper = Aligned::with_capacity(2 * p.expanded_pk_bytes());
            let mut chunk = Aligned::with_capacity(EXPAND_CHUNK.max(n * mb));
            for j in 0..v {
                let len = (v - j + p.m()) * mb;
                if chunk.len() + len > EXPAND_CHUNK {
                    gf16::unpack_append(upper.vec(), &chunk);
                    chunk.clear();
                }
                p1.append(chunk.vec(), (v - j) * mb);
                p2.append(chunk.vec(), p.m() * mb);
            }
            gf16::unpack_append(upper.vec(), &chunk);
            // the rows of `P3` one after another: its whole upper triangle
            debug_assert_eq!(self.p3.len(), matrix::tri_offset(p.m(), p.m(), p.m(), mb));
            gf16::unpack_append(upper.vec(), &self.p3);
            return PublicKey { params: *p, upper };
        }
        let mut rows = Aligned::with_capacity(p.expanded_pk_bytes());
        for j in 0..v {
            p1.append(rows.vec(), (v - j) * mb);
            p2.append(rows.vec(), p.m() * mb);
        }
        for j in v..n {
            rows.vec().extend_from_slice(self.p3_row(j));
        }
        PublicKey::from_rows(p, rows)
    }

    /// Row `j ≥ v` of the upper triangle of the public map, a row of `P3`, as its encoding.
    fn p3_row(&self, j: usize) -> &[u8] {
        let p = &self.params;
        let (n, v, mb) = (p.n(), p.v(), p.bytes_of(p.m()));
        &self.p3[matrix::tri_offset(j - v, j - v, p.m(), mb)..][..(n - j) * mb]
    }

    /// Verifies a signature (`ov_expand_and_verify`). The rows of `P1 ‖ P2` are expanded one at a
    /// time into a buffer and added to the public map there, so that no expanded key is stored:
    /// a verifier of many signatures expands once ([`Self::expand`]) and keeps the [`PublicKey`].
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        if !same_set(&sig.params, &self.params) {
            return false;
        }
        let expected = target(&self.params, msg, &sig.salt);
        // constant time comparison, as `_ov_verify`
        bool::from(expected.ct_eq(&self.eval(&sig.s)))
    }

    /// The public map at `x`, a point of `n` elements, as [`PublicKey::eval`] of the expanded key,
    /// with the rows of `P1 ‖ P2` expanded one at a time, as their encodings (two elements a byte
    /// over GF(16), the layout of [`with_field!`]).
    fn eval(&self, x: &[u8]) -> Vec<u8> {
        let p = &self.params;
        with_field!(p, F => {
            let (n, v, mb) = (p.n(), p.v(), F::bytes(p.m()));
            let mut eval = Evaluation::<F>::new(p, x);
            let mut p1 = prng::Ctr::new(&self.pk_seed);
            let mut p2 = prng::Ctr::at(&self.pk_seed, p.p1_bytes());
            let mut row = Vec::with_capacity(n * mb);
            for j in 0..v {
                row.clear();
                p1.append(&mut row, (v - j) * mb);
                p2.append(&mut row, p.m() * mb);
                eval.add_row(j, &row);
            }
            for j in v..n {
                eval.add_row(j, self.p3_row(j));
            }
            eval.finish()
        })
    }
}

/// The public map at a point over the field `F`, $`P(x) = \sum_j x_j \sum_{k \ge j} x_k P_{jk}`$,
/// summed row by row of the upper triangle. It uses no memory address that depends on `x`, which
/// may be secret (crate docs, "Side channels"): the point's tables and the partial sums are wiped.
struct Evaluation<F: Field> {
    b: gf256::Backend,
    /// The tables of the point. `wipe::Secret` wipes each table by its two halves of 16 bytes, and
    /// the vector never grows. With side-channel-toolkit 0.2.1 that was half the writes of
    /// `wipe::SecretVec`'s eight bytes a write (0.02 to 0.09 % fewer instructions a verification,
    /// and 0.1 % a key generation and an expansion of the seed of uov-Is for the tables of `O`,
    /// Cachegrind on x86-64, 2026-12-12). 0.2.3's `SecretVec` wipes by `memset`: with it for these
    /// tables, those of `O` and those of the vinegar values, every operation took 0.943 to 1.014
    /// times the time of this form (AVX2, with and without `constant-time`, the medians of five
    /// processes), inside the range that a copy of the same code under another name gives, 0.926 to
    /// 1.031 (AMD EPYC Milan, 2026-12-17).
    xt: wipe::Secret<Vec<gf256::MulTable>>,
    y: Vec<u8>,
    tmp: wipe::Scratch,
    field: PhantomData<F>,
}

impl<F: Field> Evaluation<F> {
    /// The sum over no rows at `x`, a point of `n` elements (one a byte).
    fn new(params: &Params, x: &[u8]) -> Self {
        let mb = F::bytes(params.m());
        let b = gf256::Backend::detect();
        Self {
            b,
            xt: wipe::Secret::new(b.tables::<F>(x)),
            y: vec![0u8; mb],
            tmp: wipe::Scratch::zeroed(mb),
            field: PhantomData,
        }
    }

    /// Adds row `j`: the entries `(j, k)`, `k = j, …, n − 1`, each `m` elements in the layout of
    /// `F`.
    fn add_row(&mut self, j: usize, row: &[u8]) {
        self.tmp.fill(0);
        self.b
            .dot::<F>(&mut self.tmp, row, self.y.len(), &self.xt[j..]);
        self.b.madd_table::<F>(&mut self.y, &self.tmp, &self.xt[j]);
    }

    /// `P(x)`, `m` elements one a byte, once every row is added.
    fn finish(self) -> Vec<u8> {
        if F::PACKED {
            gf16::unpack(&self.y)
        } else {
            self.y
        }
    }
}

/// An expanded public key: the upper triangular matrices `P_e` of the public map, the public
/// key of the classic format.
///
/// Stored row by row over the upper triangle of the $`n \times n`$ matrix, each entry the `m`
/// elements of the `m` equations ([`Self::row`]), one a byte also over GF(16). The classic
/// encoding `P1 ‖ P2 ‖ P3` orders the same entries by block.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    params: Params,
    upper: Aligned,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("params", &self.params.name())
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// The key of the rows of the upper triangle as their encodings (packed over GF(16)).
    fn from_rows(params: &Params, rows: Aligned) -> Self {
        debug_assert_eq!(rows.len(), params.expanded_pk_bytes());
        Self {
            params: *params,
            upper: if params.gf16() {
                let mut upper = Aligned::with_capacity(2 * rows.len());
                gf16::unpack_append(upper.vec(), &rows);
                upper
            } else {
                rows
            },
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
        let (n, v, m) = (params.n(), params.v(), params.m());
        let mb = params.bytes_of(m);
        let mut rows = Aligned::with_capacity(params.expanded_pk_bytes());
        for j in 0..v {
            rows.vec()
                .extend_from_slice(&p1[matrix::tri_offset(j, j, v, mb)..][..(v - j) * mb]);
            rows.vec().extend_from_slice(&p2[j * m * mb..][..m * mb]);
        }
        for j in v..n {
            rows.vec()
                .extend_from_slice(&p3[matrix::tri_offset(j - v, j - v, m, mb)..][..(n - j) * mb]);
        }
        Ok(Self::from_rows(params, rows))
    }

    /// The classic format `P1 ‖ P2 ‖ P3`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let p = &self.params;
        let (n, v, m) = (p.n(), p.v(), p.m());
        let mut out = Vec::with_capacity(p.expanded_pk_len());
        let mut p2 = Vec::with_capacity(p.p2_len());
        for j in 0..n {
            let row = self.row(j);
            if j < v {
                let (left, right) = row.split_at((v - j) * m);
                out.extend_from_slice(left);
                p2.extend_from_slice(right);
            } else {
                if j == v {
                    out.extend_from_slice(&p2);
                }
                out.extend_from_slice(row);
            }
        }
        if p.gf16() {
            let mut packed = vec![0u8; out.len() / 2];
            gf16::pack_into(&out, &mut packed);
            packed
        } else {
            out
        }
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Row `j` of the upper triangle: the entries `(j, k)` for `k = j, …, n − 1`, each `m`
    /// elements (one a byte, below 16 over GF(16)), element `e` of entry `(j, k)` being the
    /// coefficient of $`x_j x_k`$ in $`P(x)_e`$.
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

    /// The public map $`P(x) = (x^\top P_e x)_e`$, `m` elements. It uses no memory address that
    /// depends on `x`, which may be secret (crate docs, "Side channels").
    ///
    /// # Panics
    /// If `x` does not have `n` elements, or over GF(16) if a byte of `x` is above 15.
    pub fn eval(&self, x: &[u8]) -> Vec<u8> {
        let p = &self.params;
        let n = p.n();
        assert_eq!(x.len(), n, "a point of {n} elements");
        assert!(
            elements_valid(p, x),
            "a point over GF(16) with a byte above 15"
        );
        // the point may be secret (a signature that its holder keeps secret and checks): its
        // tables and the partial sums are wiped
        fn eval_rows<F: Field>(key: &PublicKey, x: &[u8]) -> Vec<u8> {
            let mut eval = Evaluation::<F>::new(&key.params, x);
            for j in 0..key.params.n() {
                eval.add_row(j, key.row(j));
            }
            eval.finish()
        }
        // the rows hold one element a byte, also over GF(16), whose products then take one
        // lookup of each byte
        if p.gf16() {
            eval_rows::<gf256::Gf16>(self, x)
        } else {
            eval_rows::<gf256::Gf256>(self, x)
        }
    }

    /// Verifies a signature (`ov_verify`): `P(s) = SHAKE256(msg ‖ salt)` cut to `m` elements.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        if !same_set(&sig.params, &self.params) {
            return false;
        }
        let expected = target(&self.params, msg, &sig.salt);
        let actual = self.eval(&sig.s);
        // constant time comparison, as `_ov_verify`
        bool::from(expected.ct_eq(&actual))
    }
}

/// A signature `(s, salt)` with $`s \in \mathbb{F}_q^n`$ (one element a byte), encoded
/// `s ‖ salt` with `s` packed two elements a byte over GF(16). Public as a signature, but it can be
/// wiped ([`Zeroize`]) by a user for whom it is a secret, such as a holder who proves knowledge of
/// it without showing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    params: Params,
    s: Vec<u8>,
    salt: [u8; SALT_BYTES],
}

impl Signature {
    /// Assembles a signature from its parts.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] if `s` does not have `n` elements, [`Error::InvalidElement`] if
    /// over GF(16) a byte of `s` is above 15.
    pub fn new(params: &Params, s: Vec<u8>, salt: [u8; SALT_BYTES]) -> Result<Self, Error> {
        check_length(&s, params.n())?;
        if !elements_valid(params, &s) {
            return Err(Error::InvalidElement);
        }
        Ok(Self {
            params: *params,
            s,
            salt,
        })
    }

    /// Decodes `s ‖ salt`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_bytes(params: &Params, bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes, params.signature_bytes())?;
        let (s, salt) = bytes.split_at(params.bytes_of(params.n()));
        Ok(Self {
            params: *params,
            s: decode(params, s).into_owned(),
            salt: salt.try_into().expect("16 bytes"),
        })
    }

    /// The encoding `s ‖ salt`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.params.signature_bytes());
        encode_into(&self.params, &self.s, &mut out);
        out.extend_from_slice(&self.salt);
        out
    }

    /// The parameter set.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The preimage `s`, `n` elements (one a byte).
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

    /// The product of the field of `params`.
    fn mul_in(params: &Params) -> fn(u8, u8) -> u8 {
        if params.gf16() {
            field16::mul
        } else {
            field::mul
        }
    }

    /// A random element of the field of `params`.
    fn random_element(rng: &mut StdRng, params: &Params) -> u8 {
        rng.random::<u8>() & if params.gf16() { 0x0f } else { 0xff }
    }

    /// The feature `zeroize` reaches side-channel-toolkit, where it decides what wipes by
    /// itself, and nothing else in this repository's builds turns it on.
    #[test]
    fn zeroize_takes_effect_in_side_channel_toolkit() {
        assert_eq!(wipe::ENABLED, cfg!(feature = "zeroize"));
    }

    /// The report names the backend that the dispatch takes: NEON wherever the target has it, on
    /// x86-64 AVX-512 with GFNI, or else AVX2, or else SSSE3, where the processor has them (or the
    /// target enables them, without `std`), or else SSE2 where the target has it (x86-64 and
    /// `i686`), the portable products otherwise, and always with `--cfg
    /// quadric_uov_backend="portable"`. `"sse2"` keeps x86-64 from SSSE3 and above, `"ssse3"`
    /// from AVX2, and `"avx2"` from AVX-512.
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
            let (avx512, avx2, ssse3) = {
                let sse2 = cfg!(quadric_uov_backend = "sse2");
                (
                    has_x86_feature!("avx512f")
                        && has_x86_feature!("avx512bw")
                        && has_x86_feature!("avx512vl")
                        && has_x86_feature!("gfni")
                        && has_x86_feature!("avx2")
                        && !sse2
                        && !cfg!(any(
                            quadric_uov_backend = "ssse3",
                            quadric_uov_backend = "avx2"
                        )),
                    has_x86_feature!("avx2") && !sse2 && !cfg!(quadric_uov_backend = "ssse3"),
                    has_x86_feature!("ssse3") && !sse2,
                )
            };
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let (avx512, avx2, ssse3) = (false, false, false);
            if avx512 {
                Backend::Avx512
            } else if avx2 {
                Backend::Avx2
            } else if ssse3 {
                Backend::Ssse3
            } else if cfg!(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )) {
                Backend::Sse2
            } else {
                Backend::Portable
            }
        };
        assert_eq!(selected, expected);
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if !forced
            && !cfg!(any(
                quadric_uov_backend = "sse2",
                quadric_uov_backend = "ssse3",
                quadric_uov_backend = "avx2"
            ))
        {
            assert_eq!(
                selected == Backend::Avx512,
                std::arch::is_x86_feature_detected!("avx512f")
                    && std::arch::is_x86_feature_detected!("avx512bw")
                    && std::arch::is_x86_feature_detected!("avx512vl")
                    && std::arch::is_x86_feature_detected!("gfni")
                    && std::arch::is_x86_feature_detected!("avx2")
            );
        }
        assert_eq!(format!("{selected}"), selected.name());
        assert_eq!(
            [
                Backend::Neon,
                Backend::Avx512,
                Backend::Avx2,
                Backend::Ssse3,
                Backend::Sse2,
                Backend::Portable
            ]
            .map(Backend::name),
            ["neon", "avx512", "avx2", "ssse3", "sse2", "portable"]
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

    /// A dense matrix over the field of a parameter set, row major.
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
        fn mul(&self, other: &Self, mul: fn(u8, u8) -> u8) -> Self {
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
    /// uov-Ip and a uov-Is key without the batched code: `P3_e = Upper(Oᵀ P1_e O + Oᵀ P2_e)`,
    /// `S_e = (P1_e + P1_eᵀ) O + P2_e`, and `P` vanishes on the oil space.
    #[test]
    fn key_generation_relations_hold_in_dense_form() {
        for p in [Params::IP, Params::IS] {
            let (n, v, m) = (p.n(), p.v(), p.m());
            let mul = mul_in(&p);
            let pair = keygen_from_seed(&p, &[7u8; 32]);
            // the encodings as elements, one a byte
            let pk = decode(&p, &pair.public.expand().to_bytes()).into_owned();
            let sk = pair.secret.to_bytes();
            let sk = decode(&p, &sk[SK_SEED_BYTES..]).into_owned();
            let (p1, rest) = pk.split_at(p.p1_len());
            let (p2, p3) = rest.split_at(p.p2_len());
            let o_elements = &sk[..p.o_len()];
            let s_elements = &sk[p.o_len() + p.p1_len()..];
            let mut o = Dense::zero(v, m);
            for k in 0..v {
                for j in 0..m {
                    o.set(k, j, o_elements[j * v + k]);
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
                        ds.set(i, j, s_elements[(i * m + j) * m + e]);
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
                let expected_p3 = ot.mul(&d1, mul).mul(&o, mul).add(&ot.mul(&d2, mul)).upper();
                assert_eq!(d3, expected_p3, "{} P3 of equation {e}", p.name());
                let expected_s = d1.add(&d1.transpose()).mul(&o, mul).add(&d2);
                assert_eq!(ds, expected_s, "{} S of equation {e}", p.name());
            }
            // P((O y, y)) = 0 for random y
            let key = pair.public.expand();
            let mut rng = StdRng::seed_from_u64(0x6f69_6c00);
            for _ in 0..10 {
                let y: Vec<u8> = (0..m).map(|_| random_element(&mut rng, &p)).collect();
                let mut x = vec![0u8; n];
                for (k, xk) in x.iter_mut().enumerate().take(v) {
                    *xk = (0..m).fold(0u8, |acc, j| acc ^ mul(o.at(k, j), y[j]));
                }
                x[v..].copy_from_slice(&y);
                assert_eq!(key.eval(&x), vec![0u8; m], "{}", p.name());
            }
        }
    }

    /// `eval` against the definition `xᵀ P_e x = Σ_{j ≤ k} P_e[j][k] x_j x_k`, entry by entry, in
    /// both fields.
    #[test]
    fn eval_is_the_quadratic_form() {
        for p in [Params::IP, Params::IS] {
            let mul = mul_in(&p);
            let key = keygen_from_seed(&p, &[9u8; 32]).public.expand();
            let mut rng = StdRng::seed_from_u64(0x6576_616c);
            let x: Vec<u8> = (0..p.n()).map(|_| random_element(&mut rng, &p)).collect();
            let mut expected = vec![0u8; p.m()];
            for j in 0..p.n() {
                for k in j..p.n() {
                    let xjk = mul(x[j], x[k]);
                    for (e, &c) in key.entry(j, k).iter().enumerate() {
                        expected[e] ^= mul(c, xjk);
                    }
                }
            }
            assert_eq!(key.eval(&x), expected, "{}", p.name());
        }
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
                let x: Vec<u8> = (0..p.n()).map(|_| random_element(&mut rng, &p)).collect();
                assert_eq!(key.eval(&x), expanded.eval(&x), "{}", p.name());
            }
        }
    }

    /// The equality of secret keys, without an early exit, still sees one byte of any component,
    /// at either end, in both fields.
    #[test]
    fn secret_keys_differ_in_any_byte() {
        for p in [Params::IP, Params::IS] {
            let key = keygen_from_seed(&p, &[7u8; 32]).secret;
            assert_eq!(key, key.clone());
            assert!(key.is_consistent());
            let flips: [fn(&mut SecretKey); 5] = [
                |k| k.seed[0] ^= 1,
                |k| k.o[0] ^= 1,
                |k| *k.o.last_mut().expect("O") ^= 0x08,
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

    /// Over GF(16) the keys keep their encodings, two elements a byte, the expanded public key
    /// and the API one element a byte, below 16, the encodings decode back, the target is the
    /// hash's nibbles, and a byte above 15 is refused.
    #[test]
    fn gf16_elements_and_encodings() {
        let p = Params::IS;
        let pair = keygen_from_seed(&p, &[5u8; 32]);
        let below_16 = |v: &[u8]| v.iter().all(|&e| e < 16);
        let inside = [&pair.secret.o[..], &pair.secret.p1, &pair.secret.s].concat();
        assert_eq!(inside, pair.secret.to_bytes()[SK_SEED_BYTES..]);
        assert_eq!(pair.public.p3[..], pair.public.to_bytes()[PK_SEED_BYTES..]);
        // some byte of the packed keys is above 15
        assert!(!below_16(&inside) && !below_16(&pair.public.p3));
        let expanded = pair.public.expand();
        assert!(below_16(&expanded.upper));
        let sk = pair.secret.to_bytes();
        assert_eq!(sk.len(), p.expanded_sk_bytes());
        assert_eq!(SecretKey::from_bytes(&p, &sk).expect("sk"), pair.secret);
        let pk = expanded.to_bytes();
        assert_eq!(pk.len(), p.expanded_pk_bytes());
        assert_eq!(PublicKey::from_bytes(&p, &pk).expect("pk"), expanded);
        let cpk = pair.public.to_bytes();
        assert_eq!(cpk.len(), p.compressed_pk_bytes());
        assert_eq!(
            CompressedPublicKey::from_bytes(&p, &cpk).expect("cpk"),
            pair.public
        );
        let salt = [1u8; SALT_BYTES];
        let sig = pair.secret.sign_with_salt(b"m", &salt).expect("sign");
        assert!(below_16(sig.s()) && sig.s().len() == p.n());
        let bytes = sig.to_bytes();
        assert_eq!(bytes.len(), p.signature_bytes());
        assert_eq!(Signature::from_bytes(&p, &bytes).expect("sig"), sig);
        assert!(expanded.verify(b"m", &sig) && pair.public.verify(b"m", &sig));
        // the target: the first m/2 bytes of SHAKE256(msg ‖ salt), the low nibble first
        let t = target(&p, b"m", &salt);
        let mut h = Shake256::default();
        h.update(b"m");
        h.update(&salt);
        let mut digest = [0u8; 32];
        h.finalize_xof().read(&mut digest);
        assert_eq!(gf16::pack(&t), digest);
        // a byte above 15
        let mut s = sig.s().to_vec();
        assert_eq!(Signature::new(&p, s.clone(), salt).expect("valid"), sig);
        s[3] = 16;
        assert_eq!(
            Signature::new(&p, s.clone(), salt),
            Err(Error::InvalidElement)
        );
        assert!(std::panic::catch_unwind(|| expanded.eval(&s)).is_err());
        // a signature of another set
        let other = Signature::new(&Params::IP, vec![0; Params::IP.n()], salt).expect("ip");
        assert!(!expanded.verify(b"m", &other) && !pair.public.verify(b"m", &other));
    }

    /// [`STACK_WIPE`] covers the stack that key generation, the expansion of a seed and both
    /// signers use, with [`STACK_MARGIN`] to spare: the deepest byte that each writes below its
    /// caller, measured by side-channel-toolkit's paint ([`wipe::stack_depth`]), the most of three
    /// new threads (a first call in a thread can go deeper), for every parameter set. Only in an
    /// optimized build, and without the feature `zeroize`, whose own overwriting of `STACK_WIPE`
    /// bytes the paint would count:
    /// `cargo test --release -p quadric-uov --no-default-features --features std,constant-time
    /// --lib stack_wipe_covers_the_operations -- --nocapture`, which keeps the run-time detection
    /// of the vector backends (`std`), takes the paths of `constant-time` and prints the depths.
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
        let most_of_three = |f: &(dyn Fn() + Sync)| {
            (0..3)
                .map(|_| {
                    std::thread::scope(|s| s.spawn(|| wipe::stack_depth::<65536>(f)).join())
                        .expect("thread")
                })
                .max()
                .expect("three")
        };
        let seed = [7u8; SK_SEED_BYTES];
        let salt = [1u8; SALT_BYTES];
        let msg = [0x42u8; 32];
        let mut deepest = 0;
        for &p in Params::ALL {
            let key = SecretKey::from_seed(&p, &seed);
            let compressed = CompressedSecretKey::new(&p, &seed);
            let depths = [
                (
                    "key generation",
                    most_of_three(&|| {
                        drop(black_box(keygen_from_seed(black_box(&p), black_box(&seed))))
                    }),
                ),
                (
                    "the expansion of the seed",
                    most_of_three(&|| {
                        drop(black_box(SecretKey::from_seed(
                            black_box(&p),
                            black_box(&seed),
                        )))
                    }),
                ),
                (
                    "signing with the expanded key",
                    most_of_three(&|| drop(black_box(key.sign_with_salt(black_box(&msg), &salt)))),
                ),
                (
                    "signing from the seed",
                    most_of_three(&|| {
                        drop(black_box(compressed.sign_with_salt(black_box(&msg), &salt)))
                    }),
                ),
            ];
            for (name, depth) in depths {
                println!("{} {name}: {depth} bytes", p.name());
                assert!(
                    depth + STACK_MARGIN <= STACK_WIPE,
                    "{} {name}: {depth} bytes of stack, more than {} − {STACK_MARGIN}",
                    p.name(),
                    STACK_WIPE
                );
                deepest = deepest.max(depth);
            }
        }
        println!("deepest: {deepest} bytes, of {STACK_WIPE} wiped");
    }

    /// The room that [`stack_wipe_covers_the_operations`] demands below [`STACK_WIPE`], as
    /// quadric-mayo's: more than the 520 bytes by which the depth on AArch64 macOS changed from run
    /// to run there. The deepest operation measured 3,760 bytes on x86-64 with AVX2 (signing uov-Is
    /// from the seed with `constant-time`, 2026-12-15) and 2,928 on AArch64 macOS (signing uov-Is
    /// from the seed, 2026-12-13), so a change that deepens it by about 2,900 bytes fails the test
    /// while the wipe still covers the stack.
    const STACK_MARGIN: usize = 1536;
}
