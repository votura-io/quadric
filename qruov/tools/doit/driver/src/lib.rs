//! The driver of the instruction audit (`../audit.py`), built with the features of each audited
//! build and never run: every operation of quadric-qruov on secrets, called with concrete types
//! from a crate of its own, as a user's crate calls them. The generic functions (over the
//! generator) and the `#[inline]` ones (the clones of secret keys, among others) compile into the
//! caller's crate, so the audit reads their code here. Each function is never inlined, so that it
//! is a function of the audited object code, which the policy can require.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::convert::Infallible;

use quadric_qruov::rand_core::{TryCryptoRng, TryRng};
use quadric_qruov::{
    ExpandedSecretKey, KeyPair, Params, SecretKey, Signature, keygen, keygen_from_randomness,
};
use zeroize::{Zeroize, Zeroizing};

/// The number of a function of the driver, unknown to the compiler: two functions whose bodies are
/// equal (the comparisons of the two kinds of keys, for one) would otherwise become one under
/// link-time optimization, with one name for both.
#[inline(always)]
fn mark(n: u32) {
    core::hint::black_box(n);
}

/// A generator of secret bytes for the generic functions: a counter's bytes (never run). Its
/// methods are never inlined: a generator is the caller's code, which the audit does not judge.
pub struct Rng(pub u64);

impl TryRng for Rng {
    type Error = Infallible;

    #[inline(never)]
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.0 = self.0.wrapping_add(1);
        Ok(self.0 as u32)
    }

    #[inline(never)]
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self.0.wrapping_add(1);
        Ok(self.0)
    }

    #[inline(never)]
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for b in dest {
            self.0 = self.0.wrapping_add(1);
            *b = self.0 as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for Rng {}

/// Key generation with a generator.
#[inline(never)]
pub fn keygen_rng(params: &Params, rng: &mut Rng) -> KeyPair {
    mark(1);
    keygen(params, rng)
}

/// Key generation from a seed.
#[inline(never)]
pub fn keygen_seed(params: &Params, seed: &[u8]) -> Option<KeyPair> {
    mark(2);
    keygen_from_randomness(params, seed).ok()
}

/// Signing with a generator.
#[inline(never)]
pub fn sign_rng(sk: &SecretKey, msg: &[u8], rng: &mut Rng) -> Option<Signature> {
    mark(3);
    sk.sign(msg, rng).ok()
}

/// Signing with the randomness given.
#[inline(never)]
pub fn sign_randomness(
    sk: &SecretKey,
    msg: &[u8],
    seed_y: &[u8],
    seed_r: &[u8],
    seed_sol: &[u8],
) -> Option<Signature> {
    mark(4);
    sk.sign_with_randomness(msg, seed_y, seed_r, seed_sol).ok()
}

/// The expansion of a secret key.
#[inline(never)]
pub fn expand(sk: &SecretKey) -> ExpandedSecretKey {
    mark(5);
    sk.expand()
}

/// Signing with an expanded key and a generator.
#[inline(never)]
pub fn sign_expanded_rng(esk: &ExpandedSecretKey, msg: &[u8], rng: &mut Rng) -> Option<Signature> {
    mark(6);
    esk.sign(msg, rng).ok()
}

/// Signing with an expanded key and the randomness given.
#[inline(never)]
pub fn sign_expanded_randomness(
    esk: &ExpandedSecretKey,
    msg: &[u8],
    seed_y: &[u8],
    seed_r: &[u8],
    seed_sol: &[u8],
) -> Option<Signature> {
    mark(7);
    esk.sign_with_randomness(msg, seed_y, seed_r, seed_sol).ok()
}

/// The compact key of an expanded one.
#[inline(never)]
pub fn secret_key_of(esk: &ExpandedSecretKey) -> SecretKey {
    mark(8);
    esk.secret_key()
}

/// The encodings of secret keys and back.
#[inline(never)]
pub fn encode(sk: &SecretKey) -> Zeroizing<Vec<u8>> {
    mark(9);
    sk.to_bytes()
}

/// See [`encode`].
#[inline(never)]
pub fn decode(params: &Params, bytes: &[u8]) -> Option<SecretKey> {
    mark(10);
    SecretKey::from_bytes(params, bytes).ok()
}

/// See [`encode`].
#[inline(never)]
pub fn encode_expanded(esk: &ExpandedSecretKey) -> Zeroizing<Vec<u8>> {
    mark(11);
    esk.to_bytes()
}

/// See [`encode`].
#[inline(never)]
pub fn decode_expanded(params: &Params, bytes: &[u8]) -> Option<ExpandedSecretKey> {
    mark(12);
    ExpandedSecretKey::from_bytes(params, bytes).ok()
}

/// The clones of secret keys and key pairs.
#[inline(never)]
pub fn clone_secret(sk: &SecretKey) -> SecretKey {
    mark(13);
    sk.clone()
}

/// See [`clone_secret`].
#[inline(never)]
pub fn clone_expanded(esk: &ExpandedSecretKey) -> ExpandedSecretKey {
    mark(14);
    esk.clone()
}

/// See [`clone_secret`].
#[inline(never)]
pub fn clone_pair(pair: &KeyPair) -> KeyPair {
    mark(15);
    pair.clone()
}

/// The comparisons of secret keys (without an early exit with `constant-time`).
#[inline(never)]
pub fn eq_secret(a: &SecretKey, b: &SecretKey) -> bool {
    mark(16);
    a == b
}

/// See [`eq_secret`].
#[inline(never)]
pub fn eq_expanded(a: &ExpandedSecretKey, b: &ExpandedSecretKey) -> bool {
    mark(17);
    a == b
}

/// The wiping and the drops of secret keys.
#[inline(never)]
pub fn zeroize_secret(sk: &mut SecretKey) {
    mark(18);
    sk.zeroize();
}

/// See [`zeroize_secret`].
#[inline(never)]
pub fn zeroize_expanded(esk: &mut ExpandedSecretKey) {
    mark(19);
    esk.zeroize();
}

/// See [`zeroize_secret`].
#[inline(never)]
pub fn drop_secret(sk: SecretKey) {
    mark(20);
    drop(sk);
}

/// See [`zeroize_secret`].
#[inline(never)]
pub fn drop_expanded(esk: ExpandedSecretKey) {
    mark(21);
    drop(esk);
}

/// See [`zeroize_secret`].
#[inline(never)]
pub fn drop_pair(pair: KeyPair) {
    mark(22);
    drop(pair);
}

/// The addresses of the driver's functions, which no code reads.
#[repr(transparent)]
pub struct Keep(pub [*const (); 22]);

// SAFETY: addresses of functions, never dereferenced.
unsafe impl Sync for Keep {}

/// Keeps the driver's functions in a static library built with link-time optimization, which
/// keeps only what it exports: an exported static that holds their addresses (a Rust function is
/// not exported from a static library).
#[unsafe(no_mangle)]
pub static QUADRIC_QRUOV_DOIT_DRIVER: Keep = Keep([
    keygen_rng as *const (),
    keygen_seed as *const (),
    sign_rng as *const (),
    sign_randomness as *const (),
    expand as *const (),
    sign_expanded_rng as *const (),
    sign_expanded_randomness as *const (),
    secret_key_of as *const (),
    encode as *const (),
    decode as *const (),
    encode_expanded as *const (),
    decode_expanded as *const (),
    clone_secret as *const (),
    clone_expanded as *const (),
    clone_pair as *const (),
    eq_secret as *const (),
    eq_expanded as *const (),
    zeroize_secret as *const (),
    zeroize_expanded as *const (),
    drop_secret as *const (),
    drop_expanded as *const (),
    drop_pair as *const (),
]);
