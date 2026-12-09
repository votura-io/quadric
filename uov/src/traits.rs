//! The traits of the `signature` crate 3.0, with the feature `signature`.
//!
//! * [`Verifier`] for [`PublicKey`] and [`CompressedPublicKey`].
//! * [`RandomizedSigner`] for [`SecretKey`], [`CompressedSecretKey`] and [`KeyPair`]: one request
//!   of 16 bytes for the salt, as the inherent `sign`, so the same generator gives the same
//!   signature.
//! * No [`Signer`](signature::Signer): the specification signs with a salt drawn at random
//!   (`UOV.Sign`, line 1) and defines no deterministic signing.
//! * [`Keypair`] for [`KeyPair`], whose verifying key is its public key, compressed as the key
//!   pair holds it.
//! * [`SignatureEncoding`] for [`Signature`], with `Vec<u8>` as its representation. A signature
//!   decoded from bytes alone takes the parameter set whose signatures have that length: every set
//!   has a length of its own.
//!
//! The inherent methods `sign` (with a generator), `verify` (a `bool`) and `to_bytes` keep their
//! names, so the trait methods of the same names go through the trait:
//! `RandomizedSigner::sign_with_rng(&key, &mut rng, msg)`, `Verifier::verify(&public, msg, &sig)`.

use alloc::{format, vec::Vec};

use rand_core::TryCryptoRng;
use signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier};

use crate::{
    CompressedPublicKey, CompressedSecretKey, Error, KeyPair, Params, PublicKey, SALT_BYTES,
    SecretKey, Signature,
};

/// Signs with a salt from ONE request of 16 bytes to `rng`.
fn randomized<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    sign: impl FnOnce(&[u8; SALT_BYTES]) -> Result<Signature, Error>,
) -> Result<Signature, signature::Error> {
    let mut salt = [0u8; SALT_BYTES];
    rng.try_fill_bytes(&mut salt).map_err(|e| {
        signature::Error::from_source(format!("the random number generator failed: {e}"))
    })?;
    sign(&salt).map_err(signature::Error::from_source)
}

impl RandomizedSigner<Signature> for SecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        randomized(rng, |salt| self.sign_with_salt(msg, salt))
    }
}

impl RandomizedSigner<Signature> for CompressedSecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        randomized(rng, |salt| self.sign_with_salt(msg, salt))
    }
}

impl RandomizedSigner<Signature> for KeyPair {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        RandomizedSigner::try_sign_with_rng(&self.secret, rng, msg)
    }
}

impl Keypair for KeyPair {
    type VerifyingKey = CompressedPublicKey;

    fn verifying_key(&self) -> CompressedPublicKey {
        self.public.clone()
    }
}

impl Verifier<Signature> for PublicKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), signature::Error> {
        if PublicKey::verify(self, msg, signature) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

impl Verifier<Signature> for CompressedPublicKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), signature::Error> {
        if CompressedPublicKey::verify(self, msg, signature) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

/// The parameter set whose signatures have `len` bytes, if exactly one has.
fn params_of_signature_length(len: usize) -> Option<&'static Params> {
    let mut sets = Params::ALL.iter().filter(|p| p.signature_bytes() == len);
    match (sets.next(), sets.next()) {
        (Some(p), None) => Some(p),
        _ => None,
    }
}

/// Decodes a signature of any parameter set, the one whose signatures have that length.
impl TryFrom<&[u8]> for Signature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, signature::Error> {
        let params = params_of_signature_length(bytes.len()).ok_or_else(|| {
            signature::Error::from_source(format!(
                "no UOV parameter set has signatures of {} bytes",
                bytes.len()
            ))
        })?;
        Signature::from_bytes(params, bytes).map_err(signature::Error::from_source)
    }
}

/// The encoding `s ‖ salt` ([`Signature::to_bytes`]).
impl From<Signature> for Vec<u8> {
    fn from(signature: Signature) -> Vec<u8> {
        signature.to_bytes()
    }
}

impl SignatureEncoding for Signature {
    type Repr = Vec<u8>;

    fn encoded_len(&self) -> usize {
        self.params().signature_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decoding from bytes alone needs every parameter set to have a signature length of its own.
    #[test]
    fn signature_lengths_tell_the_parameter_set() {
        for p in Params::ALL {
            assert_eq!(params_of_signature_length(p.signature_bytes()), Some(p));
        }
        assert_eq!(params_of_signature_length(0), None);
    }
}
