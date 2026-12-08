//! The traits of the `signature` crate 3.0, with the feature `signature`.
//!
//! * [`Verifier`] for [`PublicKey`] and [`ExpandedPublicKey`].
//! * [`RandomizedSigner`] for [`SecretKey`], [`ExpandedSecretKey`] and [`KeyPair`]: one request
//!   of `salt_bytes` bytes for the randomizer `R`, as the inherent `sign`, so the same generator
//!   gives the same signature.
//! * [`Signer`] for the same three: deterministic signing, `R` all zeros, which the
//!   specification allows (Algorithm 7, `MAYO.Sign`, line 9). The salt then depends only on the message and
//!   the secret seed. Randomized signing protects better against fault attacks.
//! * [`Keypair`] for [`KeyPair`], whose verifying key is its public key.
//! * [`SignatureEncoding`] for [`Signature`], with `Vec<u8>` as its representation. A signature
//!   decoded from bytes alone takes the parameter set whose signatures have that length: every set
//!   has a length of its own.
//!
//! The inherent methods `sign` (with a generator), `verify` (a `bool`) and `to_bytes` keep their
//! names, so the trait methods of the same names go through the trait: `Signer::sign(&key, msg)`,
//! `Verifier::verify(&public, msg, &sig)`.

use alloc::{format, vec::Vec};

use rand_core::TryCryptoRng;
use side_channel_toolkit::wipe;
use signature::{Keypair, RandomizedSigner, SignatureEncoding, Signer, Verifier};

use crate::{
    Error, ExpandedPublicKey, ExpandedSecretKey, KeyPair, Params, PublicKey, SK_SEED_BYTES_MAX,
    SecretKey, Signature,
};

/// Signs with a randomizer of `salt_bytes` bytes from ONE request to `rng`.
fn randomized<R: TryCryptoRng + ?Sized>(
    params: &Params,
    rng: &mut R,
    sign: impl FnOnce(&[u8]) -> Result<Signature, Error>,
) -> Result<Signature, signature::Error> {
    let mut r = wipe::Secret::new([0u8; SK_SEED_BYTES_MAX]);
    let len = params.salt_bytes();
    rng.try_fill_bytes(&mut r[..len]).map_err(|e| {
        signature::Error::from_source(format!("the random number generator failed: {e}"))
    })?;
    sign(&r[..len]).map_err(signature::Error::from_source)
}

/// Signs with the randomizer all zeros.
fn deterministic(
    params: &Params,
    sign: impl FnOnce(&[u8]) -> Result<Signature, Error>,
) -> Result<Signature, signature::Error> {
    let zeros = [0u8; SK_SEED_BYTES_MAX];
    sign(&zeros[..params.salt_bytes()]).map_err(signature::Error::from_source)
}

impl Signer<Signature> for SecretKey {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, signature::Error> {
        deterministic(self.params(), |r| self.sign_with_randomness(msg, r))
    }
}

impl RandomizedSigner<Signature> for SecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        randomized(self.params(), rng, |r| self.sign_with_randomness(msg, r))
    }
}

impl Signer<Signature> for ExpandedSecretKey {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, signature::Error> {
        deterministic(self.params(), |r| self.sign_with_randomness(msg, r))
    }
}

impl RandomizedSigner<Signature> for ExpandedSecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        randomized(self.params(), rng, |r| self.sign_with_randomness(msg, r))
    }
}

impl Signer<Signature> for KeyPair {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, signature::Error> {
        Signer::try_sign(&self.secret, msg)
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
    type VerifyingKey = PublicKey;

    fn verifying_key(&self) -> PublicKey {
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

impl Verifier<Signature> for ExpandedPublicKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), signature::Error> {
        if ExpandedPublicKey::verify(self, msg, signature) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

/// The parameter set whose signatures have `len` bytes, if exactly one has.
fn params_of_signature_length(len: usize) -> Option<&'static Params> {
    let mut sets = Params::ALL.iter().filter(|p| p.sig_bytes() == len);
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
                "no MAYO parameter set has signatures of {} bytes",
                bytes.len()
            ))
        })?;
        Signature::from_bytes(params, bytes).map_err(signature::Error::from_source)
    }
}

/// The encoding `Encode_vec(s) ‖ salt`.
impl From<Signature> for Vec<u8> {
    fn from(signature: Signature) -> Vec<u8> {
        let Signature { mut s, salt } = signature;
        s.extend_from_slice(&salt);
        s
    }
}

impl SignatureEncoding for Signature {
    type Repr = Vec<u8>;

    fn encoded_len(&self) -> usize {
        self.s.len() + self.salt.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decoding from bytes alone needs every parameter set to have a signature length of its own.
    #[test]
    fn signature_lengths_tell_the_parameter_set() {
        for p in Params::ALL {
            assert_eq!(params_of_signature_length(p.sig_bytes()), Some(p));
        }
        assert_eq!(params_of_signature_length(0), None);
    }
}
