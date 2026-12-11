//! The traits of the `signature` crate 3.0, with the feature `signature`.
//!
//! * [`RandomizedSigner`] for [`SecretKey`], [`ExpandedSecretKey`] and [`KeyPair`]: the three
//!   requests of 32 bytes of the
//!   inherent `sign` (`seed_y`, `seed_r`, `seed_sol`, in that order), so the same generator gives
//!   the same signature. There is no `Signer`: the specification defines no deterministic signing,
//!   and its section 4.9 asks for the vinegar variables, the salts and the choice of a solution to
//!   be random, or pseudorandom and indistinguishable from independent samples.
//! * [`Keypair`] for [`KeyPair`], whose verifying key is its public key.
//! * [`Verifier`] for [`PublicKey`] and [`ExpandedPublicKey`].
//! * [`SignatureEncoding`] for [`Signature`], with `Vec<u8>` as its representation. The AES and
//!   SHAKE instances of a category, q and ℓ have the same signatures, and nothing in the bytes
//!   tells them apart, while every other pair of instances differs in length. So a signature
//!   decoded from bytes alone takes the AES instance of its length, and `Verifier::verify` checks
//!   a signature under the instance of the public key when it has that instance's length. The
//!   inherent [`PublicKey::verify`] still refuses a signature decoded for another instance.
//!
//! The inherent methods `sign` (with a generator), `verify` (a `bool`) and `to_bytes` keep their
//! names, so the trait methods of the same names go through the trait:
//! `RandomizedSigner::sign_with_rng(&key, &mut rng, msg)`, `Verifier::verify(&public, msg, &sig)`.

use alloc::{format, vec::Vec};

use rand_core::TryCryptoRng;
use side_channel_toolkit::wipe;
use signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier};

use crate::params::SEED_SK_BYTES;
use crate::{
    ExpandedPublicKey, ExpandedSecretKey, KeyPair, Params, Prg, PublicKey, SecretKey, Signature,
};

impl RandomizedSigner<Signature> for SecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        let mut seeds = wipe::Secret::new([0u8; 3 * SEED_SK_BYTES]);
        for seed in seeds.as_chunks_mut::<SEED_SK_BYTES>().0 {
            rng.try_fill_bytes(seed).map_err(|e| {
                signature::Error::from_source(format!("the random number generator failed: {e}"))
            })?;
        }
        let (seed_y, rest) = seeds.split_at(SEED_SK_BYTES);
        let (seed_r, seed_sol) = rest.split_at(SEED_SK_BYTES);
        self.sign_with_randomness(msg, seed_y, seed_r, seed_sol)
            .map_err(signature::Error::from_source)
    }
}

impl RandomizedSigner<Signature> for ExpandedSecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        let mut seeds = wipe::Secret::new([0u8; 3 * SEED_SK_BYTES]);
        for seed in seeds.as_chunks_mut::<SEED_SK_BYTES>().0 {
            rng.try_fill_bytes(seed).map_err(|e| {
                signature::Error::from_source(format!("the random number generator failed: {e}"))
            })?;
        }
        let (seed_y, rest) = seeds.split_at(SEED_SK_BYTES);
        let (seed_r, seed_sol) = rest.split_at(SEED_SK_BYTES);
        self.sign_with_randomness(msg, seed_y, seed_r, seed_sol)
            .map_err(signature::Error::from_source)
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
    /// Checks the signature under the instance of this key whenever it has that instance's
    /// length: the AES and SHAKE instances of a category, q and ℓ share their signatures (see the
    /// module).
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), signature::Error> {
        if self.verify_encoding(msg, &signature.bytes) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

impl Verifier<Signature> for ExpandedPublicKey {
    /// As for [`PublicKey`]: the signature under the instance of this key whenever it has that
    /// instance's length.
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), signature::Error> {
        if self.verify_encoding(msg, &signature.bytes) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

/// The AES instance whose signatures have `len` bytes, if one has.
fn params_of_signature_length(len: usize) -> Option<&'static Params> {
    Params::ALL
        .iter()
        .find(|p| p.prg() == Prg::Aes128 && p.signature_bytes() == len)
}

/// Decodes a signature of any instance, as one of the AES instance of its length (the SHAKE
/// instance of the same category, q and ℓ has the same signatures).
impl TryFrom<&[u8]> for Signature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, signature::Error> {
        let params = params_of_signature_length(bytes.len()).ok_or_else(|| {
            signature::Error::from_source(format!(
                "no QR-UOV instance has signatures of {} bytes",
                bytes.len()
            ))
        })?;
        Signature::from_bytes(params, bytes).map_err(signature::Error::from_source)
    }
}

/// The encoding `ρ ‖ s`.
impl From<Signature> for Vec<u8> {
    fn from(signature: Signature) -> Vec<u8> {
        signature.bytes
    }
}

impl SignatureEncoding for Signature {
    type Repr = Vec<u8>;

    fn encoded_len(&self) -> usize {
        self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A length is that of the signatures of one category, q and ℓ, and so of one encoding, the
    /// AES and SHAKE instances of which share it, and decoding finds its AES instance.
    #[test]
    fn signature_lengths_tell_the_encoding() {
        let shape = |p: &Params| (p.security_bits(), p.q(), p.ell());
        for a in Params::ALL {
            for b in Params::ALL {
                assert_eq!(
                    a.signature_bytes() == b.signature_bytes(),
                    shape(a) == shape(b),
                    "{} and {}",
                    a.name(),
                    b.name()
                );
            }
            let decoded = params_of_signature_length(a.signature_bytes()).expect("an instance");
            assert_eq!(decoded.prg(), Prg::Aes128);
            assert_eq!(shape(decoded), shape(a));
        }
        assert_eq!(params_of_signature_length(0), None);
    }
}
