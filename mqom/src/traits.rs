//! The traits of the `signature` crate 3.0, with the feature `signature`.
//!
//! * [`Verifier`] for [`PublicKey`].
//! * [`RandomizedSigner`] for [`SecretKey`] and [`KeyPair`]: the inherent `sign`'s two requests to
//!   the generator, the master seed `mseed` and then the salt, λ bits each, so the same generator
//!   gives the same signature.
//! * No `Signer`: the specification draws `mseed` and the salt at random (Algorithm 3) and defines
//!   no deterministic signing. The commitment does not depend on the message, so two signatures
//!   from the same `mseed` and salt would open between them every leaf of a repetition whose
//!   hidden leaves differ, and with them x.
//! * [`Keypair`] for [`KeyPair`], whose verifying key is its public key.
//! * [`SignatureEncoding`] for [`Signature`], with `Vec<u8>` as its representation, the
//!   signature's own encoding. Decoding from bytes alone takes the instance whose signatures have
//!   that length. A `ct` and an `ot` instance share each of four lengths (2,492, 2,932, 3,316 and
//!   6,556 bytes: L1-gf2-shorter, L1-gf16-short, L1-gf16-fast and L3-gf16-short), and those
//!   signatures decode only with their instance, by [`Signature::from_bytes`].
//!
//! The inherent methods `sign` (with a generator), `verify` (a `bool`) and `to_bytes` keep their
//! names, so the trait methods of the same names go through the trait:
//! `RandomizedSigner::sign_with_rng(&key, &mut rng, msg)`, `Verifier::verify(&public, msg, &sig)`.

use alloc::{format, vec::Vec};

use rand_core::TryCryptoRng;
use side_channel_toolkit::wipe;
use signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier};

use crate::{KeyPair, Params, PublicKey, SecretKey, Signature};

/// The largest λ, in bytes.
const LAMBDA_MAX: usize = 32;

/// The error of a failed request to the generator, with its message as the source.
fn generator_failed(e: impl core::fmt::Display) -> signature::Error {
    signature::Error::from_source(format!("the random number generator failed: {e}"))
}

impl RandomizedSigner<Signature> for SecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature::Error> {
        let lambda = self.params().lambda();
        let mut mseed = wipe::Secret::new([0u8; LAMBDA_MAX]);
        rng.try_fill_bytes(&mut mseed[..lambda])
            .map_err(generator_failed)?;
        let mut salt = [0u8; LAMBDA_MAX];
        rng.try_fill_bytes(&mut salt[..lambda])
            .map_err(generator_failed)?;
        self.sign_with_randomness(msg, &mseed[..lambda], &salt[..lambda])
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
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), signature::Error> {
        if PublicKey::verify(self, msg, signature) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

/// The instance whose signatures have `len` bytes, or why there is none.
fn params_of_signature_length(len: usize) -> Result<&'static Params, signature::Error> {
    let mut sets = Params::ALL.iter().filter(|p| p.signature_bytes() == len);
    match (sets.next(), sets.next()) {
        (Some(p), None) => Ok(p),
        (Some(a), Some(b)) => Err(signature::Error::from_source(format!(
            "signatures of {len} bytes belong to both {} and {}: decode them with \
             Signature::from_bytes and the instance",
            a.name(),
            b.name()
        ))),
        _ => Err(signature::Error::from_source(format!(
            "no MQOM instance has signatures of {len} bytes"
        ))),
    }
}

/// Decodes a signature of any instance, the one whose signatures have that length, if exactly
/// one has (see the module documentation).
impl TryFrom<&[u8]> for Signature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, signature::Error> {
        let params = params_of_signature_length(bytes.len())?;
        Signature::from_bytes(params, bytes).map_err(signature::Error::from_source)
    }
}

/// The encoding `sig_id ‖ salt ‖ nonce ‖ opening`.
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

    /// Decoding from bytes alone finds the ten instances with a signature length of their own,
    /// and refuses the four lengths that a `ct` and an `ot` instance share.
    #[test]
    fn signature_lengths_and_their_instances() {
        let mut shared = Vec::new();
        for p in Params::ALL {
            match params_of_signature_length(p.signature_bytes()) {
                Ok(q) => assert_eq!(q, p),
                Err(_) => shared.push(p.name()),
            }
        }
        assert_eq!(
            shared,
            [
                "MQOM3-L1-gf2-shorter-ct",
                "MQOM3-L1-gf2-shorter-ot",
                "MQOM3-L1-gf16-short-ct",
                "MQOM3-L1-gf16-short-ot",
                "MQOM3-L1-gf16-fast-ct",
                "MQOM3-L1-gf16-fast-ot",
                "MQOM3-L3-gf16-short-ct",
                "MQOM3-L3-gf16-short-ot",
            ]
        );
        assert!(params_of_signature_length(0).is_err());
    }
}
