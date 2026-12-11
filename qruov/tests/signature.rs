//! The traits of the `signature` crate (the feature `signature`): the same signatures as the
//! inherent API, verification through the trait, the encoding without an instance, and a generator
//! that fails.

use core::fmt;

use quadric_qruov::rand_core::{TryCryptoRng, TryRng};
use quadric_qruov::signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier};
use quadric_qruov::{KeyPair, Params, Prg, PublicKey, Signature, keygen};
use rand::{SeedableRng, rngs::StdRng};

const MSG: &[u8] = b"the signature crate's traits";

fn pair(params: &Params, seed: u64) -> KeyPair {
    keygen(params, &mut StdRng::seed_from_u64(seed))
}

/// Randomized signing through the trait makes the inherent `sign`'s three requests: the same
/// generator gives the same signature, for the secret key and the key pair.
#[test]
fn randomized_signer_matches_the_inherent_sign() {
    for params in Params::ALL {
        let pair = pair(params, 1);
        let inherent = pair
            .secret
            .sign(MSG, &mut StdRng::seed_from_u64(2))
            .unwrap();
        let by_trait = pair
            .secret
            .try_sign_with_rng(&mut StdRng::seed_from_u64(2), MSG)
            .unwrap();
        assert_eq!(by_trait, inherent, "{}", params.name());
        let by_pair = pair.sign_with_rng(&mut StdRng::seed_from_u64(2), MSG);
        assert_eq!(by_pair, inherent, "{}", params.name());
        let other = pair.sign_with_rng(&mut StdRng::seed_from_u64(3), MSG);
        assert_ne!(other, inherent, "{}", params.name());
    }
}

/// The verifier accepts the signatures of its key and refuses another message, a flipped byte and
/// the signatures of another key or of instances of other lengths.
#[test]
fn verifier_accepts_and_refuses() {
    for (k, params) in Params::ALL.iter().enumerate() {
        let pair = pair(params, 5);
        let sig = pair.sign_with_rng(&mut StdRng::seed_from_u64(6), MSG);
        assert!(Verifier::verify(&pair.public, MSG, &sig).is_ok());
        assert!(Verifier::verify(&pair.public, b"another message", &sig).is_err());
        let mut bytes = sig.to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let flipped = Signature::try_from(bytes.as_slice()).unwrap();
        assert!(Verifier::verify(&pair.public, MSG, &flipped).is_err());
        let other_key = self::pair(params, 7);
        assert!(Verifier::verify(&other_key.public, MSG, &sig).is_err());
        // the next instance of another length
        let other = Params::ALL[(k + 2) % Params::ALL.len()];
        assert_ne!(other.signature_bytes(), params.signature_bytes());
        let foreign = self::pair(&other, 8).sign_with_rng(&mut StdRng::seed_from_u64(9), MSG);
        assert!(Verifier::verify(&pair.public, MSG, &foreign).is_err());
    }
}

/// A signature decoded from bytes alone takes the AES instance of its length, and verification
/// through the trait accepts it under the SHAKE instance's key too, while the inherent `verify`
/// keeps refusing a signature of another instance.
#[test]
fn decoded_signatures_verify_under_either_expansion() {
    for params in Params::ALL.iter().filter(|p| p.prg() == Prg::Shake128) {
        let pair = pair(params, 10);
        let sig = pair.sign_with_rng(&mut StdRng::seed_from_u64(11), MSG);
        let decoded = Signature::try_from(sig.to_bytes().as_slice()).unwrap();
        assert_eq!(decoded.params().prg(), Prg::Aes128, "{}", params.name());
        assert_eq!(decoded.to_bytes(), sig.to_bytes());
        assert!(Verifier::verify(&pair.public, MSG, &decoded).is_ok());
        assert!(!pair.public.verify(MSG, &decoded));
        assert!(pair.public.verify(MSG, &sig));
    }
}

/// The verifying key of a key pair is its public key.
#[test]
fn keypair_gives_its_public_key() {
    for params in Params::ALL {
        let pair = pair(params, 12);
        let key: PublicKey = pair.verifying_key();
        assert_eq!(key, pair.public);
    }
}

/// The encoding through the trait is the inherent one, decoding without an instance finds the AES
/// instance of the length, and lengths of no instance are refused.
#[test]
fn signature_encoding_round_trips() {
    for params in Params::ALL {
        let pair = pair(params, 13);
        let sig = pair.sign_with_rng(&mut StdRng::seed_from_u64(14), MSG);
        let bytes = SignatureEncoding::to_bytes(&sig);
        assert_eq!(bytes, sig.to_bytes());
        assert_eq!(sig.to_vec(), bytes);
        assert_eq!(sig.encoded_len(), params.signature_bytes());
        assert_eq!(Vec::<u8>::from(sig.clone()), bytes);
        let decoded = Signature::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded.to_bytes(), bytes);
        if params.prg() == Prg::Aes128 {
            assert_eq!(decoded, sig, "{}", params.name());
        }
        assert!(Signature::try_from(&bytes[1..]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Signature::try_from(longer.as_slice()).is_err());
    }
    assert!(Signature::try_from(&[][..]).is_err());
}

/// A generator that always fails.
struct Failing;

#[derive(Debug)]
struct Broken;

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("broken generator")
    }
}

impl core::error::Error for Broken {}

impl TryRng for Failing {
    type Error = Broken;

    fn try_next_u32(&mut self) -> Result<u32, Broken> {
        Err(Broken)
    }

    fn try_next_u64(&mut self) -> Result<u64, Broken> {
        Err(Broken)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Broken> {
        Err(Broken)
    }
}

impl TryCryptoRng for Failing {}

/// A failing generator gives an error, with its message as the source, and no signature.
#[test]
fn failing_generator_gives_an_error() {
    let pair = pair(&Params::QRUOV1_Q127_L3_AES, 15);
    let err = pair.try_sign_with_rng(&mut Failing, MSG).unwrap_err();
    let source = core::error::Error::source(&err).expect("a source");
    assert!(source.to_string().contains("broken generator"), "{source}");
}

/// The traits in generic code: a key pair signs, and its verifying key verifies.
fn sign_and_verify<K>(signer: &K, msg: &[u8]) -> bool
where
    K: RandomizedSigner<Signature> + Keypair,
    K::VerifyingKey: Verifier<Signature>,
{
    let sig = signer.sign_with_rng(&mut StdRng::seed_from_u64(16), msg);
    signer.verifying_key().verify(msg, &sig).is_ok()
}

#[test]
fn generic_code_signs_and_verifies() {
    for params in Params::ALL {
        assert!(sign_and_verify(&pair(params, 17), MSG), "{}", params.name());
    }
}

/// The expanded keys (Appendix C) through the traits: the signatures of the compact secret key
/// from the same generator, and the verdicts of the compact public key.
#[test]
fn expanded_keys_through_the_traits() {
    for params in [&Params::QRUOV1_Q127_L3_AES, &Params::QRUOV1_Q7_L10_SHAKE] {
        let pair = pair(params, 5);
        let esk = pair.secret.expand();
        let epk = pair.public.expand().unwrap();
        let inherent = pair
            .secret
            .sign(MSG, &mut StdRng::seed_from_u64(6))
            .unwrap();
        let by_trait = esk
            .try_sign_with_rng(&mut StdRng::seed_from_u64(6), MSG)
            .unwrap();
        assert_eq!(by_trait, inherent, "{}", params.name());
        assert!(Verifier::verify(&epk, MSG, &inherent).is_ok());
        assert!(Verifier::verify(&epk, b"another message", &inherent).is_err());
    }
}
