//! The traits of the `signature` crate (the feature `signature`): the same signatures as the
//! inherent API, verification through the trait, the encoding without a parameter set, and a
//! generator that fails.

use core::fmt;

use quadric_mayo::rand_core::{TryCryptoRng, TryRng};
use quadric_mayo::signature::{Keypair, RandomizedSigner, SignatureEncoding, Signer, Verifier};
use quadric_mayo::{KeyPair, Params, PublicKey, Signature, keygen};
use rand::{SeedableRng, rngs::StdRng};

const MSG: &[u8] = b"the signature crate's traits";

fn pair(params: &Params, seed: u64) -> KeyPair {
    keygen(params, &mut StdRng::seed_from_u64(seed))
}

/// Randomized signing through the trait makes the inherent `sign`'s one request: the same
/// generator gives the same signature, for both forms of the secret key and the key pair.
#[test]
fn randomized_signer_matches_the_inherent_sign() {
    for params in Params::ALL {
        let pair = pair(params, 1);
        let expanded = pair.secret.expand();
        let inherent = pair
            .secret
            .sign(MSG, &mut StdRng::seed_from_u64(2))
            .unwrap();
        let by_trait = pair
            .secret
            .try_sign_with_rng(&mut StdRng::seed_from_u64(2), MSG)
            .unwrap();
        assert_eq!(by_trait, inherent, "{}", params.name());
        let by_expanded = expanded.sign_with_rng(&mut StdRng::seed_from_u64(2), MSG);
        assert_eq!(by_expanded, inherent, "{}", params.name());
        let by_pair = pair.sign_with_rng(&mut StdRng::seed_from_u64(2), MSG);
        assert_eq!(by_pair, inherent, "{}", params.name());
        let other = pair.sign_with_rng(&mut StdRng::seed_from_u64(3), MSG);
        assert_ne!(other, inherent, "{}", params.name());
    }
}

/// Deterministic signing is the randomizer all zeros, the same for every form of the key.
#[test]
fn signer_is_the_zero_randomizer() {
    for params in Params::ALL {
        let pair = pair(params, 4);
        let zeros = vec![0u8; params.salt_bytes()];
        let expected = pair.secret.sign_with_randomness(MSG, &zeros).unwrap();
        assert_eq!(
            Signer::sign(&pair.secret, MSG),
            expected,
            "{}",
            params.name()
        );
        assert_eq!(
            Signer::sign(&pair.secret.expand(), MSG),
            expected,
            "{}",
            params.name()
        );
        assert_eq!(pair.try_sign(MSG).unwrap(), expected, "{}", params.name());
        assert_eq!(Signer::sign(&pair, MSG), Signer::sign(&pair, MSG));
    }
}

/// The verifier accepts the signatures of its key and refuses a flipped byte, another message and
/// a signature of another parameter set, with both forms of the public key.
#[test]
fn verifier_accepts_and_refuses() {
    for params in Params::ALL {
        let pair = pair(params, 5);
        let sig = Signer::sign(&pair, MSG);
        let expanded = pair.public.expand();
        assert!(Verifier::verify(&pair.public, MSG, &sig).is_ok());
        assert!(Verifier::verify(&expanded, MSG, &sig).is_ok());
        assert!(Verifier::verify(&pair.public, b"another message", &sig).is_err());
        let mut bytes = sig.to_bytes();
        bytes[0] ^= 1;
        let flipped = Signature::try_from(bytes.as_slice()).unwrap();
        assert!(Verifier::verify(&pair.public, MSG, &flipped).is_err());
        assert!(Verifier::verify(&expanded, MSG, &flipped).is_err());
        for other in Params::ALL.iter().filter(|p| *p != params) {
            let foreign = Signer::sign(&self::pair(other, 6), MSG);
            assert!(Verifier::verify(&pair.public, MSG, &foreign).is_err());
        }
    }
}

/// The verifying key of a key pair is its public key.
#[test]
fn keypair_gives_its_public_key() {
    for params in Params::ALL {
        let pair = pair(params, 7);
        let key: PublicKey = pair.verifying_key();
        assert_eq!(key, pair.public);
    }
}

/// The encoding through the trait is the inherent one, and decoding without a parameter set finds
/// the set by the length and refuses lengths of none.
#[test]
fn signature_encoding_round_trips() {
    for params in Params::ALL {
        let pair = pair(params, 8);
        let sig = Signer::sign(&pair, MSG);
        let bytes = SignatureEncoding::to_bytes(&sig);
        assert_eq!(bytes, sig.to_bytes());
        assert_eq!(sig.to_vec(), bytes);
        assert_eq!(sig.encoded_len(), params.sig_bytes());
        assert_eq!(Vec::<u8>::from(sig.clone()), bytes);
        let decoded = Signature::try_from(bytes.as_slice()).unwrap();
        assert_eq!(decoded, sig);
        assert_eq!(
            Signature::from_bytes(params, &bytes).unwrap(),
            decoded,
            "{}",
            params.name()
        );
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
    let pair = pair(&Params::MAYO_1, 9);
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
    let sig = signer.sign_with_rng(&mut StdRng::seed_from_u64(10), msg);
    signer.verifying_key().verify(msg, &sig).is_ok()
}

#[test]
fn generic_code_signs_and_verifies() {
    for params in Params::ALL {
        assert!(sign_and_verify(&pair(params, 11), MSG), "{}", params.name());
    }
}
