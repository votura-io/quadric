//! The traits of the `signature` crate (the feature `signature`): the same signatures as the
//! inherent API, verification through the trait, the encoding without an instance, and a
//! generator that fails.

use core::fmt;

use quadric_mqom::rand_core::{TryCryptoRng, TryRng};
use quadric_mqom::signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier};
use quadric_mqom::{KeyPair, Params, PublicKey, Signature, keygen};
use rand::{SeedableRng, rngs::StdRng};

const MSG: &[u8] = b"the signature crate's traits";

fn pair(params: &Params, seed: u64) -> KeyPair {
    keygen(params, &mut StdRng::seed_from_u64(seed))
}

fn sign(pair: &KeyPair, seed: u64) -> Signature {
    pair.sign_with_rng(&mut StdRng::seed_from_u64(seed), MSG)
}

/// Whether another instance has signatures of the same length as `params`.
fn shares_its_length(params: &Params) -> bool {
    Params::ALL
        .iter()
        .any(|p| p != params && p.signature_bytes() == params.signature_bytes())
}

/// Randomized signing through the trait makes the inherent `sign`'s two requests: the same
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
        assert_eq!(sign(&pair, 2), inherent, "{}", params.name());
        assert_ne!(sign(&pair, 3), inherent, "{}", params.name());
    }
}

/// The verifier accepts the signatures of its key and refuses another message, a flipped byte
/// and a signature of another instance.
#[test]
fn verifier_accepts_and_refuses() {
    for (k, params) in Params::ALL.iter().enumerate() {
        let pair = pair(params, 5);
        let sig = sign(&pair, 6);
        assert!(Verifier::verify(&pair.public, MSG, &sig).is_ok());
        assert!(Verifier::verify(&pair.public, b"another message", &sig).is_err());
        let mut bytes = sig.to_bytes();
        bytes[0] ^= 1;
        let flipped = Signature::from_bytes(params, &bytes).unwrap();
        assert!(Verifier::verify(&pair.public, MSG, &flipped).is_err());
        let other = &Params::ALL[(k + 1) % Params::ALL.len()];
        let foreign = sign(&self::pair(other, 7), 8);
        assert!(Verifier::verify(&pair.public, MSG, &foreign).is_err());
    }
}

/// The verifying key of a key pair is its public key.
#[test]
fn keypair_gives_its_public_key() {
    for params in Params::ALL {
        let pair = pair(params, 9);
        let key: PublicKey = pair.verifying_key();
        assert_eq!(key, pair.public);
    }
}

/// The encoding through the trait is the inherent one. Decoding without an instance finds the
/// instance by the length when only one has that length, refuses the lengths that a `ct` and an
/// `ot` instance share, naming both, and refuses lengths of none.
#[test]
fn signature_encoding_round_trips() {
    let mut shared = 0;
    for params in Params::ALL {
        let pair = pair(params, 10);
        let sig = sign(&pair, 11);
        let bytes = SignatureEncoding::to_bytes(&sig);
        assert_eq!(bytes, sig.to_bytes());
        assert_eq!(sig.to_vec(), bytes);
        assert_eq!(sig.encoded_len(), params.signature_bytes());
        assert_eq!(Vec::<u8>::from(sig.clone()), bytes);
        let decoded = Signature::try_from(bytes.as_slice());
        if shares_its_length(params) {
            shared += 1;
            let err = decoded.unwrap_err();
            let source = core::error::Error::source(&err)
                .expect("a source")
                .to_string();
            assert!(source.contains(params.name()), "{source}");
        } else {
            let decoded = decoded.unwrap();
            assert_eq!(decoded, sig, "{}", params.name());
            assert_eq!(decoded.params(), params);
        }
        assert_eq!(Signature::from_bytes(params, &bytes).unwrap(), sig);
        assert!(Signature::try_from(&bytes[1..]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Signature::try_from(longer.as_slice()).is_err());
    }
    assert_eq!(shared, 8);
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
    let pair = pair(&Params::L1_GF16_FAST_CT, 12);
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
    let sig = signer.sign_with_rng(&mut StdRng::seed_from_u64(13), msg);
    signer.verifying_key().verify(msg, &sig).is_ok()
}

#[test]
fn generic_code_signs_and_verifies() {
    for params in Params::ALL {
        assert!(sign_and_verify(&pair(params, 14), MSG), "{}", params.name());
    }
}
