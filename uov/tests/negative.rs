//! Refusals and round trips: tampered signatures, other messages, salts and keys, encodings of
//! the wrong length, a secret key whose systems are all singular, and the agreement of the
//! compressed and expanded verifiers.

use quadric_uov::{
    CompressedPublicKey, CompressedSecretKey, Error, Params, PublicKey, SALT_BYTES, SK_SEED_BYTES,
    SecretKey, Signature, keygen, keygen_from_seed, target,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn fixture(params: Params, seed: u64) -> (SecretKey, CompressedPublicKey, PublicKey) {
    let mut rng = StdRng::seed_from_u64(seed);
    let pair = keygen(&params, &mut rng);
    let expanded = pair.public.expand();
    (pair.secret, pair.public, expanded)
}

#[test]
fn honest_signatures_verify_under_both_key_forms() {
    for &params in Params::ALL {
        let (sk, cpk, pk) = fixture(params, 1);
        let mut rng = StdRng::seed_from_u64(2);
        for len in [0, 1, 32, 1000] {
            let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let sig = sk.sign(&msg, &mut rng).expect("sign");
            assert!(pk.verify(&msg, &sig), "{} len {len}", params.name());
            assert!(cpk.verify(&msg, &sig));
            assert_eq!(pk.eval(sig.s()), target(&params, &msg, sig.salt()));
        }
    }
}

#[test]
fn every_tampered_byte_is_refused() {
    let params = Params::IP;
    let (sk, cpk, pk) = fixture(params, 3);
    let mut rng = StdRng::seed_from_u64(4);
    let msg = b"a 32-byte request C, for example";
    let sig = sk.sign(msg, &mut rng).expect("sign");
    let bytes = sig.to_bytes();
    for i in 0..bytes.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut tampered = bytes.clone();
            tampered[i] ^= flip;
            let tampered = Signature::from_bytes(&params, &tampered).expect("length");
            assert!(!pk.verify(msg, &tampered), "byte {i} ^ {flip:#x}");
            assert!(
                !cpk.verify(msg, &tampered),
                "byte {i} ^ {flip:#x}, compressed key"
            );
        }
    }
}

#[test]
fn other_messages_salts_and_keys_are_refused() {
    let params = Params::IP;
    let (sk, _, pk) = fixture(params, 5);
    let (_, _, other_pk) = fixture(params, 6);
    let mut rng = StdRng::seed_from_u64(7);
    let msg = [0x42u8; 32];
    let sig = sk.sign(&msg, &mut rng).expect("sign");
    assert!(pk.verify(&msg, &sig));
    // another message
    let mut other = msg;
    other[31] ^= 1;
    assert!(!pk.verify(&other, &sig));
    assert!(!pk.verify(&msg[..31], &sig));
    // another salt with the same s
    let mut salt = *sig.salt();
    salt[0] ^= 1;
    let resalted = Signature::new(&params, sig.s().to_vec(), salt).expect("signature");
    assert!(!pk.verify(&msg, &resalted));
    // another key
    assert!(!other_pk.verify(&msg, &sig));
    // the zero vector maps to zero, which is not the target
    let zero = Signature::new(&params, vec![0; params.n()], *sig.salt()).expect("signature");
    assert!(!pk.verify(&msg, &zero));
}

#[test]
fn encodings_of_the_wrong_length_are_refused() {
    let params = Params::IP;
    let (sk, cpk, pk) = fixture(params, 8);
    let len_err = |expected: usize, actual: usize| Error::InvalidLength { expected, actual };
    let sig_len = params.signature_bytes();
    assert_eq!(
        Signature::from_bytes(&params, &vec![0; sig_len - 1]),
        Err(len_err(sig_len, sig_len - 1))
    );
    assert_eq!(
        Signature::from_bytes(&params, &vec![0; sig_len + 1]),
        Err(len_err(sig_len, sig_len + 1))
    );
    assert_eq!(
        Signature::new(&params, vec![0; params.n() + 1], [0; SALT_BYTES]),
        Err(len_err(params.n(), params.n() + 1))
    );
    let mut cpk_bytes = cpk.to_bytes();
    cpk_bytes.push(0);
    assert!(CompressedPublicKey::from_bytes(&params, &cpk_bytes).is_err());
    assert!(CompressedPublicKey::from_bytes(&Params::III, &cpk.to_bytes()).is_err());
    let pk_bytes = pk.to_bytes();
    assert!(PublicKey::from_bytes(&params, &pk_bytes[1..]).is_err());
    let sk_bytes = sk.to_bytes();
    assert!(SecretKey::from_bytes(&params, &sk_bytes[..sk_bytes.len() - 1]).is_err());
    assert_eq!(
        CompressedSecretKey::from_bytes(&params, &sk.seed()[1..]),
        Err(len_err(SK_SEED_BYTES, SK_SEED_BYTES - 1))
    );
    // a signature of another parameter set does not decode, and an s of the wrong length does
    // not verify
    let other =
        Signature::new(&Params::III, vec![0; Params::III.n()], [0; SALT_BYTES]).expect("signature");
    assert!(!pk.verify(b"m", &other));
}

#[test]
fn round_trips_of_the_encodings() {
    for &params in Params::ALL {
        let (sk, cpk, pk) = fixture(params, 9);
        assert_eq!(PublicKey::from_bytes(&params, &pk.to_bytes()).unwrap(), pk);
        assert_eq!(
            CompressedPublicKey::from_bytes(&params, &cpk.to_bytes()).unwrap(),
            cpk
        );
        let decoded = SecretKey::from_bytes(&params, &sk.to_bytes()).unwrap();
        assert_eq!(decoded, sk);
        assert!(decoded.is_consistent());
        assert_eq!(SecretKey::from_seed(&params, sk.seed()), sk);
        let csk = sk.compressed();
        assert_eq!(
            CompressedSecretKey::from_bytes(&params, &csk.to_bytes()).unwrap(),
            csk
        );
        assert_eq!(csk.expand(), sk);
        assert_eq!(csk.public_key(), cpk);
        assert_eq!(sk.public_key(), cpk);
        assert_eq!(pk.to_bytes().len(), params.expanded_pk_bytes());
        assert_eq!(cpk.to_bytes().len(), params.compressed_pk_bytes());
        assert_eq!(sk.to_bytes().len(), params.expanded_sk_bytes());
    }
}

/// A decoded secret key whose components do not belong together is detected, and signs
/// signatures that do not verify.
#[test]
fn inconsistent_secret_keys_are_detected() {
    let params = Params::IP;
    let (sk, _, pk) = fixture(params, 10);
    let mut bytes = sk.to_bytes().to_vec();
    bytes[SK_SEED_BYTES] ^= 1; // the first element of O
    let broken = SecretKey::from_bytes(&params, &bytes).unwrap();
    assert!(!broken.is_consistent());
    assert_ne!(broken, sk);
    let mut rng = StdRng::seed_from_u64(11);
    let sig = broken.sign(b"msg", &mut rng).expect("sign");
    assert!(!pk.verify(b"msg", &sig));
}

/// With `S = 0` every system `L x = …` has `L = 0`, so all 256 vinegar vectors fail and signing
/// reports it, as the reference returns −1.
#[test]
fn signing_fails_after_256_singular_systems() {
    let params = Params::IP;
    let (sk, _, _) = fixture(params, 12);
    let mut bytes = sk.to_bytes().to_vec();
    let s_start = SK_SEED_BYTES + params.o_bytes() + params.p1_bytes();
    bytes[s_start..].fill(0);
    let degenerate = SecretKey::from_bytes(&params, &bytes).unwrap();
    assert_eq!(
        degenerate.sign_with_salt(b"msg", &[0; SALT_BYTES]),
        Err(Error::SigningFailed)
    );
}

/// Signing from the seed with `S` implicit gives the signatures of the expanded key, for every
/// set, and they verify.
#[test]
fn signing_from_the_seed_gives_the_same_signatures() {
    for &params in Params::ALL {
        let (sk, cpk, _) = fixture(params, 12);
        let csk = sk.compressed();
        for salt in [[0u8; SALT_BYTES], [7; SALT_BYTES], [0xff; SALT_BYTES]] {
            let expected = sk.sign_with_salt(b"message", &salt).unwrap();
            let sig = csk.sign_with_salt(b"message", &salt).unwrap();
            assert_eq!(sig, expected, "{}", params.name());
            assert!(cpk.verify(b"message", &sig));
        }
        let mut rng = StdRng::seed_from_u64(13);
        let sig = csk.sign(b"other", &mut rng).unwrap();
        assert!(cpk.verify(b"other", &sig));
    }
}

#[test]
fn signing_is_deterministic_in_the_salt() {
    let params = Params::IP;
    let pair = keygen_from_seed(&params, &[1; SK_SEED_BYTES]);
    let a = pair.secret.sign_with_salt(b"m", &[2; SALT_BYTES]).unwrap();
    let b = pair.secret.sign_with_salt(b"m", &[2; SALT_BYTES]).unwrap();
    let c = pair.secret.sign_with_salt(b"m", &[3; SALT_BYTES]).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}
