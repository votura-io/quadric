//! Refusals and round trips: tampered signatures, other messages and keys, signatures of another
//! instance, encodings and random inputs of the wrong length, and deterministic signing.

use quadric_mqom::{Error, KeyPair, Params, PublicKey, SecretKey, Signature, keygen};
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn fixture(params: Params, seed: u64) -> KeyPair {
    keygen(&params, &mut StdRng::seed_from_u64(seed))
}

#[test]
fn honest_signatures_verify_in_every_instance() {
    for &params in Params::ALL {
        let pair = fixture(params, 1);
        let mut rng = StdRng::seed_from_u64(2);
        for len in [0, 33] {
            let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let sig = pair.secret.sign(&msg, &mut rng).expect("sign");
            assert_eq!(sig.to_bytes().len(), params.signature_bytes());
            assert!(
                pair.public.verify(&msg, &sig),
                "{} len {len}",
                params.name()
            );
        }
    }
}

/// Every byte of the header (`sig_id`, salt, nonce) and of the 200 bytes after it, then every
/// seventh byte and the last one, flipped in three ways.
fn tampered_bytes_are_refused(params: Params) {
    let pair = fixture(params, 3);
    let msg = b"a message of thirty-three bytes!!";
    let sig = pair
        .secret
        .sign(msg, &mut StdRng::seed_from_u64(4))
        .expect("sign");
    let bytes = sig.to_bytes();
    let dense = 3 * params.security_bits() / 8 + 4 + 200;
    for i in (0..bytes.len()).filter(|&i| i < dense || i % 7 == 0 || i + 1 == bytes.len()) {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut tampered = bytes.clone();
            tampered[i] ^= flip;
            let tampered = Signature::from_bytes(&params, &tampered).expect("length");
            assert!(
                !pair.public.verify(msg, &tampered),
                "{}: byte {i} ^ {flip:#x}",
                params.name()
            );
        }
    }
}

#[test]
fn tampered_bytes_are_refused_with_correlated_trees() {
    tampered_bytes_are_refused(Params::L1_GF16_FAST_CT);
}

#[test]
fn tampered_bytes_are_refused_with_one_tree() {
    tampered_bytes_are_refused(Params::L1_GF16_FAST_OT);
}

#[test]
fn other_messages_keys_and_instances_are_refused() {
    let params = Params::L1_GF16_FAST_CT;
    let pair = fixture(params, 5);
    let other = fixture(params, 6);
    let mut rng = StdRng::seed_from_u64(7);
    let sig = pair.secret.sign(b"message", &mut rng).expect("sign");
    assert!(pair.public.verify(b"message", &sig));
    assert!(!pair.public.verify(b"messagf", &sig));
    assert!(!pair.public.verify(b"", &sig));
    assert!(!other.public.verify(b"message", &sig));
    // the same bytes under the other variant of the instance, whose sizes agree
    let ot = Params::L1_GF16_FAST_OT;
    assert_eq!(ot.signature_bytes(), params.signature_bytes());
    let pk_ot = PublicKey::from_bytes(&ot, &pair.public.to_bytes()).expect("pk");
    let sig_ot = Signature::from_bytes(&ot, &sig.to_bytes()).expect("sig");
    assert!(!pk_ot.verify(b"message", &sig_ot));
    // a signature of another instance under this key
    assert!(!pair.public.verify(b"message", &sig_ot));
}

#[test]
fn encodings_round_trip_and_lengths_are_checked() {
    for &params in Params::ALL {
        let pair = fixture(params, 8);
        let sk = pair.secret.to_bytes();
        assert_eq!(sk.len(), params.sk_bytes());
        let decoded = SecretKey::from_bytes(&params, &sk).expect("sk");
        assert_eq!(decoded, pair.secret);
        assert_eq!(decoded.public_key(), &pair.public);
        let pk = pair.public.to_bytes();
        assert_eq!(pk.len(), params.pk_bytes());
        assert_eq!(
            PublicKey::from_bytes(&params, &pk).expect("pk"),
            pair.public
        );
        let len = |expected: usize, actual: usize| Error::InvalidLength { expected, actual };
        assert_eq!(
            SecretKey::from_bytes(&params, &sk[1..]).unwrap_err(),
            len(sk.len(), sk.len() - 1)
        );
        assert_eq!(
            PublicKey::from_bytes(&params, &pk[..pk.len() - 1]).unwrap_err(),
            len(pk.len(), pk.len() - 1)
        );
        let sig_bytes = params.signature_bytes();
        assert_eq!(
            Signature::from_bytes(&params, &vec![0u8; sig_bytes + 1]).unwrap_err(),
            len(sig_bytes, sig_bytes + 1)
        );
    }
}

#[test]
fn signing_with_given_randomness_is_deterministic() {
    let params = Params::L1_GF16_FAST_OT;
    let pair = fixture(params, 9);
    let lambda = params.security_bits() / 8;
    let (mseed, salt) = (vec![1u8; lambda], vec![2u8; lambda]);
    let a = pair
        .secret
        .sign_with_randomness(b"m", &mseed, &salt)
        .expect("sign");
    let b = pair
        .secret
        .sign_with_randomness(b"m", &mseed, &salt)
        .expect("sign");
    assert_eq!(a, b);
    assert!(pair.public.verify(b"m", &a));
    let c = pair
        .secret
        .sign_with_randomness(b"m", &mseed, &[3u8; 16])
        .expect("sign");
    assert_ne!(a, c);
    assert!(pair.public.verify(b"m", &c));
    assert_eq!(
        pair.secret.sign_with_randomness(b"m", &mseed[1..], &salt),
        Err(Error::InvalidLength {
            expected: lambda,
            actual: lambda - 1
        })
    );
    assert_eq!(
        quadric_mqom::keygen_from_randomness(&params, &[0u8; 3], &[0u8; 32]).unwrap_err(),
        Error::InvalidLength {
            expected: params.sk_bytes() - params.pk_bytes(),
            actual: 3
        }
    );
}
