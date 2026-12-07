//! Refusals and round trips: tampered signatures, other messages, salts and keys, inputs of the
//! wrong length or of another parameter set, deterministic signing, and the agreement of the
//! compact and expanded keys.

use quadric_mayo::{
    Error, ExpandedPublicKey, ExpandedSecretKey, Params, PublicKey, SecretKey, Signature, keygen,
    keygen_from_seed,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

/// A decoder of one kind of encoding, reduced to whether it accepts the bytes.
type Decoder<'a> = &'a dyn Fn(&[u8]) -> Result<(), Error>;

fn fixture(params: Params, seed: u64) -> (SecretKey, PublicKey, ExpandedPublicKey) {
    let mut rng = StdRng::seed_from_u64(seed);
    let pair = keygen(&params, &mut rng);
    let expanded = pair.public.expand();
    (pair.secret, pair.public, expanded)
}

#[test]
fn honest_signatures_verify_under_both_key_forms() {
    for &params in Params::ALL {
        let (sk, cpk, epk) = fixture(params, 1);
        let esk = sk.expand();
        let mut rng = StdRng::seed_from_u64(2);
        for len in [0, 1, 32, 1000] {
            let msg: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let sig = sk.sign(&msg, &mut rng).expect("sign");
            assert!(epk.verify(&msg, &sig), "{} len {len}", params.name());
            assert!(cpk.verify(&msg, &sig));
            let sig = esk.sign(&msg, &mut rng).expect("sign");
            assert!(epk.verify(&msg, &sig), "{} len {len}", params.name());
        }
    }
}

#[test]
fn every_tampered_byte_is_refused() {
    let params = Params::MAYO_2;
    let (sk, _, epk) = fixture(params, 3);
    let mut rng = StdRng::seed_from_u64(4);
    let msg = b"a 32-byte request C, for example";
    let sig = sk.sign(msg, &mut rng).expect("sign");
    let bytes = sig.to_bytes();
    for i in 0..bytes.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut tampered = bytes.clone();
            tampered[i] ^= flip;
            let tampered = Signature::from_bytes(&params, &tampered).expect("length");
            assert!(!epk.verify(msg, &tampered), "byte {i} ^ {flip:#x}");
        }
    }
}

#[test]
fn other_messages_salts_and_keys_are_refused() {
    for &params in Params::ALL {
        let (sk, cpk, epk) = fixture(params, 5);
        let (_, other_cpk, other_epk) = fixture(params, 6);
        let mut rng = StdRng::seed_from_u64(7);
        let msg = [0x42u8; 32];
        let sig = sk.sign(&msg, &mut rng).expect("sign");
        assert!(epk.verify(&msg, &sig));
        // another message
        let mut other = msg;
        other[31] ^= 1;
        assert!(!epk.verify(&other, &sig));
        assert!(!epk.verify(&[], &sig));
        // another salt: the signature of the same message under another salt does not mix
        let sig2 = sk.sign(&msg, &mut rng).expect("sign");
        assert_ne!(sig.salt(), sig2.salt());
        let mut mixed = sig.to_bytes();
        let salt_at = mixed.len() - params.salt_bytes();
        mixed[salt_at..].copy_from_slice(sig2.salt());
        let mixed = Signature::from_bytes(&params, &mixed).expect("length");
        assert!(!epk.verify(&msg, &mixed));
        // another key
        assert!(!other_epk.verify(&msg, &sig));
        assert!(!other_cpk.verify(&msg, &sig));
        assert!(cpk.verify(&msg, &sig));
    }
}

#[test]
fn deterministic_signatures_with_a_zero_randomizer() {
    for &params in Params::ALL {
        let (sk, _, epk) = fixture(params, 8);
        let zero = vec![0u8; params.salt_bytes()];
        let one = sk.sign_with_randomness(b"msg", &zero).expect("sign");
        let two = sk.sign_with_randomness(b"msg", &zero).expect("sign");
        assert_eq!(one, two);
        assert!(epk.verify(b"msg", &one));
        let mut r = zero.clone();
        r[0] = 1;
        let three = sk.sign_with_randomness(b"msg", &r).expect("sign");
        assert_ne!(one.salt(), three.salt());
        assert!(epk.verify(b"msg", &three));
    }
}

#[test]
fn wrong_lengths_are_refused() {
    for &params in Params::ALL {
        let (sk, cpk, epk) = fixture(params, 9);
        let esk = sk.expand();
        let sig = sk
            .sign_with_randomness(b"m", &vec![7u8; params.salt_bytes()])
            .expect("sign");
        let cases: [(usize, Decoder); 5] = [
            (params.sk_seed_bytes(), &|b| {
                SecretKey::from_bytes(&params, b).map(drop)
            }),
            (params.cpk_bytes(), &|b| {
                PublicKey::from_bytes(&params, b).map(drop)
            }),
            (params.esk_bytes(), &|b| {
                ExpandedSecretKey::from_bytes(&params, b).map(drop)
            }),
            (params.epk_bytes(), &|b| {
                ExpandedPublicKey::from_bytes(&params, b).map(drop)
            }),
            (params.sig_bytes(), &|b| {
                Signature::from_bytes(&params, b).map(drop)
            }),
        ];
        for (len, decode) in cases {
            for wrong in [len - 1, len + 1, 0] {
                assert_eq!(
                    decode(&vec![0u8; wrong]),
                    Err(Error::InvalidLength {
                        expected: len,
                        actual: wrong
                    }),
                    "{} length {wrong} of {len}",
                    params.name()
                );
            }
            assert_eq!(decode(&vec![0u8; len]), Ok(()));
        }
        let seed = vec![1u8; params.sk_seed_bytes() + 1];
        assert!(matches!(
            keygen_from_seed(&params, &seed),
            Err(Error::InvalidLength { .. })
        ));
        let r = vec![0u8; params.salt_bytes() - 1];
        assert!(matches!(
            sk.sign_with_randomness(b"m", &r),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            esk.sign_with_randomness(b"m", &r),
            Err(Error::InvalidLength { .. })
        ));
        // round trips
        assert_eq!(
            SecretKey::from_bytes(&params, &sk.to_bytes()).expect("sk"),
            sk
        );
        assert_eq!(
            PublicKey::from_bytes(&params, &cpk.to_bytes()).expect("pk"),
            cpk
        );
        assert_eq!(
            Signature::from_bytes(&params, &sig.to_bytes()).expect("sig"),
            sig
        );
        assert_eq!(sk.public_key(), cpk);
        assert_eq!(epk.params(), &params);
    }
}

#[test]
fn signatures_of_another_set_are_refused() {
    let (sk1, _, _) = fixture(Params::MAYO_1, 10);
    let (_, _, epk2) = fixture(Params::MAYO_2, 11);
    let sig = sk1.sign_with_randomness(b"m", &[3u8; 24]).expect("sign");
    // MAYO_1 and MAYO_2 share the salt length but not the length of s
    assert!(!epk2.verify(b"m", &sig));
    assert!(Signature::from_bytes(&Params::MAYO_2, &sig.to_bytes()).is_err());
}

#[test]
fn expanded_keys_round_trip_and_check_consistency() {
    for &params in Params::ALL {
        let (sk, cpk, epk) = fixture(params, 12);
        let esk = sk.expand();
        let bytes = esk.to_bytes();
        // seed_sk ‖ O ‖ P1 ‖ L, P1 being the start of the expanded public key
        assert_eq!(&bytes[..params.sk_seed_bytes()], sk.seed());
        let p1_at = params.sk_seed_bytes() + params.o_bytes();
        let epk_bytes = epk.to_bytes();
        assert_eq!(
            bytes[p1_at..p1_at + params.p1_bytes()],
            epk_bytes[..params.p1_bytes()]
        );
        // P3 ends the expanded public key as it ends the compact one
        assert_eq!(
            epk_bytes[params.epk_bytes() - params.p3_bytes()..],
            cpk.to_bytes()[16..]
        );
        let decoded = ExpandedSecretKey::from_bytes(&params, &bytes).expect("esk");
        assert_eq!(decoded, esk);
        assert!(decoded.is_consistent());
        // a changed byte of L, of O or of the seed is an inconsistent key
        for at in [bytes.len() - 1, params.sk_seed_bytes(), 0] {
            let mut changed = bytes.to_vec();
            changed[at] ^= 0x01;
            let key = ExpandedSecretKey::from_bytes(&params, &changed).expect("esk");
            assert_ne!(key, esk);
            assert!(!key.is_consistent(), "{} byte {at}", params.name());
        }
        assert_eq!(
            ExpandedPublicKey::from_bytes(&params, &epk_bytes).expect("epk"),
            epk
        );
    }
}
