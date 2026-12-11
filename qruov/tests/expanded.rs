//! The expanded keys of Appendix C: the sizes of Table 19, the same signatures as the compact
//! secret key with the same randomness (including ranks below m, which take the slower path),
//! verification agreeing with the compact public key on honest and tampered signatures, the round
//! trips of the encodings and back to the compact keys, and the refusals of coefficients of at
//! least q.

use quadric_qruov::{
    Error, ExpandedPublicKey, ExpandedSecretKey, Params, PublicKey, Signature,
    keygen_from_randomness,
};

/// The sizes of Table 19 of the specification (q = 127 with AES, the SHAKE instances alike).
#[test]
fn sizes_are_those_of_table_19() {
    let table = [
        ("qruov1q127l3v156m54aes", 402_586, 377_724),
        ("qruov1q127l10v540m60aes", 1_098_016, 1_088_688),
        ("qruov3q127l3v228m78aes", 1_229_218, 1_153_044),
        ("qruov3q127l10v820m90aes", 3_767_416, 3_734_328),
        ("qruov5q127l3v306m105aes", 2_977_711, 2_790_003),
        ("qruov5q127l10v1040m110aes", 7_337_016, 7_275_888),
    ];
    for (name, pk, sk) in table {
        let params = Params::ALL
            .iter()
            .find(|p| p.name() == name)
            .expect("an instance");
        assert_eq!(params.expanded_pk_bytes(), pk, "{name}");
        assert_eq!(params.expanded_sk_bytes(), sk, "{name}");
    }
}

/// Every instance of category 1 (the others share the code at larger sizes): key pairs from a few
/// seeds, signatures of both forms of the secret key from the same seeds, verification by both
/// forms of the public key.
#[test]
fn expanded_keys_sign_and_verify_as_the_compact_ones() {
    for params in Params::ALL
        .iter()
        .filter(|p| p.name().starts_with("qruov1"))
    {
        let q = params.q() as u8;
        for k in 0..2u8 {
            let seed_sk = [k.wrapping_mul(37).wrapping_add(1); 32];
            let pair = keygen_from_randomness(params, &seed_sk).expect("keygen");
            let esk = pair.secret.expand();
            let epk = pair.public.expand().expect("a valid public key");
            assert_eq!(esk.to_bytes().len(), params.expanded_sk_bytes());
            assert_eq!(epk.as_bytes().len(), params.expanded_pk_bytes());
            assert_eq!(epk.public_key(), pair.public);
            assert_eq!(esk.secret_key(), pair.secret);
            assert_eq!(
                ExpandedPublicKey::from_bytes(params, &epk.to_bytes()).expect("decode"),
                epk
            );
            assert_eq!(
                ExpandedSecretKey::from_bytes(params, &esk.to_bytes()).expect("decode"),
                esk
            );
            // q = 7 has L of rank below m in about one signature in six: some of these take the
            // path of the kernel and the salts
            for j in 0..6u8 {
                let msg = [j; 33];
                let seeds = [[j ^ 0x5a; 32], [j ^ 0xa5; 32], [j ^ 0x3c; 32]];
                let compact = pair
                    .secret
                    .sign_with_randomness(&msg, &seeds[0], &seeds[1], &seeds[2]);
                let expanded = esk.sign_with_randomness(&msg, &seeds[0], &seeds[1], &seeds[2]);
                assert_eq!(compact, expanded, "{} key {k} message {j}", params.name());
                let Ok(sig) = expanded else { continue };
                assert!(epk.verify(&msg, &sig), "{}", params.name());
                assert!(pair.public.verify(&msg, &sig));
                assert!(!epk.verify(&[j ^ 1; 33], &sig));
                let mut bytes = sig.to_bytes();
                let last = bytes.len() - 1;
                for i in [0, 1, last / 2, last] {
                    bytes[i] ^= 0x01;
                    let tampered = Signature::from_bytes(params, &bytes).expect("length");
                    assert_eq!(
                        epk.verify(&msg, &tampered),
                        pair.public.verify(&msg, &tampered),
                        "{} byte {i}",
                        params.name()
                    );
                    bytes[i] ^= 0x01;
                }
            }
            // a coefficient of q in each part of the encodings
            let mut pk = epk.to_bytes();
            for at in [16, pk.len() / 2, pk.len() - 1] {
                let keep = pk[at];
                pk[at] = q;
                assert_eq!(
                    ExpandedPublicKey::from_bytes(params, &pk),
                    Err(Error::InvalidEncoding)
                );
                pk[at] = keep;
            }
            let mut sk = esk.to_bytes();
            for at in [48, sk.len() / 2, sk.len() - 1] {
                let keep = sk[at];
                sk[at] = q;
                assert_eq!(
                    ExpandedSecretKey::from_bytes(params, &sk),
                    Err(Error::InvalidEncoding)
                );
                sk[at] = keep;
            }
            assert_eq!(
                ExpandedPublicKey::from_bytes(params, &pk[1..]),
                Err(Error::InvalidLength {
                    expected: params.expanded_pk_bytes(),
                    actual: params.expanded_pk_bytes() - 1,
                })
            );
        }
    }
}

/// A public key whose P3 holds the value q verifies no signature, and does not expand.
#[test]
fn public_keys_holding_q_do_not_expand() {
    let params = &Params::QRUOV1_Q31_L3_AES;
    let mut bytes = vec![0u8; params.pk_bytes()];
    bytes[16..].fill(0xff);
    let pk = PublicKey::from_bytes(params, &bytes).expect("length");
    assert_eq!(pk.expand(), Err(Error::InvalidEncoding));
}
