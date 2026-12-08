//! Refusals and round trips: tampered signatures, the negated signature, other messages, keys
//! and instances, public keys holding the value q, encodings and random inputs of the wrong
//! length, and deterministic signing.

use quadric_qruov::{Error, KeyPair, Params, PublicKey, SecretKey, Signature, keygen};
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

/// Every byte of the signature flipped in three ways.
fn tampered_bytes_are_refused(params: Params) {
    let pair = fixture(params, 3);
    let msg = b"a message of thirty-three bytes!!";
    let sig = pair
        .secret
        .sign(msg, &mut StdRng::seed_from_u64(4))
        .expect("sign");
    let bytes = sig.to_bytes();
    for i in 0..bytes.len() {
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
fn tampered_bytes_are_refused_for_q127() {
    tampered_bytes_are_refused(Params::QRUOV1_Q127_L3_AES);
}

#[test]
fn tampered_bytes_are_refused_for_q31() {
    tampered_bytes_are_refused(Params::QRUOV1_Q31_L3_SHAKE);
}

#[test]
fn tampered_bytes_are_refused_for_q7() {
    tampered_bytes_are_refused(Params::QRUOV1_Q7_L10_AES);
}

/// The elements of a signature after its salt, `bits` bits each, the first in the low bits.
fn unpack(bytes: &[u8], count: usize, bits: usize) -> Vec<u8> {
    (0..count)
        .map(|i| {
            let mut x = 0u8;
            for b in 0..bits {
                let at = i * bits + b;
                x |= ((bytes[at / 8] >> (at % 8)) & 1) << b;
            }
            x
        })
        .collect()
}

fn pack(values: &[u8], bits: usize) -> Vec<u8> {
    let mut out = vec![0u8; (values.len() * bits).div_ceil(8)];
    for (i, &x) in values.iter().enumerate() {
        for b in 0..bits {
            let at = i * bits + b;
            out[at / 8] |= ((x >> b) & 1) << (at % 8);
        }
    }
    out
}

/// −s satisfies the equations too, so only the check of the canonical form refuses it (the
/// forgery against SUF-CMA that round 3 closed).
#[test]
fn the_negated_signature_is_refused() {
    for params in [
        Params::QRUOV1_Q127_L3_AES,
        Params::QRUOV1_Q31_L10_SHAKE,
        Params::QRUOV1_Q7_L10_AES,
    ] {
        let pair = fixture(params, 10);
        let sig = pair
            .secret
            .sign(b"m", &mut StdRng::seed_from_u64(11))
            .expect("sign");
        let bytes = sig.to_bytes();
        let salt = params.security_bits() / 8;
        let q = params.q() as u8;
        let bits = (32 - params.q().leading_zeros()) as usize;
        let n = params.v() + params.m();
        let s = unpack(&bytes[salt..], n, bits);
        assert_eq!(pack(&s, bits), bytes[salt..], "{}", params.name());
        let first = *s.iter().find(|&&x| x != 0).expect("s is not zero");
        assert!(first <= (q - 1) / 2, "{} is canonical", params.name());
        let negated: Vec<u8> = s.iter().map(|&x| if x == 0 { 0 } else { q - x }).collect();
        let mut forged = bytes[..salt].to_vec();
        forged.extend_from_slice(&pack(&negated, bits));
        let forged = Signature::from_bytes(&params, &forged).expect("length");
        assert!(!pair.public.verify(b"m", &forged), "{}", params.name());
    }
}

/// A public key whose P3 holds the value q, or a set padding bit, verifies nothing.
#[test]
fn malformed_public_keys_refuse_everything() {
    let params = Params::QRUOV1_Q127_L3_AES;
    let pair = fixture(params, 12);
    let sig = pair
        .secret
        .sign(b"m", &mut StdRng::seed_from_u64(13))
        .expect("sign");
    assert!(pair.public.verify(b"m", &sig));
    let mut pk = pair.public.to_bytes();
    // the first element of P3 (seven bits after the 16 bytes of the seed) set to q = 127
    pk[16] |= 0x7f;
    let bad = PublicKey::from_bytes(&params, &pk).expect("length");
    assert!(!bad.verify(b"m", &sig));
    let mut pk = pair.public.to_bytes();
    // 27,702 elements of 7 bits use two bits of the last byte, the other six are padding
    *pk.last_mut().expect("a byte") |= 0x80;
    let bad = PublicKey::from_bytes(&params, &pk).expect("length");
    assert!(!bad.verify(b"m", &sig));
}

#[test]
fn other_messages_keys_and_instances_are_refused() {
    let params = Params::QRUOV1_Q127_L3_AES;
    let pair = fixture(params, 5);
    let other = fixture(params, 6);
    let mut rng = StdRng::seed_from_u64(7);
    let sig = pair.secret.sign(b"message", &mut rng).expect("sign");
    assert!(pair.public.verify(b"message", &sig));
    assert!(!pair.public.verify(b"messagf", &sig));
    assert!(!pair.public.verify(b"", &sig));
    assert!(!other.public.verify(b"message", &sig));
    // the same bytes under the SHAKE instance of the same parameters, whose sizes agree
    let shake = Params::QRUOV1_Q127_L3_SHAKE;
    assert_eq!(shake.signature_bytes(), params.signature_bytes());
    assert_eq!(shake.pk_bytes(), params.pk_bytes());
    let pk_shake = PublicKey::from_bytes(&shake, &pair.public.to_bytes()).expect("pk");
    let sig_shake = Signature::from_bytes(&shake, &sig.to_bytes()).expect("sig");
    assert!(!pk_shake.verify(b"message", &sig_shake));
    // a signature of another instance under this key
    assert!(!pair.public.verify(b"message", &sig_shake));
}

#[test]
fn encodings_round_trip_and_lengths_are_checked() {
    for &params in Params::ALL {
        let pair = fixture(params, 8);
        let sk = pair.secret.to_bytes();
        assert_eq!(sk.len(), params.sk_bytes());
        let decoded = SecretKey::from_bytes(&params, &sk).expect("sk");
        assert_eq!(decoded, pair.secret);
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
        // the secret key is the seed of key generation
        let again = quadric_qruov::keygen_from_randomness(&params, &sk).expect("seed");
        assert_eq!(again.public, pair.public);
    }
}

#[test]
fn signing_with_given_randomness_is_deterministic() {
    let params = Params::QRUOV1_Q31_L3_AES;
    let pair = fixture(params, 9);
    let (y, r, sol) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let a = pair
        .secret
        .sign_with_randomness(b"m", &y, &r, &sol)
        .expect("sign");
    let b = pair
        .secret
        .sign_with_randomness(b"m", &y, &r, &sol)
        .expect("sign");
    assert_eq!(a, b);
    assert!(pair.public.verify(b"m", &a));
    for (y2, r2) in [([4u8; 32], r), (y, [4u8; 32])] {
        let c = pair
            .secret
            .sign_with_randomness(b"m", &y2, &r2, &sol)
            .expect("sign");
        assert_ne!(a, c);
        assert!(pair.public.verify(b"m", &c));
    }
    assert_eq!(
        pair.secret.sign_with_randomness(b"m", &y[1..], &r, &sol),
        Err(Error::InvalidLength {
            expected: 32,
            actual: 31
        })
    );
    assert_eq!(
        quadric_qruov::keygen_from_randomness(&params, &[0u8; 3]).unwrap_err(),
        Error::InvalidLength {
            expected: 32,
            actual: 3
        }
    );
}
