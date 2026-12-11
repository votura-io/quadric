//! Pre-signatures (`PreSign` and `FinalizeSign`, Algorithms 44 and 45 of the specification): the
//! signature finished from a pre-signature is the signature of `Sign` with the same master seed
//! and salt, byte for byte, on every instance, the one-tree openings derived from the master seed
//! (`OT.BigGGMTree.OpenWithoutTree`, Algorithm 42) included.

use quadric_mqom::{Error, Params, PreSignature, keygen, keygen_from_randomness};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// The SHAKE256 digest of 32 bytes, in hex.
fn digest(bytes: &[u8]) -> String {
    let mut h = Shake256::default();
    h.update(bytes);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out.iter().map(|b| format!("{b:02x}")).collect()
}

/// The package's own `KeyGen`, `Sign_Prepare` and `Sign_Finalize` (its optimized C code, linked
/// with a driver) on fixed inputs: x[i] = i, mseed_eq[i] = 0x40 + i, salt[i] = 0x80 + i,
/// mseed[i] = 0xc0 + i, rnd[i] = 0x10 + i and the message below. The digests are those of the
/// C outputs: this crate makes the same pre-signatures, byte for byte, and the same signatures.
#[test]
fn pre_signatures_of_the_package() {
    let cases = [
        (
            &Params::L1_GF16_FAST_CT,
            "f8223fa8c078752ff2c8e41ba6384e27eca0d7749ea4b7b5a2ecb8290468b3e8",
            "bc40c8b27c00a8dca74698a1b6e290afda688b01f51548fba09ca8a677bc22cc",
        ),
        (
            &Params::L1_GF2_SHORTER_OT,
            "44b236592d89ee8dc0e7bea614248c6ff6ff2f8617b528dbee6c8ed2dc56f278",
            "c5cf2ffafbf0f6e921514865cdc5a186798db48e7122720c5911f95aeb191e1b",
        ),
        (
            &Params::L3_GF16_SHORT_OT,
            "c1f12256e275cd9f61f2f53f0953d2df0c77d0c78dd0651df847cfb06d2c4032",
            "dd48057ea985c5e169e887b2551598db14a6db252a072367fcf4a600dd88f9f7",
        ),
        (
            &Params::L5_GF16_FAST_CT,
            "f819a616570ca346bc2ddaf996d208ace574058f06c4250ff993e7387095e777",
            "aca9fc2ef19a40951b1489dae66b173bb8aa4dbd954a59edfc576649c152ff23",
        ),
    ];
    for (params, presig_digest, sig_digest) in cases {
        let lambda = params.security_bits() / 8;
        let pattern = |len: usize, first: u8| -> Vec<u8> {
            (0..len).map(|i| first.wrapping_add(i as u8)).collect()
        };
        let x = pattern(params.sk_bytes() - params.pk_bytes(), 0);
        let pair = keygen_from_randomness(params, &x, &pattern(2 * lambda, 0x40)).expect("keys");
        let presig = pair
            .secret
            .pre_sign_with_randomness(
                &pattern(lambda, 0xc0),
                &pattern(lambda, 0x80),
                &pattern(32, 0x10),
            )
            .expect("pre-signature");
        assert_eq!(
            digest(&presig.to_bytes()),
            presig_digest,
            "{}",
            params.name()
        );
        let msg = b"message for the pre-signature test";
        let sig = pair.secret.finalize_sign(presig, msg).expect("signature");
        assert_eq!(digest(&sig.to_bytes()), sig_digest, "{}", params.name());
        assert!(pair.public.verify(msg, &sig));
    }
}

#[test]
fn finalized_signature_is_the_signature() {
    let mut rng = StdRng::seed_from_u64(44);
    for params in Params::ALL {
        let pair = keygen(params, &mut rng);
        let lambda = params.security_bits() / 8;
        let (mut mseed, mut salt, mut rnd) = (vec![0u8; lambda], vec![0u8; lambda], [0u8; 32]);
        rng.fill(&mut mseed[..]);
        rng.fill(&mut salt[..]);
        rng.fill(&mut rnd[..]);
        let msg = b"a message known after the pre-signature";
        let sig = pair
            .secret
            .sign_with_randomness(msg, &mseed, &salt)
            .expect("signature");
        let presig = pair
            .secret
            .pre_sign_with_randomness(&mseed, &salt, &rnd)
            .expect("pre-signature");
        let stored = presig.to_bytes();
        assert_eq!(
            stored.len(),
            params.presignature_bytes(),
            "{}",
            params.name()
        );
        assert_eq!(stored[..32], rnd, "rnd comes first, in the clear");
        let finalized = pair.secret.finalize_sign(presig, msg).expect("finalized");
        assert_eq!(finalized, sig, "{}", params.name());
        assert!(pair.public.verify(msg, &finalized), "{}", params.name());
        // the bytes kept and decoded again give the same signature (keeping them is the
        // caller's to manage: each pre-signature must finalize once)
        let decoded = PreSignature::from_bytes(params, &stored).expect("decoded");
        assert_eq!(
            pair.secret.finalize_sign(decoded, msg).expect("again"),
            sig,
            "{}",
            params.name()
        );
    }
}

#[test]
fn random_pre_signatures_verify() {
    let mut rng = StdRng::seed_from_u64(45);
    for params in [&Params::L1_GF16_FAST_CT, &Params::L1_GF16_FAST_OT] {
        let pair = keygen(params, &mut rng);
        let presig = pair.secret.pre_sign(&mut rng);
        let sig = pair.secret.finalize_sign(presig, b"m").expect("signature");
        assert!(pair.public.verify(b"m", &sig), "{}", params.name());
        assert!(!pair.public.verify(b"another", &sig), "{}", params.name());
    }
}

#[test]
fn wrong_lengths_and_instances_are_refused() {
    let mut rng = StdRng::seed_from_u64(46);
    let a = keygen(&Params::L1_GF16_FAST_CT, &mut rng);
    let b = keygen(&Params::L1_GF16_FAST_OT, &mut rng);
    let presig = b.secret.pre_sign(&mut rng);
    let expected = Params::L1_GF16_FAST_CT.presignature_bytes();
    assert_eq!(
        a.secret.finalize_sign(presig, b"m"),
        Err(Error::InvalidLength {
            expected,
            actual: Params::L1_GF16_FAST_OT.presignature_bytes()
        })
    );
    assert!(matches!(
        a.secret
            .pre_sign_with_randomness(&[0; 16], &[0; 16], &[0; 31]),
        Err(Error::InvalidLength {
            expected: 32,
            actual: 31
        })
    ));
    assert!(matches!(
        PreSignature::from_bytes(&Params::L1_GF16_FAST_CT, &[0; 7]),
        Err(Error::InvalidLength { actual: 7, .. })
    ));
}
