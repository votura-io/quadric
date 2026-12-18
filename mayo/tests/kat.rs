//! Known-answer tests against the MAYO round-3 submission package.
//!
//! `tests/kat/MAYO_<x>.kat` holds, for the 100 vectors of the package's KAT file of each
//! parameter set, the seed, the SHA-256 of the message and of the compact public key, the compact
//! secret key and the signature (`tools/kat/gen_kats.sh`, which first checks that the reference
//! code, rebuilt from source, writes the package's .rsp files byte for byte). Each test replays
//! the NIST DRBG: the master generator gives the seeds and messages, and a generator seeded with
//! the vector's seed gives the secret seed (one request of `sk_seed_bytes`) and the randomizer `R`
//! (one request of `salt_bytes`). Every byte of every key and signature must agree, for the
//! compact signer of the NIST API and for the expanded one. `QUADRIC_KAT_VECTORS` in the
//! environment limits each file to its first vectors, for the emulated targets of `tools/qemu`.

mod support;

use quadric_mayo::{
    ExpandedPublicKey, ExpandedSecretKey, Params, PublicKey, SecretKey, Signature, keygen,
};
use sha2::{Digest, Sha256};
use support::{NistDrbg, kat_seeds_and_messages, parse_kat};

/// The vectors of each file to check: all 100, or the first `QUADRIC_KAT_VECTORS` (1 to 100).
fn count() -> usize {
    std::env::var("QUADRIC_KAT_VECTORS").ok().map_or(100, |n| {
        n.parse::<usize>()
            .expect("QUADRIC_KAT_VECTORS")
            .clamp(1, 100)
    })
}

fn run(params: Params, file: &str, header: &str) {
    let (name, vectors) = parse_kat(file);
    assert_eq!(name, header);
    assert_eq!(vectors.len(), 100);
    let drawn = kat_seeds_and_messages();
    for (vector, (seed, msg)) in vectors.iter().zip(&drawn).take(count()) {
        let count = vector.count;
        assert_eq!(vector.seed, seed, "seed of vector {count}");
        assert_eq!(vector.mlen, msg.len());
        assert_eq!(
            Sha256::digest(msg).as_slice(),
            vector.msg_sha256,
            "message {count}"
        );

        let mut rng = NistDrbg::new(seed);
        let pair = keygen(&params, &mut rng);
        let pk = pair.public.to_bytes();
        assert_eq!(
            Sha256::digest(&pk).as_slice(),
            vector.pk_sha256,
            "pk of {count}"
        );
        assert_eq!(pair.secret.to_bytes()[..], vector.sk[..], "sk of {count}");

        // the reference signs with the compact key (crypto_sign)
        let signer = SecretKey::from_bytes(&params, &vector.sk).expect("sk");
        assert_eq!(signer, pair.secret);
        let mut rng_expanded = rng.clone();
        let sig = signer.sign(msg, &mut rng).expect("sign");
        assert_eq!(sig.to_bytes(), vector.sig, "signature of {count}");

        // the expanded key, which holds L, signs the same with the same R
        let esk = signer.expand();
        assert_eq!(
            esk.sign(msg, &mut rng_expanded).expect("sign"),
            sig,
            "expanded signer of {count}"
        );
        let decoded_esk = ExpandedSecretKey::from_bytes(&params, &esk.to_bytes()).expect("esk");
        assert_eq!(decoded_esk, esk);

        // and the verifiers accept it, from the compact key and from the expanded one
        let decoded = Signature::from_bytes(&params, &vector.sig).expect("signature");
        let cpk = PublicKey::from_bytes(&params, &pk).expect("pk");
        assert_eq!(cpk, pair.public);
        assert!(cpk.verify(msg, &decoded), "verify {count}");
        let epk = cpk.expand();
        let decoded_epk = ExpandedPublicKey::from_bytes(&params, &epk.to_bytes()).expect("epk");
        assert_eq!(decoded_epk, epk);
        assert!(epk.verify(msg, &decoded), "verify expanded {count}");
    }
}

#[test]
fn mayo_1() {
    run(Params::MAYO_1, include_str!("kat/MAYO_1.kat"), "MAYO-1");
}

#[test]
fn mayo_2() {
    run(Params::MAYO_2, include_str!("kat/MAYO_2.kat"), "MAYO-2");
}

#[test]
fn mayo_3() {
    run(Params::MAYO_3, include_str!("kat/MAYO_3.kat"), "MAYO-3");
}

#[test]
fn mayo_5() {
    run(Params::MAYO_5, include_str!("kat/MAYO_5.kat"), "MAYO-5");
}

/// The probes of the repository's `tools/sites` (`--cfg quadric_mayo_probes`), kept in this test's
/// program, which the tool checks on riscv64.
#[cfg(quadric_mayo_probes)]
#[test]
fn probes_are_linked() {
    core::hint::black_box(quadric_mayo::probes::keep());
}
