//! Known-answer tests against the reference implementation of the round-3 package.
//!
//! `tests/kat/<variant>.kat` holds, for the 100 vectors of the NIST generator, the seed, the
//! SHA-256 of the message, of the public key and of the secret key in the variant's format, and
//! the signature, all produced by the reference code (`tools/kat/gen_kats.sh`, which also checks
//! its driver against the package's own generator for uov-Ip and for uov-Is in the pkc-skc
//! format). The twelve variants are the four parameter sets in the three formats, uov-Is over
//! GF(16) with its encodings packed two elements a byte. Each test replays the NIST DRBG:
//! the master generator gives the seeds and messages, and a generator seeded with the vector's
//! seed gives the secret seed (one request of 32 bytes) and the salt (one request of 16 bytes).
//! Every byte of every key and signature must agree. `QUADRIC_KAT_VECTORS` in the environment
//! limits each file to its first vectors, for the emulated targets of `tools/qemu`.

mod support;

use quadric_uov::{
    CompressedPublicKey, CompressedSecretKey, Params, PublicKey, SecretKey, Signature, keygen,
};
use sha2::{Digest, Sha256};
use support::{NistDrbg, kat_seeds_and_messages, parse_kat};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Classic,
    Pkc,
    PkcSkc,
}

/// The vectors of each file to check: all 100, or the first `QUADRIC_KAT_VECTORS` (1 to 100).
fn count() -> usize {
    std::env::var("QUADRIC_KAT_VECTORS").ok().map_or(100, |n| {
        n.parse::<usize>()
            .expect("QUADRIC_KAT_VECTORS")
            .clamp(1, 100)
    })
}

fn run(params: Params, format: Format, file: &str, header: &str) {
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
        let expanded = pair.public.expand();
        let pk = match format {
            Format::Classic => expanded.to_bytes(),
            Format::Pkc | Format::PkcSkc => pair.public.to_bytes(),
        };
        let sk = match format {
            Format::Classic | Format::Pkc => pair.secret.to_bytes().to_vec(),
            Format::PkcSkc => pair.secret.seed().to_vec(),
        };
        assert_eq!(
            Sha256::digest(&pk).as_slice(),
            vector.pk_sha256,
            "pk of {count}"
        );
        assert_eq!(
            Sha256::digest(&sk).as_slice(),
            vector.sk_sha256,
            "sk of {count}"
        );

        // the reference signs with the key in its format: decode it as a signer would
        let signer = match format {
            Format::Classic | Format::Pkc => SecretKey::from_bytes(&params, &sk).expect("sk"),
            Format::PkcSkc => {
                SecretKey::from_seed(&params, &sk.as_slice().try_into().expect("seed"))
            }
        };
        assert_eq!(signer, pair.secret);
        let sig = signer.sign(msg, &mut rng).expect("sign");
        assert_eq!(sig.to_bytes(), vector.sig, "signature of {count}");
        // pkc-skc signs from the seed with S implicit (`ov_expand_and_sign`): the same signature
        if let Format::PkcSkc = format {
            let compressed = CompressedSecretKey::from_bytes(&params, &sk).expect("seed");
            let again = compressed.sign_with_salt(msg, sig.salt()).expect("sign");
            assert_eq!(
                again.to_bytes(),
                vector.sig,
                "signature of {count} from the seed"
            );
        }

        // and the verifiers of the format accept it
        let decoded = Signature::from_bytes(&params, &vector.sig).expect("signature");
        match format {
            Format::Classic => {
                let key = PublicKey::from_bytes(&params, &pk).expect("pk");
                assert_eq!(key, expanded);
                assert!(key.verify(msg, &decoded), "verify {count}");
            }
            Format::Pkc | Format::PkcSkc => {
                let key = CompressedPublicKey::from_bytes(&params, &pk).expect("pk");
                assert!(key.verify(msg, &decoded), "verify {count}");
            }
        }
    }
}

#[test]
fn uov_ip_classic() {
    run(
        Params::IP,
        Format::Classic,
        include_str!("kat/Ip.kat"),
        "OV(256,119,45)-classic",
    );
}

#[test]
fn uov_ip_pkc() {
    run(
        Params::IP,
        Format::Pkc,
        include_str!("kat/Ip_pkc.kat"),
        "OV(256,119,45)-pkc",
    );
}

#[test]
fn uov_ip_pkc_skc() {
    run(
        Params::IP,
        Format::PkcSkc,
        include_str!("kat/Ip_pkc_skc.kat"),
        "OV(256,119,45)-pkc-skc",
    );
}

#[test]
fn uov_is_classic() {
    run(
        Params::IS,
        Format::Classic,
        include_str!("kat/Is.kat"),
        "OV(16,160,64)-classic",
    );
}

#[test]
fn uov_is_pkc() {
    run(
        Params::IS,
        Format::Pkc,
        include_str!("kat/Is_pkc.kat"),
        "OV(16,160,64)-pkc",
    );
}

#[test]
fn uov_is_pkc_skc() {
    run(
        Params::IS,
        Format::PkcSkc,
        include_str!("kat/Is_pkc_skc.kat"),
        "OV(16,160,64)-pkc-skc",
    );
}

#[test]
fn uov_iii_classic() {
    run(
        Params::III,
        Format::Classic,
        include_str!("kat/III.kat"),
        "OV(256,193,72)-classic",
    );
}

#[test]
fn uov_iii_pkc() {
    run(
        Params::III,
        Format::Pkc,
        include_str!("kat/III_pkc.kat"),
        "OV(256,193,72)-pkc",
    );
}

#[test]
fn uov_iii_pkc_skc() {
    run(
        Params::III,
        Format::PkcSkc,
        include_str!("kat/III_pkc_skc.kat"),
        "OV(256,193,72)-pkc-skc",
    );
}

#[test]
fn uov_v_classic() {
    run(
        Params::V,
        Format::Classic,
        include_str!("kat/V.kat"),
        "OV(256,259,96)-classic",
    );
}

#[test]
fn uov_v_pkc() {
    run(
        Params::V,
        Format::Pkc,
        include_str!("kat/V_pkc.kat"),
        "OV(256,259,96)-pkc",
    );
}

#[test]
fn uov_v_pkc_skc() {
    run(
        Params::V,
        Format::PkcSkc,
        include_str!("kat/V_pkc_skc.kat"),
        "OV(256,259,96)-pkc-skc",
    );
}

/// The probes of the repository's `tools/sites`, linked into this test's program when it is built
/// with `--cfg quadric_uov_probes`, for side-channel-toolkit's `ct-asmcheck` on riscv64.
#[cfg(quadric_uov_probes)]
#[test]
fn probes_are_linked() {
    core::hint::black_box(quadric_uov::probes::keep());
}
