//! Known-answer tests against the MQOM round-3 submission package (work in progress).

mod support;

use quadric_mqom::{Params, Signature, keygen};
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

fn run(params: Params, file: &str) {
    let (name, vectors) = parse_kat(file);
    assert_eq!(name, params.name());
    assert_eq!(vectors.len(), 100);
    let drawn = kat_seeds_and_messages();
    for (vector, (seed, msg)) in vectors.iter().zip(&drawn).take(count()) {
        let count = vector.count;
        assert_eq!(vector.seed, seed, "seed of vector {count}");
        assert_eq!(
            Sha256::digest(msg).as_slice(),
            vector.msg_sha256,
            "message {count}"
        );
        let mut rng = NistDrbg::new(seed);
        let pair = keygen(&params, &mut rng);
        assert_eq!(
            Sha256::digest(pair.public.to_bytes()).as_slice(),
            vector.pk_sha256,
            "pk of {count}"
        );
        assert_eq!(
            Sha256::digest(&pair.secret.to_bytes()[..]).as_slice(),
            vector.sk_sha256,
            "sk of {count}"
        );
        let sig = pair.secret.sign(msg, &mut rng).expect("sign");
        assert_eq!(
            Sha256::digest(sig.to_bytes()).as_slice(),
            vector.sig_sha256,
            "signature of {count}"
        );
        let decoded = Signature::from_bytes(&params, &sig.to_bytes()).expect("signature");
        assert!(pair.public.verify(msg, &decoded), "verify {count}");
    }
}

macro_rules! kat {
    ($($test:ident: $params:ident, $file:literal;)*) => {
        $(
            #[test]
            fn $test() {
                run(Params::$params, include_str!(concat!("kat/", $file, ".kat")));
            }
        )*
    };
}

kat! {
    l1_gf2_shorter_ct: L1_GF2_SHORTER_CT, "cat1_gf2_shorter_ct";
    l1_gf2_shorter_ot: L1_GF2_SHORTER_OT, "cat1_gf2_shorter_ot";
    l1_gf16_short_ct: L1_GF16_SHORT_CT, "cat1_gf16_short_ct";
    l1_gf16_short_ot: L1_GF16_SHORT_OT, "cat1_gf16_short_ot";
    l1_gf16_fast_ct: L1_GF16_FAST_CT, "cat1_gf16_fast_ct";
    l1_gf16_fast_ot: L1_GF16_FAST_OT, "cat1_gf16_fast_ot";
    l3_gf2_shorter_ct: L3_GF2_SHORTER_CT, "cat3_gf2_shorter_ct";
    l3_gf2_shorter_ot: L3_GF2_SHORTER_OT, "cat3_gf2_shorter_ot";
    l3_gf16_short_ct: L3_GF16_SHORT_CT, "cat3_gf16_short_ct";
    l3_gf16_short_ot: L3_GF16_SHORT_OT, "cat3_gf16_short_ot";
    l3_gf16_fast_ct: L3_GF16_FAST_CT, "cat3_gf16_fast_ct";
    l3_gf16_fast_ot: L3_GF16_FAST_OT, "cat3_gf16_fast_ot";
    l5_gf2_shorter_ct: L5_GF2_SHORTER_CT, "cat5_gf2_shorter_ct";
    l5_gf2_shorter_ot: L5_GF2_SHORTER_OT, "cat5_gf2_shorter_ot";
    l5_gf16_short_ct: L5_GF16_SHORT_CT, "cat5_gf16_short_ct";
    l5_gf16_short_ot: L5_GF16_SHORT_OT, "cat5_gf16_short_ot";
    l5_gf16_fast_ct: L5_GF16_FAST_CT, "cat5_gf16_fast_ct";
    l5_gf16_fast_ot: L5_GF16_FAST_OT, "cat5_gf16_fast_ot";
}

/// The probes of the repository's `tools/sites`, linked into this test's program on riscv64 with
/// `--cfg quadric_mqom_probes`.
#[cfg(quadric_mqom_probes)]
#[test]
fn probes_are_linked() {
    core::hint::black_box(quadric_mqom::probes::keep());
}
