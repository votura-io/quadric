//! Known-answer tests against the QR-UOV round-3 package: for each of the 100 vectors of an
//! instance, the NIST DRBG of the package's generator is replayed, and the digests of the public
//! key, the secret key and the signature are compared with the package's (`tests/kat/`, written
//! by `tools/kat/gen_kats.sh`). Each signature also verifies. `QUADRIC_KAT_VECTORS` in the
//! environment limits each file to its first vectors, for the emulated targets of `tools/qemu`.

mod support;

use quadric_qruov::{Params, Signature, keygen};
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
            Sha256::digest(&pair.secret.to_bytes()[..]).as_slice(),
            vector.sk_sha256,
            "sk of {count}"
        );
        assert_eq!(
            Sha256::digest(pair.public.to_bytes()).as_slice(),
            vector.pk_sha256,
            "pk of {count}"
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
    qruov1_q127_l3_aes: QRUOV1_Q127_L3_AES, "1q127L3-aes";
    qruov1_q127_l3_shake: QRUOV1_Q127_L3_SHAKE, "1q127L3-shake";
    qruov1_q127_l10_aes: QRUOV1_Q127_L10_AES, "1q127L10-aes";
    qruov1_q127_l10_shake: QRUOV1_Q127_L10_SHAKE, "1q127L10-shake";
    qruov1_q31_l3_aes: QRUOV1_Q31_L3_AES, "1q31L3-aes";
    qruov1_q31_l3_shake: QRUOV1_Q31_L3_SHAKE, "1q31L3-shake";
    qruov1_q31_l10_aes: QRUOV1_Q31_L10_AES, "1q31L10-aes";
    qruov1_q31_l10_shake: QRUOV1_Q31_L10_SHAKE, "1q31L10-shake";
    qruov1_q7_l10_aes: QRUOV1_Q7_L10_AES, "1q7L10-aes";
    qruov1_q7_l10_shake: QRUOV1_Q7_L10_SHAKE, "1q7L10-shake";
    qruov3_q127_l3_aes: QRUOV3_Q127_L3_AES, "3q127L3-aes";
    qruov3_q127_l3_shake: QRUOV3_Q127_L3_SHAKE, "3q127L3-shake";
    qruov3_q127_l10_aes: QRUOV3_Q127_L10_AES, "3q127L10-aes";
    qruov3_q127_l10_shake: QRUOV3_Q127_L10_SHAKE, "3q127L10-shake";
    qruov3_q31_l3_aes: QRUOV3_Q31_L3_AES, "3q31L3-aes";
    qruov3_q31_l3_shake: QRUOV3_Q31_L3_SHAKE, "3q31L3-shake";
    qruov3_q31_l10_aes: QRUOV3_Q31_L10_AES, "3q31L10-aes";
    qruov3_q31_l10_shake: QRUOV3_Q31_L10_SHAKE, "3q31L10-shake";
    qruov3_q7_l10_aes: QRUOV3_Q7_L10_AES, "3q7L10-aes";
    qruov3_q7_l10_shake: QRUOV3_Q7_L10_SHAKE, "3q7L10-shake";
    qruov5_q127_l3_aes: QRUOV5_Q127_L3_AES, "5q127L3-aes";
    qruov5_q127_l3_shake: QRUOV5_Q127_L3_SHAKE, "5q127L3-shake";
    qruov5_q127_l10_aes: QRUOV5_Q127_L10_AES, "5q127L10-aes";
    qruov5_q127_l10_shake: QRUOV5_Q127_L10_SHAKE, "5q127L10-shake";
    qruov5_q31_l3_aes: QRUOV5_Q31_L3_AES, "5q31L3-aes";
    qruov5_q31_l3_shake: QRUOV5_Q31_L3_SHAKE, "5q31L3-shake";
    qruov5_q31_l10_aes: QRUOV5_Q31_L10_AES, "5q31L10-aes";
    qruov5_q31_l10_shake: QRUOV5_Q31_L10_SHAKE, "5q31L10-shake";
    qruov5_q7_l10_aes: QRUOV5_Q7_L10_AES, "5q7L10-aes";
    qruov5_q7_l10_shake: QRUOV5_Q7_L10_SHAKE, "5q7L10-shake";
}

/// The library's probes linked into this test's program, which the repository's `tools/sites`
/// checks on riscv64 (`--cfg quadric_qruov_probes`).
#[cfg(all(
    quadric_qruov_probes,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
#[test]
fn probes_are_linked() {
    core::hint::black_box(quadric_qruov::probes::keep());
}
