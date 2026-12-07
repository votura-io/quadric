//! Criterion benchmarks of MAYO for every parameter set, to compare with the reference code
//! (`tools/bench/bench_ref.sh`):
//!
//! ```text
//! cargo bench -p quadric-mayo --bench mayo
//! cargo bench -p quadric-mayo --bench mayo -- MAYO_1     # one set (a regex)
//! ```
//!
//! | id | what it measures | function of the reference |
//! |---|---|---|
//! | `keygen` | the compact key pair of a seed | `mayo_keypair` (`crypto_sign_keypair`) |
//! | `expand_sk` | the expanded secret key, `L` included | `mayo_expand_sk` |
//! | `expand_pk` | the expanded public key | `mayo_expand_pk` |
//! | `sign` | a signature on 32 bytes with the compact key, its expansion without `L` included | `mayo_sign_signature` (`crypto_sign_signature`) |
//! | `sign_expanded` | with the expanded key | `mayo_sign_signature_esk` |
//! | `verify` | with the expanded key | `mayo_verify_epk` |
//! | `verify_compact` | expansion and verification | `mayo_verify` (`crypto_sign_verify`) |
//!
//! Seeded inputs (`StdRng::seed_from_u64(0x6d61_796f)`), so every run measures the same keys.

use std::hint::black_box;

use criterion::Criterion;
use quadric_mayo::{Params, keygen, keygen_from_seed};
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn bench(c: &mut Criterion, params: Params) {
    let mut rng = StdRng::seed_from_u64(0x6d61_796f);
    let pair = keygen(&params, &mut rng);
    let esk = pair.secret.expand();
    let epk = pair.public.expand();
    let msg = [0x42u8; 32];
    let sig = pair.secret.sign(&msg, &mut rng).expect("sign");
    let seed = pair.secret.seed().to_vec();
    let mut r = vec![0u8; params.salt_bytes()];

    let mut group = c.benchmark_group(params.name());
    group.sample_size(if params == Params::MAYO_5 { 20 } else { 50 });
    group.bench_function("keygen", |b| {
        b.iter(|| keygen_from_seed(&params, black_box(&seed)))
    });
    group.bench_function("expand_sk", |b| b.iter(|| black_box(&pair.secret).expand()));
    group.bench_function("expand_pk", |b| b.iter(|| black_box(&pair.public).expand()));
    group.bench_function("sign", |b| {
        b.iter(|| {
            rng.fill(&mut r[..]);
            pair.secret.sign_with_randomness(black_box(&msg), &r)
        })
    });
    group.bench_function("sign_expanded", |b| {
        b.iter(|| {
            rng.fill(&mut r[..]);
            esk.sign_with_randomness(black_box(&msg), &r)
        })
    });
    group.bench_function("verify", |b| {
        b.iter(|| assert!(epk.verify(black_box(&msg), black_box(&sig))))
    });
    group.bench_function("verify_compact", |b| {
        b.iter(|| assert!(pair.public.verify(black_box(&msg), black_box(&sig))))
    });
    group.finish();
}

fn main() {
    let mut c = Criterion::default().configure_from_args();
    for &params in Params::ALL {
        bench(&mut c, params);
    }
    c.final_summary();
}
