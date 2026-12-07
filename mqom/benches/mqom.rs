//! Criterion benchmarks of MQOM for every instance:
//!
//! ```text
//! cargo bench -p quadric-mqom --bench mqom
//! cargo bench -p quadric-mqom --bench mqom -- L1-gf16-fast   # some instances (a regex)
//! ```
//!
//! | id | what it measures | NIST API of the package |
//! |---|---|---|
//! | `keygen` | x, `mseed_eq`, the expansion of the equations and ŷ | `crypto_sign_keypair` |
//! | `sign` | a signature on 32 bytes | `crypto_sign_signature` |
//! | `verify` | its verification | `crypto_sign_verify` |
//!
//! Seeded inputs (`StdRng::seed_from_u64(0x6d71_6f6d)`), so every run measures the same keys.

use std::hint::black_box;

use criterion::Criterion;
use quadric_mqom::{Params, keygen};
use rand::{SeedableRng, rngs::StdRng};

fn bench(c: &mut Criterion, params: Params) {
    let mut rng = StdRng::seed_from_u64(0x6d71_6f6d);
    let pair = keygen(&params, &mut rng);
    let msg = [0x42u8; 32];
    let sig = pair.secret.sign(&msg, &mut rng).expect("sign");

    let mut group = c.benchmark_group(params.name());
    group.sample_size(10);
    group.bench_function("keygen", |b| b.iter(|| keygen(&params, &mut rng)));
    group.bench_function("sign", |b| {
        b.iter(|| pair.secret.sign(black_box(&msg), &mut rng))
    });
    group.bench_function("verify", |b| {
        b.iter(|| pair.public.verify(black_box(&msg), black_box(&sig)))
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
