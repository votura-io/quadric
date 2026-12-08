//! Criterion benchmarks of QR-UOV for every instance:
//!
//! ```text
//! cargo bench -p quadric-qruov --bench qruov
//! cargo bench -p quadric-qruov --bench qruov -- qruov1q127l3   # some instances (a regex)
//! ```
//!
//! | id | what it measures | NIST API of the package |
//! |---|---|---|
//! | `keygen` | `seed_sk`, S', P1 and P2 of every equation, P3 | `crypto_sign_keypair` |
//! | `sign` | a signature on 32 bytes | `crypto_sign` (without the copy of the message) |
//! | `verify` | its verification | `crypto_sign_open` |
//!
//! Seeded inputs (`StdRng::seed_from_u64(0x0071_7275_6f76)`), so every run measures the same keys.

use std::hint::black_box;

use criterion::Criterion;
use quadric_qruov::{Params, keygen};
use rand::{SeedableRng, rngs::StdRng};

fn bench(c: &mut Criterion, params: Params) {
    let mut rng = StdRng::seed_from_u64(0x0071_7275_6f76);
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
