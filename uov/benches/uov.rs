//! Criterion benchmarks of UOV for every parameter set, to compare with the reference code
//! (`tools/bench/bench_ref.sh`):
//!
//! ```text
//! cargo bench -p quadric-uov --bench uov
//! cargo bench -p quadric-uov --bench uov -- uov-Ip     # one set (a regex)
//! cargo bench -p quadric-uov --bench uov -- gf256      # the vector product of the field, three ways
//! cargo bench -p quadric-uov --bench uov -- dit        # side-channel-toolkit's guard of Arm's DIT
//! ```
//!
//! | id | what it measures | NIST API of the reference |
//! |---|---|---|
//! | `keygen` | the seed, `O`, `P1`, `P2`, `S` and `P3` | `crypto_sign_keypair` (every format) |
//! | `expand_pk` | the expanded key, `P1 ‖ P2` from the public seed | none (a verifier of many signatures) |
//! | `expand_sk` | the expanded secret key of a seed | part of the pkc-skc signature |
//! | `sign` | a signature on 32 bytes with an expanded key | `crypto_sign_signature` (classic, pkc) |
//! | `sign_seed` | a signature from the seed, `S` implicit | `crypto_sign_signature` (pkc-skc) |
//! | `verify` | with an expanded key | `crypto_sign_verify` (classic) |
//! | `verify_compressed` | with the compressed key, its rows expanded one at a time | `crypto_sign_verify` (pkc, pkc-skc) |
//!
//! Seeded inputs (`StdRng::seed_from_u64(0x756f_7600)`), so every run measures the same keys.

use std::hint::black_box;

use criterion::Criterion;
use quadric_uov::{
    CompressedSecretKey, Params, SALT_BYTES, SecretKey,
    field::{MulTable, madd_table, portable},
    keygen,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use side_channel_toolkit::dit::{DitGuard, with_dit};

fn bench(c: &mut Criterion, params: Params) {
    let mut rng = StdRng::seed_from_u64(0x756f_7600);
    let pair = keygen(&params, &mut rng);
    let expanded = pair.public.expand();
    let msg = [0x42u8; 32];
    let sig = pair.secret.sign(&msg, &mut rng).expect("sign");
    let seed = *pair.secret.seed();

    let mut group = c.benchmark_group(params.name());
    group.sample_size(if params == Params::IP { 50 } else { 20 });
    group.bench_function("keygen", |b| b.iter(|| keygen(&params, &mut rng)));
    group.bench_function("expand_pk", |b| b.iter(|| black_box(&pair.public).expand()));
    group.bench_function("expand_sk", |b| {
        b.iter(|| SecretKey::from_seed(&params, black_box(&seed)))
    });
    group.bench_function("sign", |b| {
        b.iter(|| {
            let salt: [u8; SALT_BYTES] = rng.random();
            pair.secret.sign_with_salt(black_box(&msg), &salt)
        })
    });
    let compressed = CompressedSecretKey::new(&params, &seed);
    group.bench_function("sign_seed", |b| {
        b.iter(|| {
            let salt: [u8; SALT_BYTES] = rng.random();
            compressed.sign_with_salt(black_box(&msg), &salt)
        })
    });
    group.bench_function("verify", |b| {
        b.iter(|| assert!(expanded.verify(black_box(&msg), black_box(&sig))))
    });
    group.bench_function("verify_compressed", |b| {
        b.iter(|| assert!(pair.public.verify(black_box(&msg), black_box(&sig))))
    });
    group.finish();
}

/// `acc += c · x` on 45 bytes (`m` of uov-Ip): the dispatched path (NEON `TBL` on AArch64), the
/// portable path without tables, and lookups in the in-memory table, which the portable path
/// used before, for comparison.
fn field(c: &mut Criterion) {
    let mut rng = StdRng::seed_from_u64(0x6766_0045);
    let x: [u8; 45] = core::array::from_fn(|_| rng.random());
    let table = MulTable::new(rng.random());
    let mut acc = [0u8; 45];
    let mut group = c.benchmark_group("gf256");
    group.bench_function("madd/45", |b| {
        b.iter(|| madd_table(&mut acc, black_box(&x), black_box(&table)))
    });
    group.bench_function("madd/45/portable", |b| {
        b.iter(|| portable::madd_table(&mut acc, black_box(&x), black_box(&table)))
    });
    group.bench_function("madd/45/table-in-memory", |b| {
        b.iter(|| {
            for (a, &t) in acc.iter_mut().zip(black_box(&x)) {
                *a ^= black_box(&table).mul(t);
            }
        })
    });
    group.finish();
}

/// What a guard costs: set DIT, the speculation barrier, and the restore (nothing where the
/// processor has no DIT), alone and nested in an outer guard.
fn dit(c: &mut Criterion) {
    let mut group = c.benchmark_group("dit");
    group.bench_function("guard", |b| b.iter(|| drop(black_box(DitGuard::new()))));
    group.bench_function("guard/nested", |b| {
        let _outer = DitGuard::new();
        b.iter(|| drop(black_box(DitGuard::new())))
    });
    group.bench_function("with_dit/empty", |b| b.iter(|| with_dit(|| black_box(1u8))));
    group.finish();
}

fn main() {
    let mut c = Criterion::default().configure_from_args();
    dit(&mut c);
    field(&mut c);
    for &params in Params::ALL {
        bench(&mut c, params);
    }
    c.final_summary();
}
