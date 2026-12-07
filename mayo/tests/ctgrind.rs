//! The constant-time check of MAYO under Valgrind's Memcheck, on the binary as built (the method
//! of ctgrind and TIMECOP, with side-channel-toolkit's hooks). Every byte that the random number
//! generator returns is secret ([`SecretRng`]), and so is everything derived from it, the seeds,
//! keys and randomizers. Memcheck then reports each branch and each memory address that depends on
//! a secret, but for what the code reveals on purpose and marks public itself: the public key,
//! which is derived from the secret seed, the salt, and whether a linear system of signing has
//! full rank. On Linux, x86-64 or AArch64:
//!
//! ```text
//! cargo test --release -p quadric-mayo --features constant-time,ctgrind --test ctgrind --no-run
//! CTGRIND_REQUIRED=1 valgrind --error-exitcode=1 --track-origins=yes <the binary that cargo names>
//! ```
//!
//! For each parameter set it runs key generation from a secret seed, signing with the compact
//! secret key, the expansion of the secret key, signing with the expanded key, and the comparison
//! of secret keys. The signatures are then published, marked public, and verified: verification
//! takes public inputs only and indexes memory with the signature, as the reference does.
//! `CTGRIND_PARAMS` names the sets (comma-separated: 1, 2, 3, 5, all four by default). It prints
//! the backend ([`Backend::selected`]), and `RUSTFLAGS='--cfg quadric_mayo_backend="portable"'`
//! checks the portable products on a processor that has a vector backend. Without the feature
//! `ctgrind`, or outside Valgrind, it runs the same operations and checks nothing, and fails if
//! `CTGRIND_REQUIRED=1`.

use quadric_mayo::{Backend, Params, PublicKey, SecretKey, Signature, keygen_from_seed};
use rand::{Rng, SeedableRng, TryCryptoRng, TryRng, rngs::StdRng};
use rand_core::Infallible;
use side_channel_toolkit::ctgrind::{declassify, public, running_on_valgrind, secret};

/// A random number generator whose every output is secret.
struct SecretRng(StdRng);

impl TryRng for SecretRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut x = self.0.next_u32();
        secret(&mut x);
        Ok(x)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut x = self.0.next_u64();
        secret(&mut x);
        Ok(x)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill_bytes(dest);
        secret(dest);
        Ok(())
    }
}

impl TryCryptoRng for SecretRng {}

/// Runs `f`, its name printed first, so that Memcheck's reports can be placed.
fn step<T>(name: &str, f: impl FnOnce() -> T) -> T {
    eprintln!("ctgrind: {name}");
    f()
}

fn main() {
    let checked = running_on_valgrind();
    eprintln!(
        "ctgrind: {}",
        if checked {
            "under Valgrind, every secret marked undefined"
        } else {
            "not under Valgrind, or built without the feature `ctgrind`: nothing is checked"
        }
    );
    eprintln!("ctgrind: backend {}", Backend::selected());
    if !checked && std::env::var_os("CTGRIND_REQUIRED").is_some_and(|v| v == "1") {
        eprintln!("ctgrind: CTGRIND_REQUIRED=1, but this run would check nothing");
        std::process::exit(1);
    }
    let mut rng = SecretRng(StdRng::seed_from_u64(0x6374_6d79));
    let names = std::env::var("CTGRIND_PARAMS").unwrap_or_else(|_| "1,2,3,5".into());
    for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let params = match name {
            "1" => Params::MAYO_1,
            "2" => Params::MAYO_2,
            "3" => Params::MAYO_3,
            "5" => Params::MAYO_5,
            other => panic!("unknown parameter set {other:?}: 1, 2, 3 or 5"),
        };
        check(&params, &mut rng);
    }
    eprintln!("ctgrind: done");
}

/// The operations on secrets of one parameter set.
fn check(params: &Params, rng: &mut SecretRng) {
    let name = params.name();
    let mut seed = vec![0u8; params.sk_seed_bytes()];
    rng.fill_bytes(&mut seed);
    let pair = step(&format!("{name}: key generation"), || {
        keygen_from_seed(params, &seed).expect("seed")
    });
    let mut r = vec![0u8; params.salt_bytes()];
    rng.fill_bytes(&mut r);
    let compact = step(&format!("{name}: signing with the compact key"), || {
        pair.secret
            .sign_with_randomness(b"message", &r)
            .expect("signature")
    });
    let esk = step(&format!("{name}: the expansion of the secret key"), || {
        pair.secret.expand()
    });
    let expanded = step(&format!("{name}: signing with the expanded key"), || {
        esk.sign_with_randomness(b"message", &r).expect("signature")
    });
    let same = step(
        &format!("{name}: the comparison of two secret keys"),
        || SecretKey::from_bytes(params, &seed).expect("seed") == pair.secret,
    );
    assert!(declassify(same), "the decoded seed is the key");
    let same = step(
        &format!("{name}: the comparison of two expanded secret keys"),
        || pair.secret.expand() == esk,
    );
    assert!(declassify(same), "the expansions agree");
    // the signatures are published, and verification takes public inputs
    let mut a = compact.to_bytes();
    public(&mut a[..]);
    let mut b = expanded.to_bytes();
    public(&mut b[..]);
    assert_eq!(a, b, "both signers give the same signature");
    let mut pk = pair.public.to_bytes();
    public(&mut pk[..]);
    let pk = PublicKey::from_bytes(params, &pk).expect("public key");
    let sig = Signature::from_bytes(params, &a).expect("signature");
    assert!(pk.verify(b"message", &sig), "the signature verifies");
}
