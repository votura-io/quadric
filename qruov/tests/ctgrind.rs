//! The constant-time check of QR-UOV under Valgrind's Memcheck, on the binary as built (the method
//! of ctgrind and TIMECOP, with side-channel-toolkit's hooks). Every byte that the random number
//! generator returns is secret ([`SecretRng`]): `seed_sk`, `seed_y`, `seed_r` and `seed_sol`, and
//! so is everything derived from them. Memcheck then reports each branch and each memory address
//! that depends on a secret, but for what the code publishes or declassifies itself: the public
//! seed and P3 (the public key), the salt and s (the signature), the rank of the linear system
//! and whether each salt makes it consistent (spec, Appendix A). On Linux, x86-64 or AArch64:
//!
//! ```text
//! cargo test --release -p quadric-qruov --features constant-time,ctgrind --test ctgrind --no-run
//! CTGRIND_REQUIRED=1 valgrind --error-exitcode=1 --track-origins=yes <the binary that cargo names>
//! ```
//!
//! For each instance it runs key generation, signing, the comparison of two secret keys, and
//! the expansion of the secret key (Appendix C), signing with it and the comparison of two such.
//! `CTGRIND_PARAMS` names the instances (comma-separated names, all 30 by default). Without the
//! feature `ctgrind`, or outside Valgrind, it runs the same operations and checks nothing, and
//! fails if `CTGRIND_REQUIRED=1`.

use quadric_qruov::{Backend, Params, SecretKey};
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
    if !checked && std::env::var_os("CTGRIND_REQUIRED").is_some_and(|v| v == "1") {
        eprintln!("ctgrind: CTGRIND_REQUIRED=1, but this run would check nothing");
        std::process::exit(1);
    }
    eprintln!("ctgrind: backend {}", Backend::selected());
    let mut rng = SecretRng(StdRng::seed_from_u64(0x0071_7275_6f76));
    let names = std::env::var("CTGRIND_PARAMS").unwrap_or_default();
    let selected: Vec<Params> = if names.trim().is_empty() {
        Params::ALL.to_vec()
    } else {
        names
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| {
                *Params::ALL
                    .iter()
                    .find(|p| p.name() == n)
                    .unwrap_or_else(|| panic!("unknown instance {n:?}"))
            })
            .collect()
    };
    for params in selected {
        check(&params, &mut rng);
    }
    eprintln!("ctgrind: done");
}

/// The operations on secrets of one instance.
fn check(params: &Params, rng: &mut SecretRng) {
    let name = params.name();
    let pair = step(&format!("{name}: key generation"), || {
        quadric_qruov::keygen(params, rng)
    });
    let msg = b"message";
    let sig = step(&format!("{name}: signing"), || {
        pair.secret.sign(msg, rng).expect("signature")
    });
    // verification is public: the signature is
    let mut bytes = sig.to_bytes();
    public(&mut bytes[..]);
    let sig = quadric_qruov::Signature::from_bytes(params, &bytes).expect("length");
    assert!(pair.public.verify(msg, &sig), "the signature verifies");
    let mut sk = pair.secret.to_bytes();
    let decoded = SecretKey::from_bytes(params, &sk).expect("sk");
    let same = step(
        &format!("{name}: the comparison of two secret keys"),
        || decoded == pair.secret,
    );
    assert!(declassify(same), "the decoding of the key is the key");
    sk.iter_mut().for_each(|b| *b = 0);
    // the expanded secret key (Appendix C): its expansion, signing, the comparison
    let expanded = step(&format!("{name}: the expansion of the secret key"), || {
        pair.secret.expand()
    });
    let sig = step(&format!("{name}: signing with the expanded key"), || {
        expanded.sign(msg, rng).expect("signature")
    });
    let mut bytes = sig.to_bytes();
    public(&mut bytes[..]);
    let sig = quadric_qruov::Signature::from_bytes(params, &bytes).expect("length");
    assert!(pair.public.verify(msg, &sig), "the signature verifies");
    let other = pair.secret.expand();
    let same = step(
        &format!("{name}: the comparison of two expanded secret keys"),
        || other == expanded,
    );
    assert!(declassify(same), "the expansion is deterministic");
}
