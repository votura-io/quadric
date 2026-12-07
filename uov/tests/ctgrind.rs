//! The constant-time check of UOV under Valgrind's Memcheck, on the binary as built (the method
//! of ctgrind and TIMECOP, with side-channel-toolkit's hooks). Every byte that the random number
//! generator returns is secret ([`SecretRng`]), and so is everything derived from it, the seeds,
//! keys, salts and signatures. Memcheck then reports each branch and each memory address that
//! depends on a secret, but for what the code reveals on purpose and marks public itself: the
//! public key, which is derived from the secret seed, and whether a linear system of signing is
//! singular. On Linux, x86-64 or AArch64:
//!
//! ```text
//! cargo test --release -p quadric-uov --features constant-time,ctgrind --test ctgrind --no-run
//! CTGRIND_REQUIRED=1 valgrind --error-exitcode=1 --track-origins=yes <the binary that cargo names>
//! ```
//!
//! For each parameter set it runs key generation from a secret seed, signing with the secret key,
//! signing from the secret seed (`CompressedSecretKey`, `S` implicit), the public map at a secret
//! point and the verification of a secret signature with both forms of the public key (as a holder
//! who keeps the signature secret computes them), the expansion of a secret seed, and the
//! comparison of two secret keys. `CTGRIND_PARAMS` names the sets (comma-separated: Ip, III, V, all three by
//! default). Without the feature `ctgrind`, or outside Valgrind, it runs the same operations and
//! checks nothing, and fails if `CTGRIND_REQUIRED=1`.

use quadric_uov::{
    CompressedPublicKey, CompressedSecretKey, Params, SALT_BYTES, SK_SEED_BYTES, SecretKey,
    keygen_from_seed,
};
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
    // The products that the crate picks (`gf256::Backend::detect`), so that the log names the path
    // that was checked: detected at run time with the feature `std`, otherwise as the target is
    // compiled.
    #[cfg(target_arch = "x86_64")]
    {
        let std = cfg!(feature = "std");
        let avx2 = if std {
            std::arch::is_x86_feature_detected!("avx2")
        } else {
            cfg!(target_feature = "avx2")
        };
        let ssse3 = if std {
            std::arch::is_x86_feature_detected!("ssse3")
        } else {
            cfg!(target_feature = "ssse3")
        };
        let path = if cfg!(quadric_uov_backend = "portable") {
            "portable products, forced by the cfg"
        } else if avx2 && !cfg!(quadric_uov_backend = "ssse3") {
            "AVX2 products"
        } else if ssse3 {
            "SSSE3 products"
        } else {
            "portable products"
        };
        eprintln!("ctgrind: x86-64 with AVX2 {avx2}, SSSE3 {ssse3}: the {path}");
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    eprintln!(
        "ctgrind: AArch64: the {}",
        if cfg!(quadric_uov_backend = "portable") {
            "portable products, forced by the cfg"
        } else {
            "NEON products"
        },
    );
    let mut rng = SecretRng(StdRng::seed_from_u64(0x6374_7667));
    let names = std::env::var("CTGRIND_PARAMS").unwrap_or_else(|_| "Ip,III,V".into());
    for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let params = match name {
            "Ip" => Params::IP,
            "III" => Params::III,
            "V" => Params::V,
            other => panic!("unknown parameter set {other:?}: Ip, III or V"),
        };
        check(&params, &mut rng);
    }
    eprintln!("ctgrind: done");
}

/// The operations on secrets of one parameter set.
fn check(params: &Params, rng: &mut SecretRng) {
    let name = params.name();
    let mut seed = [0u8; SK_SEED_BYTES];
    rng.fill_bytes(&mut seed);
    let pair = step(&format!("{name}: key generation"), || {
        keygen_from_seed(params, &seed)
    });
    let mut salt = [0u8; SALT_BYTES];
    rng.fill_bytes(&mut salt);
    let signature = step(&format!("{name}: signing"), || {
        pair.secret
            .sign_with_salt(b"message", &salt)
            .expect("signature")
    });
    let from_seed = step(&format!("{name}: signing from the seed"), || {
        CompressedSecretKey::new(params, &seed)
            .sign_with_salt(b"message", &salt)
            .expect("signature")
    });
    // compared in the open: the comparison is the test's, not the signer's
    let (mut a, mut b) = (from_seed.to_bytes(), signature.to_bytes());
    public(&mut a[..]);
    public(&mut b[..]);
    assert_eq!(a, b, "signing from the seed gives the same signature");
    let mut pk_bytes = pair.public.to_bytes();
    public(&mut pk_bytes[..]);
    let cpk = CompressedPublicKey::from_bytes(params, &pk_bytes).expect("public key");
    let pk = cpk.expand();
    let image = step(&format!("{name}: the public map at a secret point"), || {
        pk.eval(signature.s())
    });
    assert_eq!(image.len(), params.m());
    let valid = step(
        &format!("{name}: the verification of a secret signature"),
        || pk.verify(b"message", &signature),
    );
    assert!(declassify(valid), "the signature verifies");
    let valid = step(
        &format!("{name}: the verification of a secret signature with the compressed key"),
        || cpk.verify(b"message", &signature),
    );
    assert!(
        declassify(valid),
        "the signature verifies with the compressed key"
    );
    let key = step(&format!("{name}: the expansion of a secret seed"), || {
        SecretKey::from_seed(params, &seed)
    });
    let same = step(
        &format!("{name}: the comparison of two secret keys"),
        || key == pair.secret,
    );
    assert!(declassify(same), "the expansion of the seed is the key");
}
