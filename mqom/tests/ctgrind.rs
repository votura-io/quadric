//! The constant-time check of MQOM under Valgrind's Memcheck, on the binary as built (the method
//! of ctgrind and TIMECOP, with side-channel-toolkit's hooks). Every byte that the random number
//! generator returns is secret ([`SecretRng`]): x, `mseed_eq`, the master seed and the salt, and
//! so is everything derived from them. Memcheck then reports each branch and each memory address
//! that depends on a secret, but for what the code publishes and marks public itself: `mseed_eq`
//! and ŷ (the public key), the salt, the commitments `com1`, `com2`, the auxiliary values ∆x, α1
//! and `sig_id` (the signature), and a masked pre-signature. On Linux, x86-64 or AArch64:
//!
//! ```text
//! cargo test --release -p quadric-mqom --features constant-time,ctgrind --test ctgrind --no-run
//! CTGRIND_REQUIRED=1 valgrind --error-exitcode=1 --track-origins=yes <the binary that cargo names>
//! ```
//!
//! For each instance it runs key generation, signing, a pre-signature and the signature from it,
//! and the comparison of two secret keys, on the block cipher of the processor (the AES
//! instructions, or the bitsliced code, which `--cfg quadric_mqom_backend="portable"` forces).
//! `CTGRIND_PARAMS` names the instances (comma-separated labels, all 18 by default). Without the
//! feature `ctgrind`, or outside Valgrind, it runs the same operations and checks nothing, and
//! fails if `CTGRIND_REQUIRED=1`.
//!
//! Without `constant-time` (`--features ctgrind`) on x86-64 and x86, the comparison of secret keys
//! is `xor::equal`, which no build with the feature runs: one instance checks it there
//! (`CTGRIND_PARAMS=MQOM3-L1-gf16-fast-ct`, the comparison being one function for all), and
//! Memcheck must report nothing. Elsewhere that comparison is `==` without the feature, with an
//! early exit.

use quadric_mqom::{Params, SecretKey};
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
    // the block cipher that the crate picks (`rijndael::Backend::detect`), so that the log names
    // the path that was checked
    let hardware = if cfg!(quadric_mqom_backend = "portable") {
        false
    } else {
        #[cfg(target_arch = "aarch64")]
        let aes = std::arch::is_aarch64_feature_detected!("aes");
        #[cfg(target_arch = "x86_64")]
        let aes = std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("ssse3");
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        let aes = false;
        aes && cfg!(feature = "std")
    };
    eprintln!(
        "ctgrind: block cipher: {}",
        if hardware {
            "the AES instructions"
        } else {
            "bitsliced"
        }
    );
    // on x86-64, the vector paths that the crate picks as well (the processor as Valgrind shows it)
    #[cfg(target_arch = "x86_64")]
    {
        let vector = !cfg!(quadric_mqom_backend = "portable") && cfg!(feature = "std");
        let avx2 = vector && std::arch::is_x86_feature_detected!("avx2");
        let vaes = hardware && avx2 && std::arch::is_x86_feature_detected!("vaes");
        eprintln!(
            "ctgrind: AVX2 products and four-way Keccak: {}, VAES: {}",
            if avx2 { "yes" } else { "no" },
            if vaes { "yes" } else { "no" }
        );
    }
    let mut rng = SecretRng(StdRng::seed_from_u64(0x6d71_6f6d));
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
        quadric_mqom::keygen(params, rng)
    });
    let msg = b"message";
    let sig = step(&format!("{name}: signing"), || {
        pair.secret.sign(msg, rng).expect("signature")
    });
    // verification is public: the signature is
    let mut bytes = sig.to_bytes();
    public(&mut bytes[..]);
    let sig = quadric_mqom::Signature::from_bytes(params, &bytes).expect("length");
    assert!(pair.public.verify(msg, &sig), "the signature verifies");
    // a pre-signature (masked, so public), then the signature from it
    let presig = step(&format!("{name}: pre-signature"), || {
        pair.secret.pre_sign(rng)
    });
    let sig = step(&format!("{name}: signature from the pre-signature"), || {
        pair.secret.finalize_sign(presig, msg).expect("signature")
    });
    let mut bytes = sig.to_bytes();
    public(&mut bytes[..]);
    let sig = quadric_mqom::Signature::from_bytes(params, &bytes).expect("length");
    assert!(
        pair.public.verify(msg, &sig),
        "the finalized signature verifies"
    );
    let mut sk = pair.secret.to_bytes();
    let decoded = SecretKey::from_bytes(params, &sk).expect("sk");
    let same = step(
        &format!("{name}: the comparison of two secret keys"),
        || decoded == pair.secret,
    );
    assert!(declassify(same), "the decoding of the key is the key");
    sk.iter_mut().for_each(|b| *b = 0);
}
