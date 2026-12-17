//! Every operation of quadric-mqom on secrets, which mqom/tools/doit compiles (never runs), so
//! that the audit sees their code as a program built with the same flags would: a library, so
//! that the AArch64 audit can compile it as a static library (`cargo rustc --crate-type
//! staticlib`, no linker for that target) whose exported `mqom_doit` runs [`run`], and a program
//! (`main.rs`) that calls [`run`], which the x86 audit builds and reads.
use quadric_mqom::rand_core::{Infallible, TryCryptoRng, TryRng};
use quadric_mqom::{KeyPair, Params, PreSignature, SecretKey, keygen, keygen_from_randomness};
use std::hint::black_box;
use zeroize::Zeroize;

/// A deterministic generator, enough for a program that only gets compiled.
struct Counter(u64);

impl TryRng for Counter {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for b in dest {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for Counter {}

/// Every operation of the crate on secrets, for each parameter set.
pub fn run() {
    let mut rng = Counter(black_box(1));
    let msg = black_box([0x42u8; 32]);
    for p in Params::ALL {
        let pair: KeyPair = keygen(p, &mut rng);
        let sig = pair.secret.sign(&msg, &mut rng).unwrap();
        black_box(sig.to_bytes());
        let pre = pair.secret.pre_sign(&mut rng);
        let bytes = pre.to_bytes();
        let pre = PreSignature::from_bytes(p, &bytes).unwrap();
        black_box(pair.secret.finalize_sign(pre, &msg).unwrap());
        let enc = pair.secret.to_bytes();
        let mut sk = SecretKey::from_bytes(p, &enc).unwrap();
        black_box(sk == pair.secret);
        black_box(sk != black_box(&pair).secret);
        let x = vec![black_box(7u8); p.sk_bytes() - p.pk_bytes()];
        let mseed = vec![black_box(9u8); 2 * p.security_bits() / 8];
        let pair2 = keygen_from_randomness(p, &x, &mseed).unwrap();
        let seed = vec![black_box(3u8); p.security_bits() / 8];
        black_box(
            pair2
                .secret
                .sign_with_randomness(&msg, &seed, &seed)
                .unwrap(),
        );
        black_box(
            pair2
                .secret
                .pre_sign_with_randomness(&seed, &seed, &[5u8; 32])
                .unwrap(),
        );
        black_box(pair2.secret.clone());
        black_box(pair2.clone());
        sk.zeroize();
        black_box(&sk);
    }
}

/// The entry that the static library of the AArch64 audit exports.
#[unsafe(no_mangle)]
pub extern "C" fn mqom_doit() {
    run();
}
