//! Every operation of quadric-mayo that takes or makes secrets, for the four parameter sets, so
//! that one release binary holds the code that `doit.py` reads, and the callers that code inlines
//! into: key generation from a seed and from a generator, the encodings, comparisons, clones and
//! explicit wipes of both forms of the secret key, its expansion, signing with each form from the
//! signer's randomness and from a generator, and verification. The inputs pass through
//! `black_box` so that nothing folds away. A library, so that the AArch64 audit can compile it to
//! assembly without a linker for that target, and a program (`main.rs`) that runs it, which the
//! x86 audit builds and reads.

use std::convert::Infallible;
use std::hint::black_box;

use quadric_mayo::{
    ExpandedSecretKey, Params, PublicKey, SecretKey, Signature, keygen, keygen_from_seed,
};
use zeroize::Zeroize;

/// A generator that fills with one byte: the data flow of a real one, without its code.
struct Fill(u8);

impl rand_core::TryRng for Fill {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from(black_box(self.0)) * 0x0101_0101)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from(black_box(self.0)) * 0x0101_0101_0101_0101)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.fill(black_box(self.0));
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Fill {}

/// Every operation, for each parameter set, with inputs of the byte `tag`. Never inlined, so that
/// the program's `main`, which the audit counts as public, holds none of it, with LTO too.
#[inline(never)]
pub fn run(tag: u8) -> usize {
    let tag = black_box(tag);
    let msg = [tag; 32];
    let mut rng = Fill(tag);
    let mut total = 0usize;
    for p in Params::ALL {
        let seed = vec![tag; p.sk_seed_bytes()];
        let pair = keygen_from_seed(p, &seed).expect("a seed of the right length");
        let drawn = keygen(p, &mut rng);
        total += usize::from(black_box(&drawn.secret) == black_box(&pair.secret));
        let sk = SecretKey::from_bytes(p, &pair.secret.to_bytes()).expect("a secret key");
        total += usize::from(black_box(&sk) == black_box(&pair.secret));
        let mut sk_copy = black_box(sk.clone());
        total += usize::from(black_box(&sk_copy) == black_box(&sk)) + sk_copy.seed().len();
        sk_copy.zeroize();
        let esk = sk.expand();
        let esk2 = ExpandedSecretKey::from_bytes(p, &esk.to_bytes()).expect("an expanded key");
        total += usize::from(black_box(&esk2) == black_box(&esk));
        total += usize::from(esk2.is_consistent()) + esk2.seed().len();
        let mut esk_copy = black_box(esk.clone());
        total += usize::from(black_box(&esk_copy) == black_box(&esk));
        esk_copy.zeroize();
        let r = vec![tag; p.salt_bytes()];
        let sig = sk.sign_with_randomness(&msg, &r).expect("a signature");
        let sig2 = esk.sign_with_randomness(&msg, &r).expect("a signature");
        let sig3 = sk.sign(&msg, &mut rng).expect("a signature");
        let sig4 = esk.sign(&msg, &mut rng).expect("a signature");
        let pk = sk.public_key();
        let epk = pk.expand();
        total += usize::from(pk.verify(&msg, &sig)) + usize::from(epk.verify(&msg, &sig2));
        total += usize::from(pk.verify(&msg, &sig3)) + usize::from(epk.verify(&msg, &sig4));
        total += Signature::from_bytes(p, &sig.to_bytes())
            .expect("a signature")
            .to_bytes()
            .len();
        total += PublicKey::from_bytes(p, &pk.to_bytes())
            .expect("a public key")
            .to_bytes()
            .len();
        let pair_copy = black_box(pair.clone());
        total += format!("{sk:?}{esk:?}{pair_copy:?}").len();
    }
    total
}

/// [`run`] for C callers: the entry point that keeps the operations in the static library that the
/// AArch64 audit compiles with LTO, where everything else that the library holds is internal.
#[unsafe(no_mangle)]
pub extern "C" fn quadric_mayo_doit_run(tag: u8) -> usize {
    run(tag)
}
