//! The program that `tools/doit/doit.py` disassembles: every operation of the crate on secrets, for
//! every parameter set, each called through a function of its own that is never inlined (`doit_*`),
//! so that the code of the crate that LLVM inlines into a caller lands there, where the audit reads
//! it too. It computes nothing worth reading: the audit only needs its instructions.

use std::hint::black_box;

use quadric_uov::{
    CompressedPublicKey, CompressedSecretKey, Error, KeyPair, Params, PublicKey, SALT_BYTES,
    SK_SEED_BYTES, SecretKey, Signature,
    field::{self, MulTable},
    field16, keygen_from_seed,
};
use zeroize::Zeroizing;

#[inline(never)]
fn doit_keygen(p: &Params, seed: &[u8; SK_SEED_BYTES]) -> KeyPair {
    keygen_from_seed(p, seed)
}

#[inline(never)]
fn doit_expand_sk(p: &Params, seed: &[u8; SK_SEED_BYTES]) -> SecretKey {
    SecretKey::from_seed(p, seed)
}

#[inline(never)]
fn doit_sign(sk: &SecretKey, msg: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Signature, Error> {
    sk.sign_with_salt(msg, salt)
}

#[inline(never)]
fn doit_compressed(p: &Params, seed: &[u8; SK_SEED_BYTES]) -> CompressedSecretKey {
    CompressedSecretKey::new(p, seed)
}

#[inline(never)]
fn doit_sign_seed(
    csk: &CompressedSecretKey,
    msg: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<Signature, Error> {
    csk.sign_with_salt(msg, salt)
}

#[inline(never)]
fn doit_csk_expand(csk: &CompressedSecretKey) -> SecretKey {
    csk.expand()
}

#[inline(never)]
fn doit_csk_bytes(csk: &CompressedSecretKey) -> Zeroizing<Vec<u8>> {
    csk.to_bytes()
}

#[inline(never)]
fn doit_csk_from_bytes(p: &Params, bytes: &[u8]) -> Result<CompressedSecretKey, Error> {
    CompressedSecretKey::from_bytes(p, bytes)
}

#[inline(never)]
fn doit_csk_public_key(csk: &CompressedSecretKey) -> CompressedPublicKey {
    csk.public_key()
}

#[inline(never)]
fn doit_sk_bytes(sk: &SecretKey) -> Zeroizing<Vec<u8>> {
    sk.to_bytes()
}

#[inline(never)]
fn doit_sk_from_bytes(p: &Params, bytes: &[u8]) -> Result<SecretKey, Error> {
    SecretKey::from_bytes(p, bytes)
}

#[inline(never)]
fn doit_sk_eq(a: &SecretKey, b: &SecretKey) -> bool {
    a == b
}

#[inline(never)]
fn doit_csk_eq(a: &CompressedSecretKey, b: &CompressedSecretKey) -> bool {
    a == b
}

#[inline(never)]
fn doit_sk_clone(sk: &SecretKey) -> SecretKey {
    sk.clone()
}

#[inline(never)]
fn doit_csk_clone(csk: &CompressedSecretKey) -> CompressedSecretKey {
    csk.clone()
}

#[inline(never)]
fn doit_pair_clone(pair: &KeyPair) -> KeyPair {
    pair.clone()
}

#[inline(never)]
fn doit_sk_consistent(sk: &SecretKey) -> bool {
    sk.is_consistent()
}

#[inline(never)]
fn doit_sk_public_key(sk: &SecretKey) -> CompressedPublicKey {
    sk.public_key()
}

#[inline(never)]
fn doit_sk_compressed(sk: &SecretKey) -> CompressedSecretKey {
    sk.compressed()
}

#[inline(never)]
fn doit_eval(pk: &PublicKey, x: &[u8]) -> Vec<u8> {
    pk.eval(x)
}

#[inline(never)]
fn doit_verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    pk.verify(msg, sig)
}

#[inline(never)]
fn doit_verify_compressed(pk: &CompressedPublicKey, msg: &[u8], sig: &Signature) -> bool {
    pk.verify(msg, sig)
}

#[inline(never)]
fn doit_signature_new(p: &Params, s: Vec<u8>, salt: [u8; SALT_BYTES]) -> Result<Signature, Error> {
    Signature::new(p, s, salt)
}

#[inline(never)]
fn doit_signature_bytes(sig: &Signature) -> Vec<u8> {
    sig.to_bytes()
}

#[inline(never)]
fn doit_signature_from_bytes(p: &Params, bytes: &[u8]) -> Result<Signature, Error> {
    Signature::from_bytes(p, bytes)
}

#[inline(never)]
fn doit_field(acc: &mut [u8], x: &mut [u8], c: u8) -> u8 {
    field::madd(acc, x, c);
    field::madd_table(acc, x, &MulTable::new(c));
    field::portable::madd_table(acc, x, &MulTable::new(c));
    field::add(acc, x);
    field::scale(x, c);
    field::mul(c, acc[0]) ^ field::inv(c) ^ field::xtime(c) ^ MulTable::new(c).scalar()
}

#[inline(never)]
fn doit_field16(a: u8, b: u8) -> u8 {
    field16::mul(a, b) ^ field16::inv(a) ^ field16::xtime(b)
}

fn main() {
    let msg = black_box([0x42u8; 32]);
    let salt = black_box([1u8; SALT_BYTES]);
    let mut out = 0u64;
    for p in Params::ALL {
        let seed = black_box([7u8; SK_SEED_BYTES]);
        let pair = doit_keygen(p, &seed);
        let sk = doit_expand_sk(p, &seed);
        let csk = doit_compressed(p, &seed);
        let sig = doit_sign(&sk, &msg, &salt).expect("sign");
        let sig2 = doit_sign_seed(&csk, &msg, &salt).expect("sign");
        let expanded = doit_csk_expand(&csk);
        let sk_bytes = doit_sk_bytes(&sk);
        let sk2 = doit_sk_from_bytes(p, &sk_bytes).expect("decode");
        let csk_bytes = doit_csk_bytes(&csk);
        let csk2 = doit_csk_from_bytes(p, &csk_bytes).expect("decode");
        let pk = pair.public.expand();
        let x = black_box(sig.s().to_vec());
        let sig3 = doit_signature_new(p, x.clone(), salt).expect("signature");
        let sig_bytes = doit_signature_bytes(&sig3);
        let sig4 = doit_signature_from_bytes(p, &sig_bytes).expect("decode");
        out += doit_eval(&pk, &x).len() as u64;
        out += u64::from(doit_verify(&pk, &msg, &sig4));
        out += u64::from(doit_verify_compressed(&pair.public, &msg, &sig2));
        out += u64::from(doit_sk_eq(&sk, &sk2) && doit_sk_eq(&expanded, &pair.secret));
        out += u64::from(doit_csk_eq(&csk, &csk2));
        let (sk3, csk3, pair2) = (
            doit_sk_clone(&sk),
            doit_csk_clone(&csk),
            doit_pair_clone(&pair),
        );
        out += u64::from(doit_sk_eq(&sk3, &pair2.secret) && doit_csk_eq(&csk3, &csk));
        out += u64::from(doit_sk_consistent(&sk2));
        out += doit_sk_public_key(&sk).to_bytes().len() as u64;
        out += doit_csk_public_key(&csk2).to_bytes().len() as u64;
        out += doit_sk_compressed(&sk).to_bytes().len() as u64;
    }
    let mut acc = black_box(vec![3u8; 300]);
    let mut x = black_box(vec![5u8; 300]);
    out += u64::from(doit_field(&mut acc, &mut x, black_box(9)));
    out += u64::from(doit_field16(black_box(3), black_box(5)));
    println!("{out}");
}
