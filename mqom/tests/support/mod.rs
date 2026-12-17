//! What the integration tests share: the NIST AES-256 CTR DRBG of the KAT generators and the
//! parser of the files of `tests/kat/`. It names what it takes of `alloc`, as the program of
//! `tools/qemu`, which includes it without the standard library, needs.

#![allow(dead_code)] // each test file uses part of it

extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use aes::{
    Aes256,
    cipher::{Array, BlockCipherEncrypt, KeyInit},
};
use rand_core::{Infallible, TryCryptoRng, TryRng};

/// The DRBG of `nistkat/rng.c` (`randombytes_init`, `randombytes`): AES-256 in counter mode with
/// an update after every request. One `fill_bytes` call is one `randombytes` call: the bytes of
/// a request that does not end on a block boundary are discarded, so two requests of 16 bytes
/// differ from one of 32.
pub struct NistDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistDrbg {
    /// `randombytes_init(entropy, NULL, 256)`.
    pub fn new(entropy: &[u8; 48]) -> Self {
        let mut drbg = Self {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(Some(entropy));
        drbg
    }

    fn increment_v(&mut self) {
        for byte in self.v.iter_mut().rev() {
            if *byte == 0xff {
                *byte = 0;
            } else {
                *byte += 1;
                break;
            }
        }
    }

    fn block(&self) -> [u8; 16] {
        let cipher = Aes256::new(&Array::from(self.key));
        let mut block = Array::from(self.v);
        cipher.encrypt_block(&mut block);
        block.into()
    }

    /// `AES256_CTR_DRBG_Update`.
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for i in 0..3 {
            self.increment_v();
            temp[16 * i..16 * (i + 1)].copy_from_slice(&self.block());
        }
        if let Some(data) = provided {
            for (t, d) in temp.iter_mut().zip(data) {
                *t ^= d;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    /// `randombytes(out, out.len())`.
    pub fn randombytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            self.increment_v();
            let block = self.block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
    }
}

impl TryRng for NistDrbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.randombytes(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.randombytes(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        self.randombytes(dest);
        Ok(())
    }
}

impl TryCryptoRng for NistDrbg {}

/// The seeds and messages of the 100 vectors of a NIST KAT file, as `PQCgenKAT_sign.c` draws
/// them from the master DRBG (entropy `0, 1, …, 47`): the seed of vector `i`, then its message
/// of `33 (i + 1)` bytes.
pub fn kat_seeds_and_messages() -> Vec<([u8; 48], Vec<u8>)> {
    let entropy: [u8; 48] = core::array::from_fn(|i| i as u8);
    let mut master = NistDrbg::new(&entropy);
    (0..100)
        .map(|i| {
            let mut seed = [0u8; 48];
            master.randombytes(&mut seed);
            let mut msg = vec![0u8; 33 * (i + 1)];
            master.randombytes(&mut msg);
            (seed, msg)
        })
        .collect()
}

/// One vector of a compact KAT file (`tools/kat/compact.py`).
#[derive(Clone, Debug, Default)]
pub struct KatVector {
    pub count: usize,
    pub seed: Vec<u8>,
    pub mlen: usize,
    pub msg_sha256: Vec<u8>,
    pub pk_sha256: Vec<u8>,
    pub sk_sha256: Vec<u8>,
    pub sig_sha256: Vec<u8>,
}

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

/// Parses a compact KAT file: its header line (the algorithm name of the reference) and its
/// vectors.
pub fn parse_kat(text: &str) -> (String, Vec<KatVector>) {
    let mut header = String::new();
    let mut vectors = Vec::new();
    let mut current: Option<KatVector> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("# ") {
            header = name.to_string();
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once(" = ").expect("key = value");
        if key == "count" {
            if let Some(v) = current.take() {
                vectors.push(v);
            }
            current = Some(KatVector {
                count: value.parse().expect("count"),
                ..KatVector::default()
            });
            continue;
        }
        let v = current.as_mut().expect("count first");
        match key {
            "seed" => v.seed = hex(value),
            "mlen" => v.mlen = value.parse().expect("mlen"),
            "msg_sha256" => v.msg_sha256 = hex(value),
            "pk_sha256" => v.pk_sha256 = hex(value),
            "sk_sha256" => v.sk_sha256 = hex(value),
            "sig_sha256" => v.sig_sha256 = hex(value),
            other => panic!("unknown key {other}"),
        }
    }
    vectors.extend(current);
    (header, vectors)
}
