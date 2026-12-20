//! The seeds and the GGM trees (spec, sections 2.1.3, 2.5.4, 2.5.5 and 4.2, `mqom/seeds.py`,
//! `mqom/ggm.py`).
//!
//! A tree node is λ bytes. The left child of a node is `SeedDerive(node) = Enc(node) ⊕ ψ(node)`
//! under a key made of the salt and a tweak, and the right child is the left one XOR the parent,
//! so that the XOR of a level is constant: the root's two children differ by δ in the correlated
//! trees. Every key is public (the salt and the indexes), every node secret but the opened ones.

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::params::{Params, Variant};
use crate::rijndael::Cipher;

/// The selectors of `TweakSalt` (`mqom/domains.py`).
pub(crate) mod sel {
    /// Seed commitment, first half.
    pub(crate) const COMMIT_LEFT: usize = 0;
    /// Seed commitment, second half.
    pub(crate) const COMMIT_RIGHT: usize = 1;
    /// Tree node derivation.
    pub(crate) const DERIVE: usize = 2;
    /// Leaf seed expansion.
    pub(crate) const EXPAND: usize = 3;
}

/// `IndexIdentifier(e, j) = e + 64·j` (Algorithm 30).
pub(crate) const fn index_identifier(e: usize, j: usize) -> usize {
    e + 64 * j
}

/// `TweakSalt(salt, sel, v)` (Algorithm 31) in the first λ bytes of `out`: the salt with its last
/// 2 bytes (`ct`) or 3 bytes (`ot`) replaced by `sel + 4·v`, little endian. Public.
pub(crate) fn tweak_salt<'a>(
    params: &Params,
    salt: &[u8],
    sel: usize,
    v: usize,
    out: &'a mut [u8; 32],
) -> &'a [u8] {
    let n_sep = match params.variant() {
        Variant::Ct => 2,
        Variant::Ot { .. } => 3,
    };
    let lambda = salt.len();
    let tweak = (sel + 4 * v) as u32;
    debug_assert!(
        tweak < 1 << (8 * n_sep - 1),
        "the top bit of the tweak is zero"
    );
    out[..lambda - n_sep].copy_from_slice(&salt[..lambda - n_sep]);
    out[lambda - n_sep..lambda].copy_from_slice(&tweak.to_le_bytes()[..n_sep]);
    &out[..lambda]
}

/// The cipher of `TweakSalt(salt, sel, v)`, the key built on the stack (no allocation a key).
pub(crate) fn tweaked_cipher(params: &Params, salt: &[u8], sel: usize, v: usize) -> Cipher {
    let mut key = [0u8; 32];
    Cipher::new(tweak_salt(params, salt, sel, v, &mut key))
}

/// Levels whose ciphers [`for_level_ciphers`] schedules together.
const LEVEL_BATCH: usize = 4;

/// The ciphers of the levels `levels` of the correlated tree of repetition `e`
/// (`TweakSalt(salt, DERIVE, IndexIdentifier(e, j))` for level `j`), scheduled [`LEVEL_BATCH`] at a
/// time ([`Cipher::schedule_many`], the last batch as many as are left) and passed to `f` with
/// their levels, in order. Public keys.
pub(crate) fn for_level_ciphers(
    params: &Params,
    salt: &[u8],
    e: usize,
    levels: core::ops::Range<usize>,
    mut f: impl FnMut(usize, &Cipher),
) {
    let mut j = levels.start;
    while j < levels.end {
        let count = (levels.end - j).min(LEVEL_BATCH);
        match count {
            4 => level_batch::<4>(params, salt, e, j, &mut f),
            3 => level_batch::<3>(params, salt, e, j, &mut f),
            2 => level_batch::<2>(params, salt, e, j, &mut f),
            _ => level_batch::<1>(params, salt, e, j, &mut f),
        }
        j += count;
    }
}

/// The `N` ciphers of the levels `first..first + N` of [`for_level_ciphers`], scheduled together.
fn level_batch<const N: usize>(
    params: &Params,
    salt: &[u8],
    e: usize,
    first: usize,
    f: &mut impl FnMut(usize, &Cipher),
) {
    let lambda = params.lambda();
    let mut keys = [0u8; LEVEL_BATCH * 32];
    for t in 0..N {
        let mut key = [0u8; 32];
        let v = index_identifier(e, first + t);
        keys[t * lambda..(t + 1) * lambda].copy_from_slice(tweak_salt(
            params,
            salt,
            sel::DERIVE,
            v,
            &mut key,
        ));
    }
    let mut ciphers: [Cipher; N] = core::array::from_fn(|_| Cipher::unscheduled(lambda));
    Cipher::schedule_many(ciphers.each_mut(), lambda, &keys[..N * lambda]);
    for (t, cipher) in ciphers.iter().enumerate() {
        f(first + t, cipher);
    }
}

/// XORs `ψ(seed)` into `out` for the orthomorphism `ψ(l ‖ r) = (l ⊕ r) ‖ l` (Equation 9), seed
/// by seed of λ bytes.
fn xor_psi(out: &mut [u8], seeds: &[u8], lambda: usize) {
    match lambda {
        16 => xor_psi_halves::<8>(out, seeds),
        24 => xor_psi_halves::<12>(out, seeds),
        32 => xor_psi_halves::<16>(out, seeds),
        _ => unreachable!("λ of 16, 24 or 32 bytes"),
    }
}

/// [`xor_psi`] with halves of `H` bytes, unrolled. On x86-64 a register a half of 16 bytes
/// (`PXOR` in assembly), other halves by words in general registers (`word`).
fn xor_psi_halves<const H: usize>(out: &mut [u8], seeds: &[u8]) {
    let out = out.as_chunks_mut::<H>().0.as_chunks_mut::<2>().0;
    let seeds = seeds.as_chunks::<H>().0.as_chunks::<2>().0;
    for (o, [l, r]) in out.iter_mut().zip(seeds) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if H == 16 {
            // a register a half (`PXOR` in assembly, `crate::x86::v128`)
            use crate::x86::v128;
            use core::arch::x86_64::{_mm_loadu_si128, _mm_storeu_si128};
            // SAFETY: sixteen bytes each (H), unaligned loads and stores, SSE2 in the target.
            unsafe {
                let l0 = _mm_loadu_si128(l.as_ptr().cast());
                let r0 = _mm_loadu_si128(r.as_ptr().cast());
                let o0 = _mm_loadu_si128(o[0].as_ptr().cast());
                let o1 = _mm_loadu_si128(o[1].as_ptr().cast());
                _mm_storeu_si128(o[0].as_mut_ptr().cast(), v128::xor(o0, v128::xor(l0, r0)));
                _mm_storeu_si128(o[1].as_mut_ptr().cast(), v128::xor(o1, l0));
            }
            continue;
        }
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        ))]
        for w in (0..H).step_by(8) {
            let (l, r) = (word(l, w), word(r, w));
            let (o0, o1) = (word(&o[0], w), word(&o[1], w));
            put(&mut o[0], w, o0 ^ l ^ r);
            put(&mut o[1], w, o1 ^ l);
        }
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        )))]
        for i in 0..H {
            o[0][i] ^= l[i] ^ r[i];
            o[1][i] ^= l[i];
        }
    }
}

/// The word of the half `a` at byte `w`: eight bytes, or the last four of a 12-byte half, in a
/// general register (`crate::barrier::opaque`). Left to it, LLVM vectorizes the XORs of the halves,
/// with `VXORPS` where the target has AVX, `SHUFPS` and `XORPD` for 12-byte halves and
/// `VPSCATTERQQ` with AVX-512, none of them on Intel's list of data-operand-independent-timing
/// instructions.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    target_arch = "x86"
))]
#[inline(always)]
fn word<const H: usize>(a: &[u8; H], w: usize) -> u64 {
    if H - w >= 8 {
        crate::barrier::opaque(u64::from_ne_bytes(a[w..w + 8].try_into().expect("8")))
    } else {
        crate::barrier::opaque(u64::from(u32::from_ne_bytes(
            a[w..w + 4].try_into().expect("4"),
        )))
    }
}

/// Stores the word `v` of the half `a` at byte `w`, as [`word`].
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    target_arch = "x86"
))]
#[inline(always)]
fn put<const H: usize>(a: &mut [u8; H], w: usize, v: u64) {
    if H - w >= 8 {
        a[w..w + 8].copy_from_slice(&v.to_ne_bytes());
    } else {
        a[w..w + 4].copy_from_slice(&(v as u32).to_ne_bytes());
    }
}

/// `ψ(seed)` for every seed of `seeds`, into `out`.
pub(crate) fn psi(seeds: &[u8], out: &mut [u8], lambda: usize) {
    out.fill(0);
    xor_psi(out, seeds, lambda);
}

/// `Enc(seed) ⊕ ψ(seed)` under `cipher` for every seed of `seeds` (`SeedDerive`, Algorithm 32,
/// and each half of `SeedCommit`, Algorithm 33).
pub(crate) fn encrypt_ff(cipher: &Cipher, seeds: &[u8], out: &mut [u8]) {
    cipher.encrypt_blocks_into(seeds, out);
    xor_psi(out, seeds, cipher.lambda());
}

/// The correlated tree of repetition `e` (`CT.SmallGGMTree.Expand`, Algorithm 21) into `tree`:
/// the nodes `1, …, 2N − 1`, λ bytes each, nodes 0 and 1 unused (not written). The leaves are the
/// last N nodes. `scratch` holds at least [`level_scratch`] bytes.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn ct_expand(
    params: &Params,
    salt: &[u8],
    mseed: &[u8],
    e: usize,
    delta: &[u8],
    tree: &mut [u8],
    scratch: &mut [u8],
) {
    let lambda = params.lambda();
    for_level_ciphers(params, salt, e, 0..params.log2_n() as usize, |j, cipher| {
        if j == 0 {
            encrypt_ff(cipher, mseed, &mut tree[2 * lambda..3 * lambda]);
            let (left, right) = tree.split_at_mut(3 * lambda);
            crate::xor::xor_to(&mut right[..lambda], &left[2 * lambda..], &delta[..lambda]);
        } else {
            derive_level(cipher, tree, 1 << j, 1 << (j + 1), lambda, scratch);
        }
    });
}

/// Parents derived per pass of [`derive_level`]: their seeds, encryptions and children stay in
/// the first-level cache.
const LEVEL_CHUNK: usize = 128;

/// The bytes of the scratch of [`ct_expand`] and [`ct_partially_expand`]: one chunk of the
/// largest level, N/2 nodes.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn level_scratch(params: &Params) -> usize {
    LEVEL_CHUNK.min(params.n_evals() / 2) * params.lambda()
}

/// The children of the nodes `first..end` (all known): left `SeedDerive(node)`, right left ⊕ node.
/// Per chunk of parents, their encryptions into `scratch`, then both children of each in one
/// pass. `scratch` holds at least `min(end − first, LEVEL_CHUNK)` nodes.
fn derive_level(
    cipher: &Cipher,
    tree: &mut [u8],
    first: usize,
    end: usize,
    lambda: usize,
    scratch: &mut [u8],
) {
    let (parents, children) = tree.split_at_mut(2 * first * lambda);
    let parents = &parents[first * lambda..end * lambda];
    let children = &mut children[..2 * (end - first) * lambda];
    for (p, c) in parents
        .chunks(LEVEL_CHUNK * lambda)
        .zip(children.chunks_mut(2 * LEVEL_CHUNK * lambda))
    {
        let enc = &mut scratch[..p.len()];
        cipher.encrypt_blocks_into(p, enc);
        match lambda {
            16 => spread::<8>(c, enc, p),
            24 => spread::<12>(c, enc, p),
            32 => spread::<16>(c, enc, p),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
    }
}

/// The children pairs `l ‖ l ⊕ parent` into `children`, with `l = Enc(parent) ⊕ ψ(parent)` from
/// the encryptions `enc` and `ψ(a ‖ b) = (a ⊕ b) ‖ a`, over halves of `H` bytes (λ/2) as
/// [`xor_psi_halves`], which LLVM vectorizes for halves of 8 and 12 bytes. Halves of 16 bytes
/// (λ = 32) it kept byte by byte, so those go a 64-bit word at a time. On x86-64 halves of 16
/// bytes go a register each (`PXOR` in assembly), the others by words in general registers
/// (`word`).
fn spread<const H: usize>(children: &mut [u8], enc: &[u8], parents: &[u8]) {
    let es = enc.as_chunks::<H>().0.as_chunks::<2>().0;
    let ps = parents.as_chunks::<H>().0.as_chunks::<2>().0;
    let cs = children.as_chunks_mut::<H>().0.as_chunks_mut::<4>().0;
    for ((c, [el, eh]), [pl, ph]) in cs.iter_mut().zip(es).zip(ps) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if H == 16 {
            // a register a half (`PXOR` in assembly, `crate::x86::v128`)
            use crate::x86::v128;
            use core::arch::x86_64::{_mm_loadu_si128, _mm_storeu_si128};
            // SAFETY: sixteen bytes each (H), unaligned loads and stores, SSE2 in the target.
            unsafe {
                let el = _mm_loadu_si128(el.as_ptr().cast());
                let eh = _mm_loadu_si128(eh.as_ptr().cast());
                let pl = _mm_loadu_si128(pl.as_ptr().cast());
                let ph = _mm_loadu_si128(ph.as_ptr().cast());
                let x = v128::xor(pl, ph);
                _mm_storeu_si128(c[0].as_mut_ptr().cast(), v128::xor(el, x));
                _mm_storeu_si128(c[1].as_mut_ptr().cast(), v128::xor(eh, pl));
                _mm_storeu_si128(c[2].as_mut_ptr().cast(), v128::xor(el, ph));
                _mm_storeu_si128(c[3].as_mut_ptr().cast(), v128::xor(eh, x));
            }
            continue;
        }
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        ))]
        {
            for w in (0..H).step_by(8) {
                let (el, eh, pl, ph) = (word(el, w), word(eh, w), word(pl, w), word(ph, w));
                let x = pl ^ ph;
                put(&mut c[0], w, el ^ x);
                put(&mut c[1], w, eh ^ pl);
                put(&mut c[2], w, el ^ ph);
                put(&mut c[3], w, eh ^ x);
            }
            continue;
        }
        #[allow(unreachable_code)]
        if H == 16 {
            for w in (0..H).step_by(8) {
                let word = |a: &[u8; H]| u64::from_ne_bytes(a[w..w + 8].try_into().expect("8"));
                let (el, eh, pl, ph) = (word(el), word(eh), word(pl), word(ph));
                let x = pl ^ ph;
                c[0][w..w + 8].copy_from_slice(&(el ^ x).to_ne_bytes());
                c[1][w..w + 8].copy_from_slice(&(eh ^ pl).to_ne_bytes());
                c[2][w..w + 8].copy_from_slice(&(el ^ ph).to_ne_bytes());
                c[3][w..w + 8].copy_from_slice(&(eh ^ x).to_ne_bytes());
            }
            continue;
        }
        for i in 0..H {
            let x = pl[i] ^ ph[i];
            // the left child (eₗ ⊕ a ⊕ b) ‖ (eₕ ⊕ a), the right one that ⊕ (a ‖ b)
            c[0][i] = el[i] ^ x;
            c[1][i] = eh[i] ^ pl[i];
            c[2][i] = el[i] ^ ph[i];
            c[3][i] = eh[i] ^ x;
        }
    }
}

/// The sibling path of leaf `i_star` of repetition `e` and that leaf, recomputed from the master
/// seed without the tree (`CT.SmallGGMTree.OpenWithoutTree`, Algorithm 40): the path from the
/// leaf level up, `log2 N` nodes.
pub(crate) fn ct_open(
    params: &Params,
    salt: &[u8],
    mseed: &[u8],
    e: usize,
    delta: &[u8],
    i_star: usize,
) -> (Vec<u8>, Vec<u8>) {
    let lambda = params.lambda();
    let log2_n = params.log2_n() as usize;
    let lidx = params.n_evals() + i_star;
    let mut path = vec![0u8; log2_n * lambda];
    // the secrets (the parent, both children, the hidden ancestor) stay in these four buffers,
    // written in place and wiped here or by the caller (the hidden leaf): a `Vec` that replaced
    // another would free the old one unwiped
    let mut parent = mseed.to_vec();
    let mut hidden = delta.to_vec();
    let mut left = vec![0u8; lambda];
    let mut right = vec![0u8; lambda];
    for_level_ciphers(params, salt, e, 0..log2_n, |j, cipher| {
        encrypt_ff(cipher, &parent, &mut left);
        // right = left ⊕ hidden, where hidden is δ at the root and the parent below it
        crate::xor::xor_to(&mut right, &left, &hidden);
        let slot = &mut path[(log2_n - 1 - j) * lambda..(log2_n - j) * lambda];
        if (lidx >> (log2_n - 1 - j)) & 1 == 1 {
            slot.copy_from_slice(&left);
            hidden.copy_from_slice(&right);
        } else {
            slot.copy_from_slice(&right);
            hidden.copy_from_slice(&left);
        }
        parent.copy_from_slice(&hidden);
    });
    side_channel_toolkit::wipe::wipe(&mut parent);
    side_channel_toolkit::wipe::wipe(&mut left);
    side_channel_toolkit::wipe::wipe(&mut right);
    (path, hidden)
}

/// The leaves of repetition `e` but `i_star` from its sibling path
/// (`CT.SmallGGMTree.PartiallyExpand`, Algorithm 23). Public data: the verifier's. Every node of
/// a level but the hidden leaf's ancestor is known, so each level derives whole, as in
/// [`ct_expand`]: the ancestor's children come out wrong, one of them the ancestor below and the
/// other the node of the path, which is then put back. The hidden leaf itself comes out wrong,
/// and no caller reads it. The tree goes into `tree` as in [`ct_expand`], the leaves the last N
/// nodes, whatever the unknown ancestors held before. `scratch` holds at least
/// [`level_scratch`] bytes.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn ct_partially_expand(
    params: &Params,
    salt: &[u8],
    path: &[u8],
    e: usize,
    i_star: usize,
    tree: &mut [u8],
    scratch: &mut [u8],
) {
    let lambda = params.lambda();
    let n_leaves = params.n_evals();
    let log2_n = params.log2_n() as usize;
    // the sibling of the hidden leaf's ancestor at depth d is path[log2 N − d]
    let sibling = |d: usize| ((n_leaves + i_star) >> (log2_n - d)) ^ 1;
    let put_back = |tree: &mut [u8], d: usize| {
        let (k, j) = (sibling(d), log2_n - d);
        tree[k * lambda..(k + 1) * lambda].copy_from_slice(&path[j * lambda..(j + 1) * lambda]);
    };
    put_back(tree, 1);
    for_level_ciphers(params, salt, e, 1..log2_n, |j, cipher| {
        derive_level(cipher, tree, 1 << j, 1 << (j + 1), lambda, scratch);
        put_back(tree, j + 1);
    });
}

/// Nodes of the big tree derived per batch: their keys and seeds stay in the caches.
#[cfg(not(quadric_mqom_memory = "low"))]
const BIG_BATCH: usize = 512;

/// The buffers of [`derive_big`]: the keys of a batch (public) and the encryptions (secret,
/// wiped on drop).
#[cfg(not(quadric_mqom_memory = "low"))]
struct BigBuffers {
    keys: Vec<u8>,
    enc: wipe::Scratch,
}

#[cfg(not(quadric_mqom_memory = "low"))]
impl BigBuffers {
    fn new(lambda: usize) -> Self {
        Self {
            keys: vec![0u8; BIG_BATCH * lambda],
            enc: wipe::Scratch::zeroed(BIG_BATCH * lambda),
        }
    }
}

/// The children of the nodes `first..end` of the big tree (all known, a contiguous range, as their
/// children are), [`BIG_BATCH`] at a time, each under its own key `TweakSalt(salt, 2, k)`
/// ([`rijndael::encrypt_each`](crate::rijndael::encrypt_each)): as [`derive_level`], the
/// encryptions, then both children of each node in one pass.
#[cfg(not(quadric_mqom_memory = "low"))]
fn derive_big(
    salt: &[u8],
    nodes: &mut [u8],
    first: usize,
    end: usize,
    lambda: usize,
    bufs: &mut BigBuffers,
) {
    for start in (first..end).step_by(BIG_BATCH) {
        let stop = (start + BIG_BATCH).min(end);
        let count = stop - start;
        let (parents, children) = nodes.split_at_mut(2 * start * lambda);
        let parents = &parents[start * lambda..stop * lambda];
        let children = &mut children[..2 * count * lambda];
        let keys = &mut bufs.keys[..count * lambda];
        let enc = &mut bufs.enc[..count * lambda];
        match lambda {
            16 => tweaked_keys::<16>(salt, start, keys),
            24 => tweaked_keys::<24>(salt, start, keys),
            32 => tweaked_keys::<32>(salt, start, keys),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
        enc.copy_from_slice(parents);
        crate::rijndael::encrypt_each(lambda, keys, enc);
        match lambda {
            16 => spread::<8>(children, enc, parents),
            24 => spread::<12>(children, enc, parents),
            32 => spread::<16>(children, enc, parents),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
    }
}

/// The keys `TweakSalt(salt, 2, k)` of the big tree for the nodes `first..` (`L` = λ bytes each,
/// as many as `keys` holds): the salt with its last 3 bytes `2 + 4k`, little endian (the one-tree
/// variant, Algorithm 31).
fn tweaked_keys<const L: usize>(salt: &[u8], first: usize, keys: &mut [u8]) {
    let salt: &[u8; L] = salt.try_into().expect("a salt of λ bytes");
    for (i, key) in keys.as_chunks_mut::<L>().0.iter_mut().enumerate() {
        let tweak = ((sel::DERIVE + 4 * (first + i)) as u32).to_le_bytes();
        debug_assert_eq!(tweak[3], 0, "a tweak of 23 bits");
        *key = *salt;
        key[L - 3..].copy_from_slice(&tweak[..3]);
    }
}

/// The big tree of the one-tree variant (`OT.BigGGMTree`, Algorithms 24 to 29): τ·N leaves, a
/// complete binary tree of height `h_B`, node `k < τN` deriving with the tweak `k`.
pub(crate) struct BigTree {
    lambda: usize,
    leaves: usize,
    height: u32,
    t_open: usize,
    /// The nodes `1, …, 2τN − 1`, node 0 unused.
    nodes: Vec<u8>,
}

impl BigTree {
    fn shape(params: &Params) -> (usize, u32, usize) {
        let t_open = match params.variant() {
            Variant::Ot { t_open } => t_open,
            Variant::Ct => panic!("a big tree for a correlated-tree instance"),
        };
        (
            params.tau() * params.n_evals(),
            params.big_tree_height(),
            t_open,
        )
    }

    /// `OT.BigGGMTree.Expand(salt, mseed)` (Algorithm 24).
    #[cfg(not(quadric_mqom_memory = "low"))]
    pub(crate) fn expand(params: &Params, salt: &[u8], mseed: &[u8]) -> Self {
        let lambda = params.lambda();
        let (leaves, height, t_open) = Self::shape(params);
        let mut nodes = vec![0u8; 2 * leaves * lambda];
        nodes[lambda..2 * lambda].copy_from_slice(mseed);
        // level by level, so that every parent of a batch is known
        let mut bufs = BigBuffers::new(lambda);
        let mut level = 1;
        while level < leaves {
            derive_big(
                salt,
                &mut nodes,
                level,
                (2 * level).min(leaves),
                lambda,
                &mut bufs,
            );
            level *= 2;
        }
        Self {
            lambda,
            leaves,
            height,
            t_open,
            nodes,
        }
    }

    /// `OT.LeafPosition(i)`: the node of leaf `i`.
    fn leaf_position(&self, i: usize) -> usize {
        let deeper = 2 * self.leaves - (1 << self.height);
        if i < deeper {
            (1 << self.height) + i
        } else {
            self.leaves + (i - deeper)
        }
    }

    /// `OT.LeafDepth(i)`.
    fn leaf_depth(&self, i: usize) -> usize {
        let deeper = 2 * self.leaves - (1 << self.height);
        if i < deeper {
            self.height as usize
        } else {
            self.height as usize - 1
        }
    }

    /// `OT.FromLeafPosition(k)`: the leaf at node `k`, the inverse of [`BigTree::leaf_position`].
    fn leaf_index(&self, k: usize) -> usize {
        let deeper = 2 * self.leaves - (1 << self.height);
        if k >= 1 << self.height {
            k - (1 << self.height)
        } else {
            k - self.leaves + deeper
        }
    }

    /// Leaf `i`.
    pub(crate) fn leaf(&self, i: usize) -> &[u8] {
        let k = self.leaf_position(i);
        &self.nodes[k * self.lambda..(k + 1) * self.lambda]
    }

    /// The leaves `τ·i + e` of repetition `e`, `i` from 0 on, into `out` (λ bytes each), by copies
    /// of a size known at compile time.
    #[cfg(not(quadric_mqom_memory = "low"))]
    pub(crate) fn gather(&self, tau: usize, e: usize, out: &mut [u8]) {
        match self.lambda {
            16 => self.gather_fixed::<16>(tau, e, out),
            24 => self.gather_fixed::<24>(tau, e, out),
            32 => self.gather_fixed::<32>(tau, e, out),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
    }

    /// [`gather`](Self::gather) for `L` = λ.
    #[cfg(not(quadric_mqom_memory = "low"))]
    fn gather_fixed<const L: usize>(&self, tau: usize, e: usize, out: &mut [u8]) {
        let nodes = self.nodes.as_chunks::<L>().0;
        for (i, o) in out.as_chunks_mut::<L>().0.iter_mut().enumerate() {
            *o = nodes[self.leaf_position(tau * i + e)];
        }
    }

    /// The hidden nodes of the paths from the root to the hidden leaves, in depth-first order
    /// (`OT.GetSensitiveNodeIndexes`, Algorithm 25).
    fn sensitive_nodes(&self, hidden_leaves: &[usize]) -> Vec<usize> {
        let mut sorted = hidden_leaves.to_vec();
        sorted.sort_unstable();
        let mut hidden_nodes = Vec::new();
        let mut leaf_path = vec![0usize; self.height as usize + 1];
        for &leaf in &sorted {
            let mut node = self.leaf_position(leaf);
            let depth = self.leaf_depth(leaf);
            let mut merge = depth as isize;
            while merge >= 0 && leaf_path[merge as usize] != node {
                leaf_path[merge as usize] = node;
                node /= 2;
                merge -= 1;
            }
            hidden_nodes.extend_from_slice(&leaf_path[(merge + 1) as usize..=depth]);
        }
        hidden_nodes
    }

    /// `OT.BigGGMTree.IsValidOpeningSet` (Algorithm 26): whether the opening fits in `T_open`
    /// nodes.
    fn is_valid_opening_set(&self, hidden_leaves: &[usize]) -> bool {
        let size = self.sensitive_nodes(hidden_leaves).len() + 1 - 2 * hidden_leaves.len();
        size <= self.t_open
    }

    /// The `T_open` nodes of the opening, in depth-first order (`OT.GetNodeIndexesInPath`,
    /// Algorithm 27): the siblings of the hidden paths, with the shallowest ones replaced by
    /// their children until exactly `T_open` nodes are revealed.
    fn path_nodes(&self, hidden_leaves: &[usize]) -> Vec<usize> {
        let hidden = self.sensitive_nodes(hidden_leaves);
        let mut size = hidden.len() + 1 - 2 * hidden_leaves.len();
        assert!(size <= self.t_open, "a valid opening set");
        let mut next_hidden = 0;
        let mut stack = vec![1usize];
        let mut out = Vec::with_capacity(self.t_open);
        while let Some(k) = stack.pop() {
            let is_leaf = k >= self.leaves;
            if next_hidden < hidden.len() && k == hidden[next_hidden] {
                next_hidden += 1;
            } else if size < self.t_open && !is_leaf {
                size += 1;
            } else {
                out.push(k);
                continue;
            }
            if !is_leaf {
                stack.push(2 * k + 1);
                stack.push(2 * k);
            }
        }
        assert_eq!(out.len(), self.t_open);
        out
    }

    /// `OT.BigGGMTree.OpenWithoutTree` (Algorithm 42): the opening of the hidden leaves, and
    /// their seeds in the order of `hidden_leaves`, from the master seed alone, for a signature
    /// finished from a pre-signature, which keeps no tree. A walk in depth-first order derives the
    /// nodes of the hidden paths and of the opening only, the same walk as
    /// [`BigTree::path_nodes`], so the opening is that of [`BigTree::open`].
    pub(crate) fn open_without_tree(
        params: &Params,
        salt: &[u8],
        mseed: &[u8],
        hidden_leaves: &[usize],
    ) -> (Vec<u8>, Vec<wipe::Scratch>) {
        let lambda = params.lambda();
        let (leaves, height, t_open) = Self::shape(params);
        let shape = Self {
            lambda,
            leaves,
            height,
            t_open,
            nodes: Vec::new(),
        };
        let hidden = shape.sensitive_nodes(hidden_leaves);
        let mut size = hidden.len() + 1 - 2 * hidden_leaves.len();
        assert!(size <= t_open, "a valid opening set");
        let mut next_hidden = 0;
        let mut stack = vec![(1usize, wipe::Scratch::from_vec(mseed.to_vec()))];
        let mut path = Vec::with_capacity(t_open * lambda);
        let mut seeds: Vec<Option<wipe::Scratch>> = hidden_leaves.iter().map(|_| None).collect();
        while let Some((k, node)) = stack.pop() {
            let is_leaf = k >= leaves;
            if next_hidden < hidden.len() && k == hidden[next_hidden] {
                next_hidden += 1;
            } else if size < t_open && !is_leaf {
                size += 1;
            } else {
                path.extend_from_slice(&node);
                continue;
            }
            if is_leaf {
                let i = shape.leaf_index(k);
                let slot = hidden_leaves
                    .iter()
                    .position(|&h| h == i)
                    .expect("a hidden leaf");
                seeds[slot] = Some(node);
            } else {
                let cipher = tweaked_cipher(params, salt, sel::DERIVE, k);
                let mut left = wipe::Scratch::zeroed(lambda);
                encrypt_ff(&cipher, &node, &mut left);
                let mut right = wipe::Scratch::zeroed(lambda);
                crate::xor::xor_to(&mut right, &left, &node);
                stack.push((2 * k + 1, right));
                stack.push((2 * k, left));
            }
        }
        assert_eq!(path.len(), t_open * lambda);
        let seeds = seeds
            .into_iter()
            .map(|s| s.expect("every hidden leaf"))
            .collect();
        (path, seeds)
    }

    /// The opening of the hidden leaves (`OT.BigGGMTree.Open`, Algorithm 28).
    pub(crate) fn open(&self, hidden_leaves: &[usize]) -> Vec<u8> {
        let mut path = Vec::with_capacity(self.t_open * self.lambda);
        for k in self.path_nodes(hidden_leaves) {
            path.extend_from_slice(&self.nodes[k * self.lambda..(k + 1) * self.lambda]);
        }
        path
    }

    /// `OT.BLC.IsValidChallenge` for the shape of `params` (Algorithm 16), without a tree.
    pub(crate) fn is_valid_challenge(params: &Params, i_star: &[usize]) -> bool {
        let (leaves, height, t_open) = Self::shape(params);
        let shape = Self {
            lambda: params.lambda(),
            leaves,
            height,
            t_open,
            nodes: Vec::new(),
        };
        shape.is_valid_opening_set(&hidden_leaf_indexes(params, i_star))
    }

    /// The leaves but the hidden ones from an opening (`OT.BigGGMTree.PartiallyExpand`,
    /// Algorithm 29), and whether each leaf is known. Public data: the verifier's.
    #[cfg(not(quadric_mqom_memory = "low"))]
    pub(crate) fn partially_expand(
        params: &Params,
        salt: &[u8],
        path: &[u8],
        hidden_leaves: &[usize],
    ) -> (Self, Vec<bool>) {
        let lambda = params.lambda();
        let (leaves, height, t_open) = Self::shape(params);
        let mut tree = Self {
            lambda,
            leaves,
            height,
            t_open,
            nodes: vec![0u8; 2 * leaves * lambda],
        };
        let mut known = vec![false; 2 * leaves];
        for (pos, k) in tree.path_nodes(hidden_leaves).into_iter().enumerate() {
            tree.nodes[k * lambda..(k + 1) * lambda]
                .copy_from_slice(&path[pos * lambda..(pos + 1) * lambda]);
            known[k] = true;
        }
        // level by level, each run of known nodes at once: the unknown ones, the ancestors of
        // the hidden leaves, are few
        let mut bufs = BigBuffers::new(lambda);
        let mut level = 1;
        while level < leaves {
            let end = (2 * level).min(leaves);
            let mut k = level;
            while k < end {
                if !known[k] {
                    k += 1;
                    continue;
                }
                let run = k;
                while k < end && known[k] {
                    known[2 * k] = true;
                    known[2 * k + 1] = true;
                    k += 1;
                }
                derive_big(salt, &mut tree.nodes, run, k, lambda, &mut bufs);
            }
            level *= 2;
        }
        let leaf_known = (0..leaves).map(|i| known[tree.leaf_position(i)]).collect();
        (tree, leaf_known)
    }

    /// Wipes the nodes.
    pub(crate) fn wipe(&mut self) {
        side_channel_toolkit::wipe::wipe_vec(&mut self.nodes);
    }
}

impl Drop for BigTree {
    fn drop(&mut self) {
        if side_channel_toolkit::wipe::ENABLED {
            self.wipe();
        }
    }
}

/// The leaves `τ·i*[e] + e` of the big tree hidden by a challenge.
pub(crate) fn hidden_leaf_indexes(params: &Params, i_star: &[usize]) -> Vec<usize> {
    let tau = params.tau();
    i_star
        .iter()
        .enumerate()
        .map(|(e, &i)| i * tau + e)
        .collect()
}

// The low-memory mode (`--cfg quadric_mqom_memory="low"`): the trees walked depth first, a piece
// of a few dozen leaves derived at a time below the nodes of the current path, instead of whole.

/// `log2` of the leaves of the pieces of a correlated tree that the low-memory walk derives whole:
/// a group of the leaf processing (`blc::GROUP`), whose blocks under one key are in flight
/// together.
#[cfg(quadric_mqom_memory = "low")]
const CT_PIECE_LOG2: usize = 5;

/// The leaves of a piece of the low-memory walk of a correlated tree ([`CtWalk::next_piece`]).
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn ct_piece_leaves(params: &Params) -> usize {
    1 << CT_PIECE_LOG2.min(params.log2_n() as usize)
}

/// What the low-memory walk of a correlated tree starts from: the signer's master seed and δ, or
/// the verifier's sibling path (`log2 N` nodes from the leaf level up) and hidden leaf.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) enum CtKnown<'a> {
    Signer { mseed: &'a [u8], delta: &'a [u8] },
    Verifier { path: &'a [u8], i_star: usize },
}

/// The position of the highest bit in which `r − 1` and `r` differ, for `r ≥ 1`: the walk's nodes
/// change from the depth of that bit down.
#[cfg(quadric_mqom_memory = "low")]
fn changed_bit(r: usize) -> usize {
    (usize::BITS - 1 - (r ^ (r - 1)).leading_zeros()) as usize
}

/// The walk of the correlated tree of repetition `e`: its leaves in their order,
/// `2^CT_PIECE_LOG2` at a time ([`CtWalk::next_piece`], λ bytes a leaf), with the nodes of
/// `ct_expand` for the signer and of `ct_partially_expand` for the verifier, but a piece at a
/// time, so that the trees of several repetitions can walk in lockstep. It keeps the ciphers of the
/// pieces' levels, and those of its path's levels only while it derives a node there (about one
/// node a piece, the shallower levels ever more rarely), for the memory of the walks in lockstep.
/// It keeps the nodes of its path down to the pieces'
/// depth and the left child of each of their parents (whose right child is the left one ⊕ the
/// parent, or ⊕ δ below the root), and derives each piece whole below it. Every derivation of the
/// whole tree happens once. For the verifier the hidden leaf's ancestors are unknown, their
/// siblings come from the path, and the hidden leaf itself comes out wrong (no caller reads it).
/// The keys of the levels are public and so is the walk's order.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) struct CtWalk<'a> {
    params: Params,
    salt: &'a [u8],
    e: usize,
    lambda: usize,
    log2_n: usize,
    /// `log2` of the leaves of a piece.
    s: usize,
    /// The depth of the pieces' roots.
    d: usize,
    /// The ciphers of the levels of the pieces, `d..d + s`.
    ciphers: Vec<Cipher>,
    /// The verifier's hidden leaf as a node, and its sibling path.
    hidden: Option<usize>,
    opened: &'a [u8],
    /// The signer's δ, the difference of the root's children.
    delta: Option<&'a [u8]>,
    /// `path[t]`, the walk's node at depth t, and `lefts[t]`, the left child of `path[t − 1]`.
    path: wipe::Scratch,
    lefts: wipe::Scratch,
    piece: wipe::Scratch,
    scratch: wipe::Scratch,
    /// The next piece.
    r: usize,
}

#[cfg(quadric_mqom_memory = "low")]
impl<'a> CtWalk<'a> {
    pub(crate) fn new(params: &Params, salt: &'a [u8], e: usize, known: &CtKnown<'a>) -> Self {
        let lambda = params.lambda();
        let log2_n = params.log2_n() as usize;
        let s = CT_PIECE_LOG2.min(log2_n);
        let d = log2_n - s;
        let mut ciphers: Vec<Cipher> = Vec::with_capacity(log2_n - d);
        for_level_ciphers(params, salt, e, d..log2_n, |_, c| ciphers.push(c.clone()));
        let (hidden, opened, delta): (Option<usize>, &'a [u8], Option<&'a [u8]>) = match known {
            CtKnown::Signer { delta, .. } => (None, &[], Some(delta)),
            CtKnown::Verifier { path, i_star } => (Some(params.n_evals() + i_star), path, None),
        };
        let mut path = wipe::Scratch::zeroed((d + 1) * lambda);
        if let CtKnown::Signer { mseed, .. } = known {
            path[..lambda].copy_from_slice(mseed);
        }
        Self {
            params: *params,
            salt,
            e,
            lambda,
            log2_n,
            s,
            d,
            ciphers,
            hidden,
            opened,
            delta,
            path,
            lefts: wipe::Scratch::zeroed((d + 1) * lambda),
            piece: wipe::Scratch::zeroed((2 << s) * lambda),
            scratch: wipe::Scratch::zeroed(LEVEL_CHUNK.min(1 << (s - 1)) * lambda),
            r: 0,
        }
    }

    /// The hidden leaf's ancestor at `depth`, for the verifier.
    fn ancestor(&self, depth: usize) -> Option<usize> {
        self.hidden.map(|h| h >> (self.log2_n - depth))
    }

    /// The sibling of the hidden leaf's ancestor at `depth`, from the verifier's path.
    fn sibling(&self, depth: usize) -> &'a [u8] {
        let (lambda, log2_n) = (self.lambda, self.log2_n);
        &self.opened[(log2_n - depth) * lambda..(log2_n - depth + 1) * lambda]
    }

    /// The next piece's first leaf and its leaves (λ bytes a leaf), or `None` once the walk is
    /// done.
    pub(crate) fn next_piece(&mut self) -> Option<(usize, &[u8])> {
        let (lambda, s, d, r) = (self.lambda, self.s, self.d, self.r);
        if r == 1 << d {
            return None;
        }
        self.r += 1;
        let start = if r == 0 { 1 } else { d - changed_bit(r) };
        for t in start..=d {
            let node = (1 << t) + (r >> (d - t));
            let ancestor = self.ancestor(t);
            let opened = (Some(node ^ 1) == ancestor).then(|| self.sibling(t));
            let (done, rest) = self.path.split_at_mut(t * lambda);
            let out = &mut rest[..lambda];
            let parent = &done[(t - 1) * lambda..];
            if Some(node) == ancestor {
                // unknown to the verifier: below it only the siblings of the path are read
                continue;
            }
            if let Some(sibling) = opened {
                out.copy_from_slice(sibling);
                continue;
            }
            let left = &mut self.lefts[t * lambda..(t + 1) * lambda];
            if node & 1 == 0 {
                // the cipher of the path's level t − 1, scheduled for this node (public key)
                let cipher = tweaked_cipher(
                    &self.params,
                    self.salt,
                    sel::DERIVE,
                    index_identifier(self.e, t - 1),
                );
                encrypt_ff(&cipher, parent, left);
                out.copy_from_slice(left);
            } else {
                // the right child: the left one ⊕ δ below the root, ⊕ the parent below
                let other: &[u8] = match (t, self.delta) {
                    (1, Some(delta)) => delta,
                    _ => parent,
                };
                crate::xor::xor_to(out, left, &other[..lambda]);
            }
        }
        // the piece below path[d], level by level, as ct_expand and ct_partially_expand do
        let root = (1 << d) + r;
        self.piece[lambda..2 * lambda].copy_from_slice(&self.path[d * lambda..(d + 1) * lambda]);
        let hidden_here = Some(root) == self.ancestor(d);
        for t in 0..s {
            derive_level(
                &self.ciphers[t],
                &mut self.piece,
                1 << t,
                1 << (t + 1),
                lambda,
                &mut self.scratch,
            );
            if hidden_here {
                // the sibling of the hidden ancestor one level down, put back from the path
                let depth = d + t + 1;
                let sib = self.ancestor(depth).expect("the verifier's walk") ^ 1;
                let local = (1 << (t + 1)) + sib - (root << (t + 1));
                let sibling = self.sibling(depth);
                self.piece[local * lambda..(local + 1) * lambda].copy_from_slice(sibling);
            }
        }
        Some((r << s, &self.piece[(1 << s) * lambda..(2 << s) * lambda]))
    }
}

/// `log2` of the leaves of the pieces of the big tree that the low-memory walk derives whole: 32,
/// as a group of the leaf processing (`blc::GROUP`), whose blocks under one key are in flight
/// together, the memory of a piece of 64 going to the walks in lockstep of the leaf commitments.
#[cfg(quadric_mqom_memory = "low")]
const OT_PIECE_LOG2: usize = 5;

/// What the low-memory walk of the big tree starts from: the signer's master seed, or the
/// verifier's opening (`T_open` nodes in the order of [`BigTree::path_nodes`]) and hidden leaves.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) enum OtKnown<'a> {
    Signer {
        mseed: &'a [u8],
    },
    Verifier {
        path: &'a [u8],
        hidden_leaves: &'a [usize],
    },
}

/// The buffers of the low-memory walk of the big tree: the nodes of the walk's path and the left
/// children of their parents, a piece in heap order, and the keys and encryptions of one level of
/// a piece.
#[cfg(quadric_mqom_memory = "low")]
struct WalkBuffers {
    path: wipe::Scratch,
    lefts: wipe::Scratch,
    piece: wipe::Scratch,
    keys: Vec<u8>,
    enc: wipe::Scratch,
}

/// The first block of `src` into the first block of `dst`, λ = 16, 24 or 32 bytes, by a move of a
/// fixed size: the low-memory walk copies a block or two for each node of its path and each piece,
/// and a copy of a length known only at run time was a call of `memmove`.
#[cfg(quadric_mqom_memory = "low")]
#[inline(always)]
fn copy_block(dst: &mut [u8], src: &[u8], lambda: usize) {
    #[inline(always)]
    fn fixed<const L: usize>(dst: &mut [u8], src: &[u8]) {
        *dst.first_chunk_mut::<L>().expect("a block") = *src.first_chunk::<L>().expect("a block");
    }
    match lambda {
        16 => fixed::<16>(dst, src),
        24 => fixed::<24>(dst, src),
        32 => fixed::<32>(dst, src),
        _ => unreachable!("λ of 16, 24 or 32 bytes"),
    }
}

#[cfg(quadric_mqom_memory = "low")]
impl BigTree {
    /// The leaves of the big tree in their order, a run of consecutive leaves at a time
    /// (`visit(first, seeds)`, λ bytes a leaf). The signer's walk derives everything below the
    /// master seed. The verifier's follows the opening as `OT.BigGGMTree.PartiallyExpand` in the
    /// memory-efficient form of Algorithm 43: the walk of [`BigTree::path_nodes`], each opened
    /// node's subtree derived below it, and a zero placeholder for each hidden leaf. Below a known
    /// node the walk keeps its path down to the pieces' depth and derives each piece of at most
    /// `2^OT_PIECE_LOG2` leaves whole, each node once. Public order and keys.
    pub(crate) fn walk(
        params: &Params,
        salt: &[u8],
        known: &OtKnown,
        visit: &mut impl FnMut(usize, &[u8]),
    ) {
        let lambda = params.lambda();
        let (leaves, height, t_open) = Self::shape(params);
        let shape = Self {
            lambda,
            leaves,
            height,
            t_open,
            nodes: Vec::new(),
        };
        let levels = height as usize + 1;
        let half = 1 << (OT_PIECE_LOG2 - 1);
        let mut bufs = WalkBuffers {
            path: wipe::Scratch::zeroed(levels * lambda),
            lefts: wipe::Scratch::zeroed(levels * lambda),
            piece: wipe::Scratch::zeroed((2 << OT_PIECE_LOG2) * lambda),
            keys: vec![0u8; half * lambda],
            enc: wipe::Scratch::zeroed(half * lambda),
        };
        match known {
            OtKnown::Signer { mseed } => shape.walk_known(salt, 1, mseed, &mut bufs, visit),
            OtKnown::Verifier {
                path,
                hidden_leaves,
            } => {
                let hidden = shape.sensitive_nodes(hidden_leaves);
                let mut size = hidden.len() + 1 - 2 * hidden_leaves.len();
                assert!(size <= t_open, "a valid opening set");
                let (mut next_hidden, mut next_open) = (0, 0);
                let zero = vec![0u8; lambda];
                let mut stack = vec![1usize];
                while let Some(k) = stack.pop() {
                    let is_leaf = k >= leaves;
                    if next_hidden < hidden.len() && k == hidden[next_hidden] {
                        next_hidden += 1;
                        if is_leaf {
                            visit(shape.leaf_index(k), &zero);
                            continue;
                        }
                    } else if size < t_open && !is_leaf {
                        size += 1;
                    } else {
                        let node = &path[next_open * lambda..(next_open + 1) * lambda];
                        next_open += 1;
                        shape.walk_known(salt, k, node, &mut bufs, visit);
                        continue;
                    }
                    if !is_leaf {
                        stack.push(2 * k + 1);
                        stack.push(2 * k);
                    }
                }
                assert_eq!(next_open, t_open, "the whole opening read");
            }
        }
    }

    /// The leaves below the known node `k` (λ bytes `value`) in their order: the piece of `k` if it
    /// is small, else a walk down to the pieces' depth, each piece derived whole there.
    fn walk_known(
        &self,
        salt: &[u8],
        k: usize,
        value: &[u8],
        bufs: &mut WalkBuffers,
        visit: &mut impl FnMut(usize, &[u8]),
    ) {
        let lambda = self.lambda;
        // `copy_block` moves λ bytes, where `copy_from_slice` checked the whole length: a check
        // of debug builds, by `cfg` so that release builds compile as without it (a
        // `debug_assert_eq!`, dead there, still changed LLVM's input and the release code)
        #[cfg(debug_assertions)]
        assert_eq!(value.len(), lambda, "a node of λ bytes");
        let height = self.height as usize;
        let dk = (usize::BITS - 1 - k.leading_zeros()) as usize;
        if k >= self.leaves || height - dk <= OT_PIECE_LOG2 {
            self.derive_piece(salt, k, value, bufs, visit);
            return;
        }
        // the pieces' roots `levels` below k, inner nodes (at most height − 2 deep)
        let levels = height - OT_PIECE_LOG2 - dk;
        copy_block(&mut bufs.path, value, lambda);
        for r in 0..1usize << levels {
            let start = if r == 0 { 1 } else { levels - changed_bit(r) };
            for t in start..=levels {
                let node = (k << t) + (r >> (levels - t));
                let (done, rest) = bufs.path.split_at_mut(t * lambda);
                let out = &mut rest[..lambda];
                let parent = &done[(t - 1) * lambda..];
                let left = &mut bufs.lefts[t * lambda..(t + 1) * lambda];
                if node & 1 == 0 {
                    // `SeedDerive` under the parent's key, `encrypt_ff` of a cipher of
                    // `TweakSalt(salt, 2, node / 2)` ([`tweaked_cipher`]) by the key schedule of
                    // `encrypt_each` in registers, without a cipher of 512 bytes built and moved
                    let (key, enc) = (&mut bufs.keys[..lambda], &mut bufs.enc[..lambda]);
                    match lambda {
                        16 => tweaked_keys::<16>(salt, node >> 1, key),
                        24 => tweaked_keys::<24>(salt, node >> 1, key),
                        32 => tweaked_keys::<32>(salt, node >> 1, key),
                        _ => unreachable!("λ of 16, 24 or 32 bytes"),
                    }
                    // a copy by `memmove`: as a move of a fixed size inlined beside the cipher's
                    // loads, fat LTO on AArch64 moved the last eight bytes of a λ = 24 parent
                    // (secret) from a general register into a vector register by `FMOV`, outside
                    // DIT
                    enc.copy_from_slice(&parent[..lambda]);
                    crate::rijndael::encrypt_each(lambda, key, enc);
                    copy_block(left, enc, lambda);
                    xor_psi(left, &parent[..lambda], lambda);
                    copy_block(out, left, lambda);
                } else {
                    crate::xor::xor_to(out, left, &parent[..lambda]);
                }
            }
            // the piece's root out of the path buffer, which the piece's derivation borrows
            let mut root = [0u8; 32];
            copy_block(&mut root, &bufs.path[levels * lambda..], lambda);
            self.derive_piece(salt, (k << levels) + r, &root[..lambda], bufs, visit);
            wipe::wipe(&mut root);
        }
    }

    /// The leaves below node `k` (λ bytes `value`), at most `2^OT_PIECE_LOG2`, in their order: the
    /// piece derived level by level (the inner nodes of a level are its first ones, as in
    /// `BigTree::expand`), then the leaves of its deepest level (children of the inner nodes of
    /// depth `h_B − 1`) and those of depth `h_B − 1`, consecutive leaves in this order.
    fn derive_piece(
        &self,
        salt: &[u8],
        k: usize,
        value: &[u8],
        bufs: &mut WalkBuffers,
        visit: &mut impl FnMut(usize, &[u8]),
    ) {
        let lambda = self.lambda;
        // `copy_block` moves λ bytes, where `copy_from_slice` checked the whole length: a check
        // of debug builds, by `cfg` so that release builds compile as without it (a
        // `debug_assert_eq!`, dead there, still changed LLVM's input and the release code)
        #[cfg(debug_assertions)]
        assert_eq!(value.len(), lambda, "a node of λ bytes");
        if k >= self.leaves {
            visit(self.leaf_index(k), value);
            return;
        }
        let height = self.height as usize;
        let dk = (usize::BITS - 1 - k.leading_zeros()) as usize;
        copy_block(&mut bufs.piece[lambda..], value, lambda);
        // local node u of local depth t is node (k << t) + u − 2^t, the inner ones first
        let inner = |t: usize| self.leaves.saturating_sub(k << t).min(1 << t);
        for t in 0..height - dk {
            let count = inner(t);
            let (parents, children) = bufs.piece.split_at_mut((2 << t) * lambda);
            let parents = &parents[(1 << t) * lambda..((1 << t) + count) * lambda];
            let children = &mut children[..2 * count * lambda];
            let keys = &mut bufs.keys[..count * lambda];
            let enc = &mut bufs.enc[..count * lambda];
            match lambda {
                16 => tweaked_keys::<16>(salt, k << t, keys),
                24 => tweaked_keys::<24>(salt, k << t, keys),
                32 => tweaked_keys::<32>(salt, k << t, keys),
                _ => unreachable!("λ of 16, 24 or 32 bytes"),
            }
            enc.copy_from_slice(parents);
            crate::rijndael::encrypt_each(lambda, keys, enc);
            match lambda {
                16 => spread::<8>(children, enc, parents),
                24 => spread::<12>(children, enc, parents),
                32 => spread::<16>(children, enc, parents),
                _ => unreachable!("λ of 16, 24 or 32 bytes"),
            }
        }
        // the deepest leaves, children of the inner nodes of depth h_B − 1, then the leaves of
        // depth h_B − 1
        let top = height - 1 - dk;
        let inner_top = inner(top);
        if inner_top > 0 {
            let at = 2 << top;
            visit(
                self.leaf_index(k << (top + 1)),
                &bufs.piece[at * lambda..(at + 2 * inner_top) * lambda],
            );
        }
        let shallow = (1 << top) - inner_top;
        if shallow > 0 {
            let at = (1 << top) + inner_top;
            visit(
                self.leaf_index((k << top) + inner_top),
                &bufs.piece[at * lambda..(at + shallow) * lambda],
            );
        }
    }
}
