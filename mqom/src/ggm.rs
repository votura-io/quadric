//! The seeds and the GGM trees (spec, sections 2.1.3, 2.5.4, 2.5.5 and 4.2, `mqom/seeds.py`,
//! `mqom/ggm.py`).
//!
//! A tree node is λ bytes. The left child of a node is `SeedDerive(node) = Enc(node) ⊕ ψ(node)`
//! under a key made of the salt and a tweak, and the right child is the left one XOR the parent,
//! so that the XOR of a level is constant: the root's two children differ by δ in the correlated
//! trees. Every key is public (the salt and the indexes), every node secret but the opened ones.

use alloc::vec;
use alloc::vec::Vec;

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

/// `TweakSalt(salt, sel, v)` (Algorithm 31): the salt with its last 2 bytes (`ct`) or 3 bytes
/// (`ot`) replaced by `sel + 4·v`, little endian.
pub(crate) fn tweak_salt(params: &Params, salt: &[u8], sel: usize, v: usize) -> Vec<u8> {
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
    let mut out = salt[..lambda - n_sep].to_vec();
    out.extend_from_slice(&tweak.to_le_bytes()[..n_sep]);
    out
}

/// `TweakSalt(salt, sel, v)` written into `out` (λ bytes), without an allocation.
fn tweak_salt_into(params: &Params, salt: &[u8], sel: usize, v: usize, out: &mut [u8]) {
    let n_sep = match params.variant() {
        Variant::Ct => 2,
        Variant::Ot { .. } => 3,
    };
    let lambda = salt.len();
    out[..lambda - n_sep].copy_from_slice(&salt[..lambda - n_sep]);
    out[lambda - n_sep..].copy_from_slice(&((sel + 4 * v) as u32).to_le_bytes()[..n_sep]);
}

/// The cipher of `TweakSalt(salt, sel, v)`.
pub(crate) fn tweaked_cipher(params: &Params, salt: &[u8], sel: usize, v: usize) -> Cipher {
    Cipher::new(&tweak_salt(params, salt, sel, v))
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

/// [`xor_psi`] with halves of `H` bytes, unrolled.
fn xor_psi_halves<const H: usize>(out: &mut [u8], seeds: &[u8]) {
    let out = out.as_chunks_mut::<H>().0.as_chunks_mut::<2>().0;
    let seeds = seeds.as_chunks::<H>().0.as_chunks::<2>().0;
    for (o, [l, r]) in out.iter_mut().zip(seeds) {
        for i in 0..H {
            o[0][i] ^= l[i] ^ r[i];
            o[1][i] ^= l[i];
        }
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
    out.copy_from_slice(seeds);
    cipher.encrypt_blocks(out);
    xor_psi(out, seeds, cipher.lambda());
}

/// The correlated tree of repetition `e` (`CT.SmallGGMTree.Expand`, Algorithm 21) into `tree`:
/// the nodes `1, …, 2N − 1`, λ bytes each, nodes 0 and 1 unused (not written). The leaves are the
/// last N nodes. `scratch` holds at least N/2 nodes.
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
    let cipher = tweaked_cipher(params, salt, sel::DERIVE, index_identifier(e, 0));
    encrypt_ff(&cipher, mseed, &mut tree[2 * lambda..3 * lambda]);
    for b in 0..lambda {
        tree[3 * lambda + b] = tree[2 * lambda + b] ^ delta[b];
    }
    for j in 1..params.log2_n() as usize {
        let cipher = tweaked_cipher(params, salt, sel::DERIVE, index_identifier(e, j));
        derive_level(&cipher, tree, 1 << j, 1 << (j + 1), lambda, scratch);
    }
}

/// The children of the nodes `first..end` (all known): left `SeedDerive(node)`, right left ⊕ node.
/// `scratch` holds at least `end − first` nodes.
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
    // the left children first, packed, then spread with the right ones
    let left = &mut scratch[..parents.len()];
    encrypt_ff(cipher, parents, left);
    for (k, (l, p)) in left.chunks(lambda).zip(parents.chunks(lambda)).enumerate() {
        let pair = &mut children[2 * k * lambda..(2 * k + 2) * lambda];
        pair[..lambda].copy_from_slice(l);
        for b in 0..lambda {
            pair[lambda + b] = l[b] ^ p[b];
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
    let mut parent = mseed.to_vec();
    let mut hidden = delta.to_vec();
    let mut left = vec![0u8; lambda];
    for j in 0..log2_n {
        let cipher = tweaked_cipher(params, salt, sel::DERIVE, index_identifier(e, j));
        encrypt_ff(&cipher, &parent, &mut left);
        // right = left ⊕ hidden, where hidden is δ at the root and the parent below it
        let right: Vec<u8> = left.iter().zip(&hidden).map(|(l, h)| l ^ h).collect();
        let slot = &mut path[(log2_n - 1 - j) * lambda..(log2_n - j) * lambda];
        if (lidx >> (log2_n - 1 - j)) & 1 == 1 {
            slot.copy_from_slice(&left);
            hidden = right;
        } else {
            slot.copy_from_slice(&right);
            hidden.copy_from_slice(&left);
        }
        parent.copy_from_slice(&hidden);
    }
    side_channel_toolkit::wipe::wipe(&mut parent);
    side_channel_toolkit::wipe::wipe(&mut left);
    (path, hidden)
}

/// The leaves of repetition `e` but `i_star` from its sibling path
/// (`CT.SmallGGMTree.PartiallyExpand`, Algorithm 23). Public data: the verifier's. Every node of
/// a level but the hidden leaf's ancestor is known, so each level derives whole, as in
/// [`ct_expand`]: the ancestor's children come out wrong, one of them the ancestor below and the
/// other the node of the path, which is then put back. The hidden leaf itself comes out wrong,
/// and no caller reads it. The tree goes into `tree` as in [`ct_expand`], the leaves the last N
/// nodes, whatever the unknown ancestors held before. `scratch` holds at least N/2 nodes.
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
    for j in 1..log2_n {
        let cipher = tweaked_cipher(params, salt, sel::DERIVE, index_identifier(e, j));
        derive_level(&cipher, tree, 1 << j, 1 << (j + 1), lambda, scratch);
        put_back(tree, j + 1);
    }
}

/// Nodes of the big tree derived per batch: their keys and seeds stay in the caches.
const BIG_BATCH: usize = 512;

/// The children of the nodes `ks` of the big tree, each under its own key `TweakSalt(salt, 2, k)`
/// ([`rijndael::encrypt_each`](crate::rijndael::encrypt_each)).
fn derive_big(params: &Params, salt: &[u8], nodes: &mut [u8], ks: &[usize], lambda: usize) {
    let mut keys = vec![0u8; ks.len() * lambda];
    let mut parents = vec![0u8; ks.len() * lambda];
    for (i, &k) in ks.iter().enumerate() {
        tweak_salt_into(
            params,
            salt,
            sel::DERIVE,
            k,
            &mut keys[i * lambda..(i + 1) * lambda],
        );
        parents[i * lambda..(i + 1) * lambda].copy_from_slice(&nodes[k * lambda..(k + 1) * lambda]);
    }
    let mut left = parents.clone();
    crate::rijndael::encrypt_each(lambda, &keys, &mut left);
    xor_psi(&mut left, &parents, lambda);
    for (i, &k) in ks.iter().enumerate() {
        let l = &left[i * lambda..(i + 1) * lambda];
        let p = &parents[i * lambda..(i + 1) * lambda];
        let children = &mut nodes[2 * k * lambda..(2 * k + 2) * lambda];
        children[..lambda].copy_from_slice(l);
        for b in 0..lambda {
            children[lambda + b] = l[b] ^ p[b];
        }
    }
    side_channel_toolkit::wipe::wipe(&mut left);
    side_channel_toolkit::wipe::wipe(&mut parents);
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
    pub(crate) fn expand(params: &Params, salt: &[u8], mseed: &[u8]) -> Self {
        let lambda = params.lambda();
        let (leaves, height, t_open) = Self::shape(params);
        let mut nodes = vec![0u8; 2 * leaves * lambda];
        nodes[lambda..2 * lambda].copy_from_slice(mseed);
        // level by level, so that every parent of a batch is known
        let mut level = 1;
        while level < leaves {
            let ks: Vec<usize> = (level..(2 * level).min(leaves)).collect();
            for batch in ks.chunks(BIG_BATCH) {
                derive_big(params, salt, &mut nodes, batch, lambda);
            }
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

    /// Leaf `i`.
    pub(crate) fn leaf(&self, i: usize) -> &[u8] {
        let k = self.leaf_position(i);
        &self.nodes[k * self.lambda..(k + 1) * self.lambda]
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
        let mut level = 1;
        while level < leaves {
            let ks: Vec<usize> = (level..(2 * level).min(leaves))
                .filter(|&k| known[k])
                .collect();
            for batch in ks.chunks(BIG_BATCH) {
                derive_big(params, salt, &mut tree.nodes, batch, lambda);
            }
            for k in ks {
                known[2 * k] = true;
                known[2 * k + 1] = true;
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
