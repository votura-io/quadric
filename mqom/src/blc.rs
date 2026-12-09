//! The batch line commitment (spec, sections 2.1.3, 2.5.3 and 4.1, `mqom/blc.py`).
//!
//! For each repetition `e`, the N leaf seeds are committed (`SeedCommit`, two blocks each) and
//! expanded into the shares `(x̄_i, ū_i)` (`SeedExpand`). The lines `P_x = x0 + x·X` and
//! `P_u = u0 + u1·X` follow from the sums `Σ raw_i` and `Σ ω_i·raw_i` of the raw shares, which the
//! Gray-code order of the ω_i lets one compute with XORs alone (`BLC.ComputeFolding`,
//! Algorithm 37).

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::ggm::{self, BigTree, index_identifier, sel, tweaked_cipher};
use crate::mq::Lanes;
use crate::params::{Ext, Params, Variant};
use crate::xof::{domain, xof_of_input};

/// No hidden leaf: the signer's call. The hidden leaf is a plain index, so that the loops over the
/// leaves compare initialized words (an `Option`'s payload is undefined when `None`, which
/// Memcheck flags in the branch-free comparison that LLVM emits for AArch64).
const NO_LEAF: usize = usize::MAX;

/// The buffers of the leaves of one commitment or evaluation, reused from repetition to
/// repetition: allocated (zeroed) once, wiped once on drop. Each repetition writes every byte
/// that it reads.
struct LeafBuffers {
    /// The nodes of a correlated tree (2N), the leaves last, or the N leaves gathered from the
    /// big tree (`ot`).
    nodes: wipe::Scratch,
    /// The two halves of the leaf commitments, N·λ bytes each.
    com_left: wipe::Scratch,
    com_right: wipe::Scratch,
    /// The tapes of the leaves, N·(|x| + |u|) bytes.
    raw: wipe::Scratch,
    /// The blocks of one expansion step, N·λ bytes, and the scratch of a tree's levels.
    enc: wipe::Scratch,
    /// The first blocks of the tapes (`ct`) or ψ of the seeds (`ot`), N·λ bytes.
    first: wipe::Scratch,
}

impl LeafBuffers {
    fn new(params: &Params) -> Self {
        let seeds = params.n_evals() * params.lambda();
        let ct = params.variant() == Variant::Ct;
        Self {
            nodes: wipe::Scratch::zeroed(if ct { 2 * seeds } else { seeds }),
            com_left: wipe::Scratch::zeroed(seeds),
            com_right: wipe::Scratch::zeroed(seeds),
            raw: wipe::Scratch::zeroed(params.n_evals() * (params.x_bytes() + params.u_bytes())),
            enc: wipe::Scratch::zeroed(seeds),
            first: wipe::Scratch::zeroed(seeds),
        }
    }
}

/// Where the leaves start in [`LeafBuffers::nodes`]: after the N inner nodes of a correlated
/// tree, at 0 for leaves gathered from the big tree.
const fn first_leaf(params: &Params) -> usize {
    match params.variant() {
        Variant::Ct => params.n_evals() * params.lambda(),
        Variant::Ot { .. } => 0,
    }
}

/// The bytes of the input of `com1[e]`: `XOF_7`'s domain byte, `e`, the salt, the leaf
/// commitments and ∆x.
const fn com1_input_bytes(params: &Params) -> usize {
    2 + params.lambda() + 2 * params.lambda() * params.n_evals() + dx_bytes(params)
}

/// The outputs of one repetition's leaves: the folded shares.
struct Folded {
    /// `Σ_i raw_i`, `|x| + |u|` bytes: `x̄_Acc ‖ ū_Acc`.
    acc: wipe::Scratch,
    /// `x̄_Fold ∈ K^n` and `ū_Fold ∈ K^η`.
    x_fold: wipe::Secret<Vec<u16>>,
    u_fold: wipe::Secret<Vec<u16>>,
    /// The commitment of the hidden leaf, in the verifier's call (`out_ls_com[e]`).
    hidden_slot: usize,
}

/// The bytes of ∆x that `com1[e]` hashes: all but the λ first bits for `ct`, whose correlated
/// trees make them zero, all for `ot`.
const fn dx_bytes(params: &Params) -> usize {
    match params.variant() {
        Variant::Ct => params.x_bytes() - params.lambda(),
        Variant::Ot { .. } => params.x_bytes(),
    }
}

/// `left_i ‖ right_i` for every leaf `i` (`L` = λ bytes each), into `out`: copies of a size known
/// at compile time.
fn interleave<const L: usize>(out: &mut [u8], left: &[u8], right: &[u8]) {
    let (ls, _) = left.as_chunks::<L>();
    let (rs, _) = right.as_chunks::<L>();
    for ((pair, l), r) in out.chunks_exact_mut(2 * L).zip(ls).zip(rs) {
        let (a, b) = pair.split_at_mut(L);
        a.copy_from_slice(l);
        b.copy_from_slice(r);
    }
}

/// The commitments `com1[e]`, in the order of the repetitions, from their whole inputs. Where the
/// processor has AVX2 they are hashed four at a time (the module `keccak4`), so that at
/// most four inputs wait, elsewhere one at a time as they come.
struct Com1Hashes {
    lambda: usize,
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    pending: Vec<wipe::Scratch>,
    /// The inputs hashed, whose buffers the next repetitions take again ([`Com1Hashes::buffer`]).
    free: Vec<wipe::Scratch>,
    out: Vec<Vec<u8>>,
}

impl Com1Hashes {
    fn new(lambda: usize, tau: usize) -> Self {
        Self {
            lambda,
            pending: Vec::with_capacity(4),
            free: Vec::with_capacity(4),
            out: Vec::with_capacity(tau),
        }
    }

    /// A buffer of `len` bytes for the next input, one that a hashed input left if there is one:
    /// every input of a hasher has the same length, and the caller writes all of it.
    fn buffer(&mut self, len: usize) -> wipe::Scratch {
        match self.free.pop() {
            Some(b) if b.len() == len => b,
            _ => wipe::Scratch::zeroed(len),
        }
    }

    /// Hashes the input of the next repetition, now or with three others.
    fn push(&mut self, input: wipe::Scratch) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if crate::keccak4::available() {
            self.pending.push(input);
            if self.pending.len() == 4 {
                self.flush();
            }
            return;
        }
        self.out
            .push(xof_of_input(self.lambda, &input, 2 * self.lambda));
        self.free.push(input);
    }

    /// Hashes the waiting inputs, the last one repeated in the lanes they leave free.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    fn flush(&mut self) {
        let k = self.pending.len();
        if k == 0 {
            return;
        }
        let len = 2 * self.lambda;
        let input = |i: usize| -> &[u8] { &self.pending[i.min(k - 1)] };
        let mut outs = [[0u8; 64]; 4];
        let [o0, o1, o2, o3] = &mut outs;
        crate::keccak4::shake_x4(
            self.lambda,
            [input(0), input(1), input(2), input(3)],
            [
                &mut o0[..len],
                &mut o1[..len],
                &mut o2[..len],
                &mut o3[..len],
            ],
        );
        self.out.extend(outs[..k].iter().map(|o| o[..len].to_vec()));
        self.free.append(&mut self.pending);
    }

    /// The commitments of every repetition pushed.
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(unused_mut)
    )]
    fn finish(mut self) -> Vec<Vec<u8>> {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        self.flush();
        self.out
    }
}

/// Commits and expands the leaves of repetition `e`, which `bufs.nodes` holds from
/// [`first_leaf`] on, writes the input of `com1[e]` (`Hash_7(e, salt, ls_com[e], …)`) up to ∆x
/// into `com1`, and folds the shares (`BLC.ConvertToLine`, Algorithm 38, and
/// `BLC.ConvertToLineEvaluation`, Algorithm 12). The commitment of the hidden leaf `hidden` (or
/// [`NO_LEAF`]) is `hidden_com`.
fn process_leaves(
    params: &Params,
    salt: &[u8],
    e: usize,
    hidden: usize,
    hidden_com: Option<&[u8]>,
    bufs: &mut LeafBuffers,
    com1: &mut [u8],
) -> Folded {
    let lambda = params.lambda();
    let n_leaves = params.n_evals();
    let (x_bytes, u_bytes) = (params.x_bytes(), params.u_bytes());
    let raw_bytes = x_bytes + u_bytes;
    let seeds = &bufs.nodes[first_leaf(params)..first_leaf(params) + n_leaves * lambda];

    // the seed commitments, two blocks per leaf
    let left = tweaked_cipher(params, salt, sel::COMMIT_LEFT, e);
    let right = tweaked_cipher(params, salt, sel::COMMIT_RIGHT, e);
    ggm::encrypt_ff(&left, seeds, &mut bufs.com_left);
    ggm::encrypt_ff(&right, seeds, &mut bufs.com_right);
    let prefix = 2 + lambda;
    com1[0] = domain::COM1;
    com1[1] = e as u8;
    com1[2..prefix].copy_from_slice(salt);
    let leaf_coms = &mut com1[prefix..prefix + 2 * lambda * n_leaves];
    match lambda {
        16 => interleave::<16>(leaf_coms, &bufs.com_left, &bufs.com_right),
        24 => interleave::<24>(leaf_coms, &bufs.com_left, &bufs.com_right),
        32 => interleave::<32>(leaf_coms, &bufs.com_left, &bufs.com_right),
        _ => unreachable!("λ of 16, 24 or 32 bytes"),
    }
    if hidden != NO_LEAF {
        let at = prefix + 2 * lambda * hidden;
        com1[at..at + 2 * lambda]
            .copy_from_slice(hidden_com.expect("the hidden leaf's commitment"));
    }

    // the expansion of every leaf, block by block under one key per block index
    expand_leaves(
        params,
        salt,
        e,
        seeds,
        raw_bytes,
        &mut bufs.raw,
        &mut bufs.enc,
        &mut bufs.first,
    );
    let raw = &bufs.raw;

    // the folding (Algorithm 37), the hidden leaf's tape being zero
    let log2_n = params.log2_n() as usize;
    let mut acc = wipe::Scratch::zeroed(raw_bytes);
    let mut fd = wipe::Scratch::zeroed(log2_n * raw_bytes);
    for i in 0..n_leaves {
        if i != hidden {
            for (a, r) in acc.iter_mut().zip(&raw[i * raw_bytes..(i + 1) * raw_bytes]) {
                *a ^= r;
            }
        }
        // p_i, the bit in which ω_i and ω_{i+1} differ (ω_N = 0)
        let p = if i + 1 == n_leaves {
            log2_n - 1
        } else {
            (i + 1).trailing_zeros() as usize
        };
        for (f, a) in fd[p * raw_bytes..(p + 1) * raw_bytes]
            .iter_mut()
            .zip(acc.iter())
        {
            *f ^= a;
        }
    }
    let (ext, base, n, eta) = (params.ext(), params.base(), params.n(), params.eta());
    let mut x_fold = wipe::Secret::new(vec![0u16; n]);
    let mut u_fold = wipe::Secret::new(vec![0u16; eta]);
    for j in 0..log2_n {
        let basis = 1u16 << j;
        let fdj = &fd[j * raw_bytes..(j + 1) * raw_bytes];
        for k in 0..n {
            x_fold[k] ^= ext.mul(basis, base.lift(base.get(fdj, k)));
        }
        for k in 0..eta {
            u_fold[k] ^= ext.mul(basis, ext.get(&fdj[x_bytes..], k));
        }
    }
    Folded {
        acc,
        x_fold,
        u_fold,
        hidden_slot: hidden,
    }
}

/// `SeedExpand(salt, e, lseed[i], raw_bytes)` for every leaf (Algorithms 34 and 35): `N` tapes
/// of `raw_bytes` bytes into `raw`. `enc` holds the blocks of a step, and `first` (N·λ bytes) the
/// first blocks of the tapes for `ct` or ψ of the seeds for `ot`.
#[allow(clippy::too_many_arguments)]
fn expand_leaves(
    params: &Params,
    salt: &[u8],
    e: usize,
    seeds: &[u8],
    raw_bytes: usize,
    raw: &mut [u8],
    enc: &mut [u8],
    first: &mut [u8],
) {
    let lambda = params.lambda();
    let n_leaves = seeds.len() / lambda;
    let blocks = raw_bytes.div_ceil(lambda);
    let correlated = params.variant() == Variant::Ct;
    let enc = &mut enc[..seeds.len()];
    let first = &mut first[..seeds.len()];
    if !correlated {
        ggm::psi(seeds, first, lambda);
    }
    for b in 0..blocks {
        let cipher = tweaked_cipher(params, salt, sel::EXPAND, index_identifier(e, b));
        enc.copy_from_slice(seeds);
        cipher.encrypt_blocks(enc);
        if correlated {
            // the tape is seed ‖ (Enc_1(seed) ⊕ Enc_0(seed)) ‖ …: its λ first bytes are the seed
            if b == 0 {
                first.copy_from_slice(enc);
                enc.copy_from_slice(seeds);
            } else {
                for (x, f) in enc.iter_mut().zip(first.iter()) {
                    *x ^= f;
                }
            }
        } else {
            // the tape is ‖_b (Enc_b(seed) ⊕ ψ(seed)), ψ in `first`
            for (x, p) in enc.iter_mut().zip(first.iter()) {
                *x ^= p;
            }
        }
        let len = lambda.min(raw_bytes - b * lambda);
        for i in 0..n_leaves {
            raw[i * raw_bytes + b * lambda..][..len].copy_from_slice(&enc[i * lambda..][..len]);
        }
    }
}

/// What signing keeps between the commitment and the opening (the memory-optimized opening key
/// of section 4.2): the salt, the master seed, δ, the auxiliary values ∆x, and for `ot` the tree.
pub(crate) struct Key {
    salt: Vec<u8>,
    mseed: wipe::Secret<Vec<u8>>,
    delta: wipe::Secret<Vec<u8>>,
    /// `∆x[e]` serialized, τ of them.
    delta_x: Vec<Vec<u8>>,
    tree: Option<BigTree>,
}

impl Key {
    /// The auxiliary values ∆x go into the signature (`ctgrind`).
    pub(crate) fn declassify_delta_x(&mut self) {
        for dx in &mut self.delta_x {
            side_channel_toolkit::ctgrind::public(&mut dx[..]);
        }
    }
}

/// The commitment's outputs for the PIOP.
pub(crate) struct Commitment {
    /// `com1[e]`, 2λ bytes each.
    pub(crate) com1: Vec<Vec<u8>>,
    /// `x0[e] ∈ K^n` in τ lanes.
    pub(crate) x0: Lanes,
    /// `u0[e]`, `u1[e] ∈ K^η`.
    pub(crate) u0: Vec<wipe::Secret<Vec<u16>>>,
    pub(crate) u1: Vec<wipe::Secret<Vec<u16>>>,
    pub(crate) key: Key,
}

/// `BLC.Commit(mseed, salt, x)` (Algorithms 13 and 14).
pub(crate) fn commit(params: &Params, mseed: &[u8], salt: &[u8], x: &[u8]) -> Commitment {
    let (lambda, tau, n_leaves) = (params.lambda(), params.tau(), params.n_evals());
    let (ext, n, eta) = (params.ext(), params.n(), params.eta());
    let x_bytes = params.x_bytes();
    let delta = wipe::Secret::new(x[..lambda].to_vec());
    let tree = match params.variant() {
        Variant::Ct => None,
        Variant::Ot { .. } => Some(BigTree::expand(params, salt, mseed)),
    };
    let mut x0 = Lanes::zeroed(ext, n, tau);
    let mut com1 = Com1Hashes::new(lambda, tau);
    let mut bufs = LeafBuffers::new(params);
    let (mut u0, mut u1) = (Vec::with_capacity(tau), Vec::with_capacity(tau));
    let mut delta_x = Vec::with_capacity(tau);
    for e in 0..tau {
        // the leaves: the last N nodes of the correlated tree, or gathered from the big tree
        match &tree {
            None => {
                ggm::ct_expand(
                    params,
                    salt,
                    mseed,
                    e,
                    &delta,
                    &mut bufs.nodes,
                    &mut bufs.enc,
                );
            }
            Some(tree) => {
                for i in 0..n_leaves {
                    bufs.nodes[i * lambda..(i + 1) * lambda]
                        .copy_from_slice(tree.leaf(tau * i + e));
                }
            }
        }
        let mut input = com1.buffer(com1_input_bytes(params));
        let folded = process_leaves(params, salt, e, NO_LEAF, None, &mut bufs, &mut input);
        // ∆x[e] = x − x̄_Acc, public once signed
        let mut dx: Vec<u8> = x
            .iter()
            .zip(&folded.acc[..x_bytes])
            .map(|(a, b)| a ^ b)
            .collect();
        if params.variant() == Variant::Ct {
            debug_assert!(dx[..lambda].iter().all(|&b| b == 0), "correlated trees");
            dx.drain(..lambda);
        }
        let at = input.len() - dx.len();
        input[at..].copy_from_slice(&dx);
        com1.push(input);
        delta_x.push(dx);
        for k in 0..n {
            x0.set(k, e, folded.x_fold[k]);
        }
        u0.push(wipe::Secret::new(folded.u_fold.to_vec()));
        let mut u1e = wipe::Secret::new(vec![0u16; eta]);
        for k in 0..eta {
            u1e[k] = ext.get(&folded.acc[x_bytes..], k);
        }
        u1.push(u1e);
    }
    Commitment {
        com1: com1.finish(),
        x0,
        u0,
        u1,
        key: Key {
            salt: salt.to_vec(),
            mseed: wipe::Secret::new(mseed.to_vec()),
            delta,
            delta_x,
            tree,
        },
    }
}

/// `BLC.IsValidChallenge(i*)` (Algorithms 15 and 16).
pub(crate) fn is_valid_challenge(params: &Params, i_star: &[usize]) -> bool {
    match params.variant() {
        Variant::Ct => true,
        Variant::Ot { .. } => BigTree::is_valid_challenge(params, i_star),
    }
}

/// `BLC.Open(key, i*, α1)` (Algorithms 39 and 41): the opening, with the hidden leaf
/// commitments recomputed from the hidden leaves.
pub(crate) fn open(params: &Params, key: &Key, i_star: &[usize], alpha1: &[Vec<u8>]) -> Vec<u8> {
    let (lambda, tau) = (params.lambda(), params.tau());
    let salt = &key.salt;
    let commit_leaf = |e: usize, leaf: &[u8]| -> Vec<u8> {
        let mut com = vec![0u8; 2 * lambda];
        let left = tweaked_cipher(params, salt, sel::COMMIT_LEFT, e);
        let right = tweaked_cipher(params, salt, sel::COMMIT_RIGHT, e);
        ggm::encrypt_ff(&left, leaf, &mut com[..lambda]);
        ggm::encrypt_ff(&right, leaf, &mut com[lambda..]);
        com
    };
    let mut out = Vec::with_capacity(params.opening_bytes());
    match &key.tree {
        None => {
            for e in 0..tau {
                let (path, mut hidden) =
                    ggm::ct_open(params, salt, &key.mseed, e, &key.delta, i_star[e]);
                out.extend_from_slice(&path);
                out.extend_from_slice(&commit_leaf(e, &hidden));
                out.extend_from_slice(&key.delta_x[e]);
                out.extend_from_slice(&alpha1[e]);
                wipe::wipe_vec(&mut hidden);
            }
        }
        Some(tree) => {
            out.extend_from_slice(&tree.open(&ggm::hidden_leaf_indexes(params, i_star)));
            for (e, &i) in i_star.iter().enumerate() {
                out.extend_from_slice(&commit_leaf(e, tree.leaf(tau * i + e)));
            }
            for dx in &key.delta_x {
                out.extend_from_slice(dx);
            }
            for a in alpha1 {
                out.extend_from_slice(a);
            }
        }
    }
    debug_assert_eq!(out.len(), params.opening_bytes());
    out
}

/// The verifier's view of one repetition.
pub(crate) struct Evaluation {
    /// `com1[e]`, 2λ bytes.
    pub(crate) com1: Vec<u8>,
    /// `P_x(r) ∈ K^n` and `P_u(r) ∈ K^η` at `r = ω_{i*[e]}`.
    pub(crate) x_eval: Vec<u16>,
    pub(crate) u_eval: Vec<u16>,
    /// `α1[e]`, serialized.
    pub(crate) alpha1: Vec<u8>,
}

/// `BLC.Eval(salt, opening, i*)` (Algorithms 19 and 20). The opening has the right length.
pub(crate) fn eval(
    params: &Params,
    salt: &[u8],
    opening: &[u8],
    i_star: &[usize],
) -> Vec<Evaluation> {
    let (lambda, tau, n_leaves) = (params.lambda(), params.tau(), params.n_evals());
    let (x_bytes, u_bytes) = (params.x_bytes(), params.u_bytes());
    let mut out = Vec::with_capacity(tau);
    let mut com1 = Com1Hashes::new(lambda, tau);
    let mut bufs = LeafBuffers::new(params);
    match params.variant() {
        Variant::Ct => {
            let path_bytes = params.log2_n() as usize * lambda;
            let chunk = path_bytes + 2 * lambda + x_bytes - lambda + u_bytes;
            for e in 0..tau {
                let c = &opening[e * chunk..(e + 1) * chunk];
                let (path, rest) = c.split_at(path_bytes);
                let (hidden_com, rest) = rest.split_at(2 * lambda);
                let (dx_part, alpha1) = rest.split_at(x_bytes - lambda);
                ggm::ct_partially_expand(
                    params,
                    salt,
                    path,
                    e,
                    i_star[e],
                    &mut bufs.nodes,
                    &mut bufs.enc,
                );
                let mut dx = vec![0u8; lambda];
                dx.extend_from_slice(dx_part);
                out.push(evaluate(
                    params, salt, e, &mut bufs, &mut com1, i_star[e], hidden_com, &dx, dx_part,
                    alpha1,
                ));
            }
        }
        Variant::Ot { t_open } => {
            let (path, rest) = opening.split_at(t_open * lambda);
            let (hidden_coms, rest) = rest.split_at(tau * 2 * lambda);
            let (dxs, alphas) = rest.split_at(tau * x_bytes);
            let hidden = ggm::hidden_leaf_indexes(params, i_star);
            let (tree, _) = BigTree::partially_expand(params, salt, path, &hidden);
            for e in 0..tau {
                for i in 0..n_leaves {
                    bufs.nodes[i * lambda..(i + 1) * lambda]
                        .copy_from_slice(tree.leaf(tau * i + e));
                }
                let dx = &dxs[e * x_bytes..(e + 1) * x_bytes];
                out.push(evaluate(
                    params,
                    salt,
                    e,
                    &mut bufs,
                    &mut com1,
                    i_star[e],
                    &hidden_coms[e * 2 * lambda..(e + 1) * 2 * lambda],
                    dx,
                    dx,
                    &alphas[e * u_bytes..(e + 1) * u_bytes],
                ));
            }
        }
    }
    for (evaluation, c) in out.iter_mut().zip(com1.finish()) {
        evaluation.com1 = c;
    }
    out
}

/// One repetition of `BLC.Eval`: the evaluations at `ω_{i*}`. The input of the commitment goes to
/// `com1`, whose hash the caller writes into the evaluation.
#[allow(clippy::too_many_arguments)]
fn evaluate(
    params: &Params,
    salt: &[u8],
    e: usize,
    bufs: &mut LeafBuffers,
    com1: &mut Com1Hashes,
    i_star: usize,
    hidden_com: &[u8],
    dx: &[u8],
    dx_hashed: &[u8],
    alpha1: &[u8],
) -> Evaluation {
    let (ext, base, n, eta) = (params.ext(), params.base(), params.n(), params.eta());
    let x_bytes = params.x_bytes();
    let mut input = com1.buffer(com1_input_bytes(params));
    let folded = process_leaves(params, salt, e, i_star, Some(hidden_com), bufs, &mut input);
    debug_assert_eq!(folded.hidden_slot, i_star);
    let at = input.len() - dx_hashed.len();
    input[at..].copy_from_slice(dx_hashed);
    com1.push(input);
    let r = Ext::omega(i_star);
    // P_x(r) = (∆x + x̄_Acc)·r − x̄_Fold, P_u(r) = ū_Acc·r − ū_Fold
    let x_eval = (0..n)
        .map(|k| {
            let v = base.get(dx, k) ^ base.get(&folded.acc[..x_bytes], k);
            ext.mul(base.lift(v), r) ^ folded.x_fold[k]
        })
        .collect();
    let u_eval = (0..eta)
        .map(|k| ext.mul(ext.get(&folded.acc[x_bytes..], k), r) ^ folded.u_fold[k])
        .collect();
    Evaluation {
        com1: Vec::new(),
        x_eval,
        u_eval,
        alpha1: alpha1.to_vec(),
    }
}
