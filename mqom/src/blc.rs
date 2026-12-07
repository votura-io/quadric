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
use crate::xof::{Xof, domain};

/// The leaf seeds of one repetition, `N·λ` bytes, and which are known (the verifier's hidden
/// leaf is not).
struct Leaves<'a> {
    seeds: &'a [u8],
    /// The hidden leaf, or [`NO_LEAF`]: a plain index, so that the loops over the leaves compare
    /// initialized words (an `Option`'s payload is undefined when `None`, which Memcheck flags
    /// in the branch-free comparison that LLVM emits for AArch64).
    hidden: usize,
}

/// No hidden leaf: the signer's call.
const NO_LEAF: usize = usize::MAX;

/// The outputs of one repetition's leaves: the hash state of `com1[e]` after the leaf
/// commitments, and the folded shares.
struct Folded {
    com1: Xof,
    /// `Σ_i raw_i`, `|x| + |u|` bytes: `x̄_Acc ‖ ū_Acc`.
    acc: wipe::Secret<Vec<u8>>,
    /// `x̄_Fold ∈ K^n` and `ū_Fold ∈ K^η`.
    x_fold: wipe::Secret<Vec<u16>>,
    u_fold: wipe::Secret<Vec<u16>>,
    /// The commitment of the hidden leaf, in the verifier's call (`out_ls_com[e]`).
    hidden_slot: usize,
}

/// Commits and expands the leaves of repetition `e`, absorbs the commitments into `com1[e]`
/// (`Hash_7(e, salt, ls_com[e], …)`) and folds the shares (`BLC.ConvertToLine`, Algorithm 38,
/// and `BLC.ConvertToLineEvaluation`, Algorithm 12). The commitment of a hidden leaf is
/// `hidden_com`.
fn process_leaves(
    params: &Params,
    salt: &[u8],
    e: usize,
    leaves: &Leaves<'_>,
    hidden_com: Option<&[u8]>,
) -> Folded {
    let lambda = params.lambda();
    let n_leaves = params.n_evals();
    let (x_bytes, u_bytes) = (params.x_bytes(), params.u_bytes());
    let raw_bytes = x_bytes + u_bytes;

    // the seed commitments, two blocks per leaf
    let left = tweaked_cipher(params, salt, sel::COMMIT_LEFT, e);
    let right = tweaked_cipher(params, salt, sel::COMMIT_RIGHT, e);
    let mut com_left = wipe::Secret::new(vec![0u8; n_leaves * lambda]);
    let mut com_right = wipe::Secret::new(vec![0u8; n_leaves * lambda]);
    ggm::encrypt_ff(&left, leaves.seeds, &mut com_left);
    ggm::encrypt_ff(&right, leaves.seeds, &mut com_right);
    let mut com1 = Xof::new(lambda, domain::COM1);
    com1.update(&[e as u8]);
    com1.update(salt);
    for i in 0..n_leaves {
        if i == leaves.hidden {
            com1.update(hidden_com.expect("the hidden leaf's commitment"));
        } else {
            com1.update(&com_left[i * lambda..(i + 1) * lambda]);
            com1.update(&com_right[i * lambda..(i + 1) * lambda]);
        }
    }
    drop((com_left, com_right));

    // the expansion of every leaf, block by block under one key per block index
    let raw = expand_leaves(params, salt, e, leaves.seeds, raw_bytes);

    // the folding (Algorithm 37), the hidden leaf's tape being zero
    let log2_n = params.log2_n() as usize;
    let mut acc = wipe::Secret::new(vec![0u8; raw_bytes]);
    let mut fd = wipe::Secret::new(vec![0u8; log2_n * raw_bytes]);
    for i in 0..n_leaves {
        if i != leaves.hidden {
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
    drop(raw);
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
        com1,
        acc,
        x_fold,
        u_fold,
        hidden_slot: leaves.hidden,
    }
}

/// `SeedExpand(salt, e, lseed[i], raw_bytes)` for every leaf (Algorithms 34 and 35), `N` tapes
/// of `raw_bytes` bytes.
fn expand_leaves(
    params: &Params,
    salt: &[u8],
    e: usize,
    seeds: &[u8],
    raw_bytes: usize,
) -> wipe::Secret<Vec<u8>> {
    let lambda = params.lambda();
    let n_leaves = seeds.len() / lambda;
    let blocks = raw_bytes.div_ceil(lambda);
    let mut raw = wipe::Secret::new(vec![0u8; n_leaves * raw_bytes]);
    let mut enc = wipe::Secret::new(vec![0u8; seeds.len()]);
    let mut first = wipe::Secret::new(vec![0u8; seeds.len()]);
    let correlated = params.variant() == Variant::Ct;
    let mut psi = wipe::Secret::new(vec![0u8; if correlated { 0 } else { seeds.len() }]);
    if !correlated {
        ggm::psi(seeds, &mut psi, lambda);
    }
    for b in 0..blocks {
        let cipher = tweaked_cipher(params, salt, sel::EXPAND, index_identifier(e, b));
        enc.copy_from_slice(seeds);
        cipher.encrypt_blocks(&mut enc);
        if correlated {
            // the tape is seed ‖ (Enc_1(seed) ⊕ Enc_0(seed)) ‖ …: its λ first bytes are the seed
            if b == 0 {
                first.copy_from_slice(&enc);
                enc.copy_from_slice(seeds);
            } else {
                for (x, f) in enc.iter_mut().zip(first.iter()) {
                    *x ^= f;
                }
            }
        } else {
            // the tape is ‖_b (Enc_b(seed) ⊕ ψ(seed))
            for (x, p) in enc.iter_mut().zip(psi.iter()) {
                *x ^= p;
            }
        }
        let len = lambda.min(raw_bytes - b * lambda);
        for i in 0..n_leaves {
            raw[i * raw_bytes + b * lambda..][..len].copy_from_slice(&enc[i * lambda..][..len]);
        }
    }
    raw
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
    let mut com1 = Vec::with_capacity(tau);
    let (mut u0, mut u1) = (Vec::with_capacity(tau), Vec::with_capacity(tau));
    let mut delta_x = Vec::with_capacity(tau);
    for e in 0..tau {
        let seeds = match &tree {
            None => {
                let mut t = ggm::ct_expand(params, salt, mseed, e, &delta);
                let leaves = t.split_off(n_leaves * lambda);
                wipe::wipe_vec(&mut t);
                wipe::Secret::new(leaves)
            }
            Some(tree) => {
                let mut leaves = wipe::Secret::new(vec![0u8; n_leaves * lambda]);
                for i in 0..n_leaves {
                    leaves[i * lambda..(i + 1) * lambda].copy_from_slice(tree.leaf(tau * i + e));
                }
                leaves
            }
        };
        let folded = process_leaves(
            params,
            salt,
            e,
            &Leaves {
                seeds: &seeds,
                hidden: NO_LEAF,
            },
            None,
        );
        // ∆x[e] = x − x̄_Acc, public once signed
        let mut dx: Vec<u8> = x
            .iter()
            .zip(&folded.acc[..x_bytes])
            .map(|(a, b)| a ^ b)
            .collect();
        let mut com = folded.com1;
        match params.variant() {
            Variant::Ct => {
                debug_assert!(dx[..lambda].iter().all(|&b| b == 0), "correlated trees");
                com.update(&dx[lambda..]);
                dx.drain(..lambda);
            }
            Variant::Ot { .. } => com.update(&dx),
        }
        com1.push(com.finalize(2 * lambda));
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
        com1,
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
    match params.variant() {
        Variant::Ct => {
            let path_bytes = params.log2_n() as usize * lambda;
            let chunk = path_bytes + 2 * lambda + x_bytes - lambda + u_bytes;
            for e in 0..tau {
                let c = &opening[e * chunk..(e + 1) * chunk];
                let (path, rest) = c.split_at(path_bytes);
                let (hidden_com, rest) = rest.split_at(2 * lambda);
                let (dx_part, alpha1) = rest.split_at(x_bytes - lambda);
                let seeds = ggm::ct_partially_expand(params, salt, path, e, i_star[e]);
                let mut dx = vec![0u8; lambda];
                dx.extend_from_slice(dx_part);
                out.push(evaluate(
                    params, salt, e, &seeds, i_star[e], hidden_com, &dx, dx_part, alpha1,
                ));
            }
        }
        Variant::Ot { t_open } => {
            let (path, rest) = opening.split_at(t_open * lambda);
            let (hidden_coms, rest) = rest.split_at(tau * 2 * lambda);
            let (dxs, alphas) = rest.split_at(tau * x_bytes);
            let hidden = ggm::hidden_leaf_indexes(params, i_star);
            let (tree, _) = BigTree::partially_expand(params, salt, path, &hidden);
            let mut seeds = vec![0u8; n_leaves * lambda];
            for e in 0..tau {
                for i in 0..n_leaves {
                    seeds[i * lambda..(i + 1) * lambda].copy_from_slice(tree.leaf(tau * i + e));
                }
                let dx = &dxs[e * x_bytes..(e + 1) * x_bytes];
                out.push(evaluate(
                    params,
                    salt,
                    e,
                    &seeds,
                    i_star[e],
                    &hidden_coms[e * 2 * lambda..(e + 1) * 2 * lambda],
                    dx,
                    dx,
                    &alphas[e * u_bytes..(e + 1) * u_bytes],
                ));
            }
        }
    }
    out
}

/// One repetition of `BLC.Eval`: the commitment and the evaluations at `ω_{i*}`.
#[allow(clippy::too_many_arguments)]
fn evaluate(
    params: &Params,
    salt: &[u8],
    e: usize,
    seeds: &[u8],
    i_star: usize,
    hidden_com: &[u8],
    dx: &[u8],
    dx_hashed: &[u8],
    alpha1: &[u8],
) -> Evaluation {
    let (ext, base, n, eta) = (params.ext(), params.base(), params.n(), params.eta());
    let x_bytes = params.x_bytes();
    let folded = process_leaves(
        params,
        salt,
        e,
        &Leaves {
            seeds,
            hidden: i_star,
        },
        Some(hidden_com),
    );
    debug_assert_eq!(folded.hidden_slot, i_star);
    let mut com = folded.com1;
    com.update(dx_hashed);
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
        com1: com.finalize(2 * params.lambda()),
        x_eval,
        u_eval,
        alpha1: alpha1.to_vec(),
    }
}
