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

use crate::field::{lift16, mul8, mul16, xtime};
use crate::ggm::{self, BigTree, index_identifier, sel, tweaked_cipher};
use crate::mq::Lanes;
use crate::params::{Base, Ext, Params, Variant};
use crate::rijndael::Cipher;
use crate::xof::domain;
#[cfg(not(quadric_mqom_memory = "low"))]
use crate::xof::xof_of_input;

/// No hidden leaf: the signer's call. The hidden leaf is a plain index, so that the loops over the
/// leaves compare initialized words (an `Option`'s payload is undefined when `None`, which
/// Memcheck flags in the branch-free comparison that LLVM emits for AArch64).
const NO_LEAF: usize = usize::MAX;

/// The leaves committed, expanded and folded together (`process_leaves`): their blocks under one
/// key are in flight together on the AES instructions, and their tape blocks are folded while
/// they are in the first-level cache, so that no tape is ever stored whole.
const GROUP: usize = 32;

/// The buffers of the leaves of one commitment or evaluation, reused from repetition to
/// repetition: allocated (zeroed) once, wiped once on drop. Each repetition writes every byte
/// that it reads.
#[cfg(not(quadric_mqom_memory = "low"))]
struct LeafBuffers {
    /// The nodes of a correlated tree (2N), the leaves last, or the N leaves gathered from the
    /// big tree (`ot`).
    nodes: wipe::Scratch,
    /// The scratch of a tree's levels, [`ggm::level_scratch`] bytes.
    enc: wipe::Scratch,
    /// The blocks of a group of leaves under one key, [`GROUP`]·λ bytes.
    cur: wipe::Scratch,
    /// `Enc_0` of a group's seeds (`ct`) or their ψ (`ot`), [`GROUP`]·λ bytes.
    base: wipe::Scratch,
    /// `Σ raw_i` and the Gray-code buckets of the folding, `(1 + log2 N)·(|x| + |u|)` bytes.
    fold: wipe::Scratch,
}

#[cfg(not(quadric_mqom_memory = "low"))]
impl LeafBuffers {
    fn new(params: &Params) -> Self {
        let seeds = params.n_evals() * params.lambda();
        let ct = params.variant() == Variant::Ct;
        let group = GROUP.min(params.n_evals()) * params.lambda();
        let raw_bytes = params.x_bytes() + params.u_bytes();
        Self {
            nodes: wipe::Scratch::zeroed(if ct { 2 * seeds } else { seeds }),
            enc: wipe::Scratch::zeroed(ggm::level_scratch(params)),
            cur: wipe::Scratch::zeroed(group),
            base: wipe::Scratch::zeroed(group),
            fold: wipe::Scratch::zeroed((1 + params.log2_n() as usize) * raw_bytes),
        }
    }
}

/// Where the leaves start in [`LeafBuffers::nodes`]: after the N inner nodes of a correlated
/// tree, at 0 for leaves gathered from the big tree.
#[cfg(not(quadric_mqom_memory = "low"))]
const fn first_leaf(params: &Params) -> usize {
    match params.variant() {
        Variant::Ct => params.n_evals() * params.lambda(),
        Variant::Ot { .. } => 0,
    }
}

/// The bytes of the input of `com1[e]`: `XOF_7`'s domain byte, `e`, the salt, the leaf
/// commitments and ∆x.
#[cfg(not(quadric_mqom_memory = "low"))]
const fn com1_input_bytes(params: &Params) -> usize {
    2 + params.lambda() + 2 * params.lambda() * params.n_evals() + dx_bytes(params)
}

/// The bytes of the largest buffers of [`commit`] and [`eval`] that live together, a lower bound
/// of their heap: the nodes of a correlated tree, or the leaves gathered from the big tree and the
/// big tree ([`tree_bytes`]), and the inputs of one call of the hashes of `com1` ([`Com1Hashes`]).
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    target_os = "linux",
    target_env = "gnu"
))]
pub(crate) fn heap_bytes(params: &Params) -> usize {
    let seeds = params.n_evals() * params.lambda();
    let leaves = match params.variant() {
        Variant::Ct => 2 * seeds,
        Variant::Ot { .. } => seeds,
    };
    leaves + tree_bytes(params) + com1_width() * com1_input_bytes(params)
}

/// The bytes of the big tree (`ot`, 2τN nodes), which signing keeps until the opening, or 0.
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    target_os = "linux",
    target_env = "gnu"
))]
pub(crate) fn tree_bytes(params: &Params) -> usize {
    match params.variant() {
        Variant::Ct => 0,
        Variant::Ot { .. } => 2 * params.tau() * params.n_evals() * params.lambda(),
    }
}

/// The outputs of one repetition's leaves: the folded shares.
pub(crate) struct Folded {
    /// `Σ_i raw_i`, `|x| + |u|` bytes: `x̄_Acc ‖ ū_Acc`.
    pub(crate) acc: wipe::Scratch,
    /// `x̄_Fold ∈ K^n` and `ū_Fold ∈ K^η`.
    pub(crate) x_fold: wipe::SecretVec<u16>,
    pub(crate) u_fold: wipe::SecretVec<u16>,
    /// The commitment of the hidden leaf, in the verifier's call (`out_ls_com[e]`).
    hidden_slot: usize,
}

/// The bytes of ∆x that `com1[e]` hashes: all but the λ first bits for `ct`, whose correlated
/// trees make them zero, all for `ot`.
#[cfg(not(quadric_mqom_memory = "low"))]
const fn dx_bytes(params: &Params) -> usize {
    match params.variant() {
        Variant::Ct => params.x_bytes() - params.lambda(),
        Variant::Ot { .. } => params.x_bytes(),
    }
}

/// The commitments `com1[e]`, in the order of the repetitions, from their whole inputs. Where the
/// processor has AVX2 they are hashed four at a time (the module `keccak4`), where it has the
/// SHA-3 instructions of AArch64 two at a time (the module `keccak2`), so that at most that many
/// inputs wait, elsewhere one at a time as they come.
#[cfg(not(quadric_mqom_memory = "low"))]
struct Com1Hashes {
    lambda: usize,
    /// How many inputs one call hashes: 4, 2 or 1.
    width: usize,
    pending: Vec<wipe::Scratch>,
    /// The inputs hashed, whose buffers the next repetitions take again ([`Com1Hashes::buffer`]).
    free: Vec<wipe::Scratch>,
    out: Vec<Vec<u8>>,
}

/// How many commitments `com1[e]` one call of the sponge hashes on this processor.
#[cfg(not(quadric_mqom_memory = "low"))]
fn com1_width() -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::x86::proof::Avx2::detect().is_some() {
        return 4;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if crate::keccak2::proof::Sha3::detect().is_some() {
        return 2;
    }
    1
}

#[cfg(not(quadric_mqom_memory = "low"))]
impl Com1Hashes {
    fn new(lambda: usize, tau: usize) -> Self {
        let width = com1_width();
        Self {
            lambda,
            width,
            pending: Vec::with_capacity(width),
            free: Vec::with_capacity(width),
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

    /// Hashes the input of the next repetition, now or with the others of its call.
    fn push(&mut self, input: wipe::Scratch) {
        self.pending.push(input);
        if self.pending.len() == self.width {
            self.flush();
        }
    }

    /// Hashes the waiting inputs, the last one repeated in the lanes they leave free.
    fn flush(&mut self) {
        let k = self.pending.len();
        if k == 0 {
            return;
        }
        let len = 2 * self.lambda;
        let input = |i: usize| -> &[u8] { &self.pending[i.min(k - 1)] };
        let mut outs = [[0u8; 64]; 4];
        match self.width {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            4 => {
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
            }
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            2 => {
                let [o0, o1, _, _] = &mut outs;
                crate::keccak2::shake_x2(
                    self.lambda,
                    [input(0), input(1)],
                    [&mut o0[..len], &mut o1[..len]],
                );
            }
            _ => {
                let h = xof_of_input(self.lambda, input(0), len);
                outs[0][..len].copy_from_slice(&h);
            }
        }
        self.out.extend(outs[..k].iter().map(|o| o[..len].to_vec()));
        self.free.append(&mut self.pending);
    }

    /// The commitments of every repetition pushed.
    fn finish(mut self) -> Vec<Vec<u8>> {
        self.flush();
        self.out
    }
}

/// The Gray-code bucket of leaf `i` in the folding (Algorithm 37): the bit in which `ω_i` and
/// `ω_{i+1}` differ, `ω_N` being 0.
const fn gray_bucket(i: usize, n_leaves: usize, log2_n: usize) -> usize {
    if i + 1 == n_leaves {
        log2_n - 1
    } else {
        (i + 1).trailing_zeros() as usize
    }
}

/// `dst ⊕= src`, byte by byte over the shorter length. On x86-64 and x86 by 64-bit words in
/// general registers ([`crate::xor::xor_in`]): a chain of loads, XORs and stores, which the
/// compiler may vectorize with `XORPS`, outside Intel's list.
#[inline]
fn xor_into(dst: &mut [u8], src: &[u8]) {
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "x86"
    ))]
    {
        let n = dst.len().min(src.len());
        crate::xor::xor_in(&mut dst[..n], &src[..n]);
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "x86"
    )))]
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// Block `i` of `half` (`L` = λ bytes each) into its half of leaf `i`'s commitment in `coms`
/// (`left_i ‖ right_i`, the right half at `off` = λ): copies of a size known at compile time.
fn place_half<const L: usize>(coms: &mut [u8], half: &[u8], off: usize) {
    let (blocks, _) = half.as_chunks::<L>();
    for (pair, block) in coms.chunks_exact_mut(2 * L).zip(blocks) {
        pair[off..off + L].copy_from_slice(block);
    }
}

/// `(1 << j)·lift(ρᵇ)` for the four bits `b` of a nibble, `J` buckets `j`: the images in x̄_Fold of
/// the bits of a coordinate of bucket j (GF(16)), public constants, in K = GF(2¹⁶) or GF(256).
const fn fold_constants<const J: usize>(wide: bool) -> [[u16; 4]; J] {
    let mut t = [[0u16; 4]; J];
    let mut j = 0;
    while j < J {
        let mut b = 0;
        while b < 4 {
            let l = lift16(1 << b);
            t[j][b] = if wide {
                mul16(1 << j, l as u16)
            } else {
                mul8(1 << j, l) as u16
            };
            b += 1;
        }
        j += 1;
    }
    t
}

/// [`fold_constants`] over GF(256), N ≤ 256 there.
const FOLD_GF256: [[u16; 4]; 8] = fold_constants::<8>(false);
/// [`fold_constants`] over GF(2¹⁶), N up to 2¹⁶.
const FOLD_GF65536: [[u16; 4]; 16] = fold_constants::<16>(true);

#[cfg(all(target_arch = "x86", target_feature = "sse2"))]
use core::arch::x86 as arch;
/// The intrinsics of SSE2 for the folding, on x86-64 and on 32-bit x86 alike.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64 as arch;

/// The folding of one block of a group's tapes (Algorithm 37), leaf by leaf in their order:
/// `Σ raw_i ⊕= tape_i` but for the hidden leaf, whose tape is zero, then the Gray-code bucket of
/// leaf `i` `⊕= Σ raw_i`, over the bytes `at..` of each tape. The leaves are `first..`, the hidden
/// one public (the verifier's `i*`).
struct Fold {
    first: usize,
    hidden: usize,
    n_leaves: usize,
    log2_n: usize,
    /// The bytes of one tape, `|x| + |u|`, the stride of the buckets.
    stride: usize,
    at: usize,
}

impl Fold {
    /// Full blocks of `L` = λ bytes, XORs of a size known at compile time (the code audited for
    /// DIT on AArch64).
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "x86", target_feature = "sse2")
    )))]
    fn full<const L: usize>(&self, acc: &mut [u8], fd: &mut [u8], tape: &[u8]) {
        let acc: &mut [u8; L] = acc.try_into().expect("a block");
        let (tapes, _) = tape.as_chunks::<L>();
        for (i, t) in tapes.iter().enumerate() {
            let leaf = self.first + i;
            if leaf != self.hidden {
                for k in 0..L {
                    acc[k] ^= t[k];
                }
            }
            let at = gray_bucket(leaf, self.n_leaves, self.log2_n) * self.stride + self.at;
            let bucket: &mut [u8; L] = (&mut fd[at..at + L]).try_into().expect("a block");
            for k in 0..L {
                bucket[k] ^= acc[k];
            }
        }
    }

    /// [`Fold::full`] on x86-64 with SSE2: the running sum is a local, which stays in a register
    /// from leaf to leaf. In the buffer, each leaf stored it and loaded it back (the bounds checks
    /// between them may panic, so the compiler kept the buffer up to date), a chain of
    /// store-to-load forwarding that took most of the time of the folding on an AMD EPYC 9B14.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "x86", target_feature = "sse2")
    ))]
    fn full<const L: usize>(&self, acc: &mut [u8], fd: &mut [u8], tape: &[u8]) {
        let acc: &mut [u8; L] = acc.try_into().expect("a block");
        let (tapes, _) = tape.as_chunks::<L>();
        if let Ok(group) = <&[[u8; L]; 32]>::try_from(tapes)
            && self.first.is_multiple_of(32)
        {
            self.full32(acc, fd, group);
            return;
        }
        // the sums in SSE2 registers ([`Blk`]): left to it, the compiler gave these loops of
        // bytes `XORPS` and `MOVLPS`, outside Intel's list, where no integer instruction stood
        // next to them
        let mut sum = Blk::load(acc);
        for (i, t) in tapes.iter().enumerate() {
            let leaf = self.first + i;
            if leaf != self.hidden {
                sum = sum.xor::<L>(Blk::load(t));
            }
            let at = gray_bucket(leaf, self.n_leaves, self.log2_n) * self.stride + self.at;
            let bucket: &mut [u8; L] = (&mut fd[at..at + L]).try_into().expect("a block");
            Blk::load(bucket).xor::<L>(sum).store(bucket);
        }
        sum.store(acc);
    }

    /// [`Fold::full`] of 32 leaves from a multiple of 32, unrolled: leaf `m < 31` of the group
    /// adds into bucket `tz(m + 1)`, from 0 to 4, sums kept in registers and added into the buffer
    /// once, and leaf 31 into bucket `tz(first + 32)` (5 or more, N being 256 or more) or, for the
    /// last leaf, `log2 N − 1`. No index of a leaf is computed, and the blocks are SSE2 registers
    /// ([`Blk`]): on an AMD EPYC 9B14 the computed addresses, their checks and the buffer's
    /// buckets took most of the time of the folding, and the compiler turned arrays of bytes
    /// unrolled this way into byte-by-byte code.
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "x86", target_feature = "sse2")
    ))]
    fn full32<const L: usize>(&self, acc: &mut [u8; L], fd: &mut [u8], t: &[[u8; L]; 32]) {
        debug_assert!(self.log2_n >= 6, "N of 64 or more");
        // the hidden leaf's place in the group, 32 or more if it is not in it
        let hidden = self.hidden.wrapping_sub(self.first);
        let mut sum = Blk::load(acc);
        let zero = Blk::zero();
        let (mut b0, mut b1, mut b2, mut b3, mut b4) = (zero, zero, zero, zero, zero);
        macro_rules! leaf {
            ($m:literal, $b:ident) => {
                if hidden != $m {
                    sum = sum.xor::<L>(Blk::load(&t[$m]));
                }
                $b = $b.xor::<L>(sum);
            };
        }
        leaf!(0, b0);
        leaf!(1, b1);
        leaf!(2, b0);
        leaf!(3, b2);
        leaf!(4, b0);
        leaf!(5, b1);
        leaf!(6, b0);
        leaf!(7, b3);
        leaf!(8, b0);
        leaf!(9, b1);
        leaf!(10, b0);
        leaf!(11, b2);
        leaf!(12, b0);
        leaf!(13, b1);
        leaf!(14, b0);
        leaf!(15, b4);
        leaf!(16, b0);
        leaf!(17, b1);
        leaf!(18, b0);
        leaf!(19, b2);
        leaf!(20, b0);
        leaf!(21, b1);
        leaf!(22, b0);
        leaf!(23, b3);
        leaf!(24, b0);
        leaf!(25, b1);
        leaf!(26, b0);
        leaf!(27, b2);
        leaf!(28, b0);
        leaf!(29, b1);
        leaf!(30, b0);
        if hidden != 31 {
            sum = sum.xor::<L>(Blk::load(&t[31]));
        }
        let into = |fd: &mut [u8], j: usize, v: Blk| {
            let at = j * self.stride + self.at;
            let d: &mut [u8; L] = (&mut fd[at..at + L]).try_into().expect("a block");
            Blk::load(d).xor::<L>(v).store(d);
        };
        into(
            fd,
            gray_bucket(self.first + 31, self.n_leaves, self.log2_n),
            sum,
        );
        for (j, b) in [b0, b1, b2, b3, b4].into_iter().enumerate() {
            into(fd, j, b);
        }
        sum.store(acc);
    }

    /// The last block of the tapes, of `acc.len()` bytes, shorter than λ. On x86-64 and x86 with
    /// SSE2 the running sum is a local, as in [`Fold::full`] (on the buffer, each leaf stored it
    /// and loaded it back), copied in and out by words in general registers (`copy_words`): the
    /// compiler's copies of it took `MOVLPS`, outside Intel's list.
    fn partial(&self, acc: &mut [u8], fd: &mut [u8], tape: &[u8], lambda: usize) {
        let len = acc.len();
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "x86", target_feature = "sse2")
        ))]
        let mut local = [0u8; 32];
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "x86", target_feature = "sse2")
        ))]
        let sum = {
            copy_words(&mut local[..len], acc);
            &mut local[..len]
        };
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "x86", target_feature = "sse2")
        )))]
        let sum = &mut *acc;
        for (i, t) in tape.chunks_exact(lambda).enumerate() {
            let leaf = self.first + i;
            if leaf != self.hidden {
                xor_into(sum, &t[..len]);
            }
            let at = gray_bucket(leaf, self.n_leaves, self.log2_n) * self.stride + self.at;
            xor_into(&mut fd[at..at + len], sum);
        }
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "x86", target_feature = "sse2")
        ))]
        copy_words(acc, &local[..len]);
    }
}

/// A block of λ = 16, 24 or 32 bytes in SSE2 registers, for the folding: sixteen bytes, then eight
/// or sixteen more (zero for λ = 16). Only where the target enables SSE2 (every x86-64 target but
/// the soft-float ones, such as `x86_64-unknown-none`, whose folding is the portable code).
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "x86", target_feature = "sse2")
))]
#[derive(Clone, Copy)]
struct Blk([arch::__m128i; 2]);

#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "x86", target_feature = "sse2")
))]
impl Blk {
    #[inline(always)]
    fn zero() -> Self {
        use arch::_mm_setzero_si128;
        // SAFETY: the target enables SSE2 (the cfg of `Blk`).
        Blk([unsafe { _mm_setzero_si128() }; 2])
    }

    /// The eight bytes past sixteen (λ = 24) by `MOVQ` in assembly: the XORs are, and next to them
    /// the compiler took `MOVLPS` for these loads and stores, outside Intel's list.
    #[inline(always)]
    fn load<const L: usize>(b: &[u8; L]) -> Self {
        use arch::{_mm_loadu_si128, _mm_setzero_si128};
        const { assert!(L == 16 || L == 24 || L == 32, "λ of 16, 24 or 32 bytes") };
        let p = b.as_ptr();
        // SAFETY: L readable bytes, loads of sixteen and of eight within them.
        unsafe {
            match L {
                16 => Blk([_mm_loadu_si128(p.cast()), _mm_setzero_si128()]),
                24 => Blk([_mm_loadu_si128(p.cast()), movq_load(p.add(16))]),
                32 => Blk([_mm_loadu_si128(p.cast()), _mm_loadu_si128(p.add(16).cast())]),
                _ => unreachable!("λ of 16, 24 or 32 bytes"),
            }
        }
    }

    #[inline(always)]
    fn store<const L: usize>(self, b: &mut [u8; L]) {
        use arch::_mm_storeu_si128;
        const { assert!(L == 16 || L == 24 || L == 32, "λ of 16, 24 or 32 bytes") };
        let p = b.as_mut_ptr();
        // SAFETY: L writable bytes (16, 24 or 32), stores of sixteen and of eight within them.
        unsafe {
            match L {
                16 => _mm_storeu_si128(p.cast(), self.0[0]),
                24 => {
                    _mm_storeu_si128(p.cast(), self.0[0]);
                    movq_store(p.add(16), self.0[1]);
                }
                32 => {
                    _mm_storeu_si128(p.cast(), self.0[0]);
                    _mm_storeu_si128(p.add(16).cast(), self.0[1]);
                }
                _ => unreachable!("λ of 16, 24 or 32 bytes"),
            }
        }
    }

    /// The XOR of two blocks of `L` bytes by `PXOR` (`VPXOR` where the target has AVX) in
    /// assembly: the folding is a chain of loads, XORs and stores, which the compiler may give the
    /// floating-point `XORPS` (`VXORPS`), outside Intel's list. The second half for λ > 16 only.
    #[inline(always)]
    fn xor<const L: usize>(self, o: Self) -> Self {
        if L == 16 {
            Blk([pxor(self.0[0], o.0[0]), self.0[1]])
        } else {
            Blk([pxor(self.0[0], o.0[0]), pxor(self.0[1], o.0[1])])
        }
    }
}

/// `dst = src` (equal lengths) by 64-bit words in general registers ([`crate::barrier::opaque`]),
/// the tail by bytes: a copy of secrets that the compiler would make with vector moves, `MOVLPS`
/// among them.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "x86", target_feature = "sse2")
))]
#[inline]
fn copy_words(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "equal lengths");
    let (d8, dt) = dst.as_chunks_mut::<8>();
    let (s8, st) = src.as_chunks::<8>();
    for (d, s) in d8.iter_mut().zip(s8) {
        *d = crate::barrier::opaque(u64::from_ne_bytes(*s)).to_ne_bytes();
    }
    for (d, &s) in dt.iter_mut().zip(st) {
        *d = crate::barrier::opaque(u64::from(s)) as u8;
    }
}

/// The eight bytes at `p` into the low half of a register (`MOVQ`, `VMOVQ` with AVX), in assembly.
///
/// # Safety
/// Eight readable bytes at `p`.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "x86", target_feature = "sse2")
))]
#[inline(always)]
unsafe fn movq_load(p: *const u8) -> arch::__m128i {
    let r: arch::__m128i;
    // SAFETY: eight readable bytes (the caller's), one instruction.
    unsafe {
        #[cfg(target_feature = "avx")]
        core::arch::asm!(
            "vmovq {r}, qword ptr [{p}]",
            r = lateout(xmm_reg) r,
            p = in(reg) p,
            options(pure, readonly, nostack, preserves_flags),
        );
        #[cfg(not(target_feature = "avx"))]
        core::arch::asm!(
            "movq {r}, qword ptr [{p}]",
            r = lateout(xmm_reg) r,
            p = in(reg) p,
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    r
}

/// The low eight bytes of `v` to `p` (`MOVQ`, `VMOVQ` with AVX), in assembly.
///
/// # Safety
/// Eight writable bytes at `p`.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "x86", target_feature = "sse2")
))]
#[inline(always)]
unsafe fn movq_store(p: *mut u8, v: arch::__m128i) {
    // SAFETY: eight writable bytes (the caller's), one instruction.
    unsafe {
        #[cfg(target_feature = "avx")]
        core::arch::asm!(
            "vmovq qword ptr [{p}], {v}",
            p = in(reg) p,
            v = in(xmm_reg) v,
            options(nostack, preserves_flags),
        );
        #[cfg(not(target_feature = "avx"))]
        core::arch::asm!(
            "movq qword ptr [{p}], {v}",
            p = in(reg) p,
            v = in(xmm_reg) v,
            options(nostack, preserves_flags),
        );
    }
}

/// `a ⊕ b` by `PXOR` (`VPXOR` where the target has AVX), one instruction in assembly.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "x86", target_feature = "sse2")
))]
#[inline(always)]
fn pxor(mut a: arch::__m128i, b: arch::__m128i) -> arch::__m128i {
    // SAFETY: one instruction on registers, the target enables SSE2 (and AVX for the VEX form).
    unsafe {
        #[cfg(target_feature = "avx")]
        core::arch::asm!(
            "vpxor {a}, {a}, {b}",
            a = inout(xmm_reg) a,
            b = in(xmm_reg) b,
            options(pure, nomem, nostack, preserves_flags),
        );
        #[cfg(not(target_feature = "avx"))]
        core::arch::asm!(
            "pxor {a}, {b}",
            a = inout(xmm_reg) a,
            b = in(xmm_reg) b,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    a
}

/// The blocks of λ bytes of a leaf's tape, `|x| + |u|` bytes rounded up: three in every instance
/// (|u| is λ, and |x| is above λ and at most 2λ).
const EXPAND_BLOCKS: usize = 3;

/// The block ciphers of repetition `e`'s leaves: the two halves of `SeedCommit` and the blocks of
/// `SeedExpand`, under the keys of `IndexIdentifier(e, b)`.
pub(crate) struct LeafCiphers {
    left: Cipher,
    right: Cipher,
    expand: [Cipher; EXPAND_BLOCKS],
}

impl LeafCiphers {
    /// The five ciphers, scheduled together into their places ([`Cipher::schedule_many`]). Not
    /// inlined: its 2.5 KiB of round keys built inside `process_leaves` changed that function's
    /// registers (with fat LTO a spill by `MOVLPS`, which the instruction audit reports).
    #[inline(never)]
    pub(crate) fn new(params: &Params, salt: &[u8], e: usize) -> Self {
        let lambda = params.lambda();
        // the tape's blocks, |x| + |u| bytes rounded up to λ (checked against the constant)
        assert!(params.x_bytes() + params.u_bytes() <= EXPAND_BLOCKS * lambda);
        assert!(params.x_bytes() + params.u_bytes() > (EXPAND_BLOCKS - 1) * lambda);
        let mut keys = [0u8; (2 + EXPAND_BLOCKS) * 32];
        let tweaks = [
            (sel::COMMIT_LEFT, e),
            (sel::COMMIT_RIGHT, e),
            (sel::EXPAND, index_identifier(e, 0)),
            (sel::EXPAND, index_identifier(e, 1)),
            (sel::EXPAND, index_identifier(e, 2)),
        ];
        for (t, (s, v)) in tweaks.into_iter().enumerate() {
            let mut key = [0u8; 32];
            keys[t * lambda..(t + 1) * lambda]
                .copy_from_slice(ggm::tweak_salt(params, salt, s, v, &mut key));
        }
        let mut ciphers = Self {
            left: Cipher::unscheduled(lambda),
            right: Cipher::unscheduled(lambda),
            expand: core::array::from_fn(|_| Cipher::unscheduled(lambda)),
        };
        let Self {
            left,
            right,
            expand,
        } = &mut ciphers;
        let [e0, e1, e2] = expand.each_mut();
        Cipher::schedule_many(
            [left, right, e0, e1, e2],
            lambda,
            &keys[..(2 + EXPAND_BLOCKS) * lambda],
        );
        ciphers
    }

    /// The five ciphers of repetition `e` scheduled again in place, over those of another
    /// repetition: the low-memory mode's window of the big tree hands on the leaves of every
    /// repetition in turn, and a schedule in place copies none of the 2.5 KiB of round keys that
    /// [`LeafCiphers::new`] returns. Not inlined, as [`LeafCiphers::new`].
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(never)]
    pub(crate) fn schedule(&mut self, params: &Params, salt: &[u8], e: usize) {
        let lambda = params.lambda();
        let mut keys = [0u8; (2 + EXPAND_BLOCKS) * 32];
        Self::keys(params, salt, e, &mut keys);
        let Self {
            left,
            right,
            expand,
        } = self;
        let [e0, e1, e2] = expand.each_mut();
        Cipher::schedule_many(
            [left, right, e0, e1, e2],
            lambda,
            &keys[..(2 + EXPAND_BLOCKS) * lambda],
        );
    }

    /// The keys of the five ciphers of repetition `e` (`IndexIdentifier(e, b)` tweaked into the
    /// salt), λ bytes each, into `keys`, as [`LeafCiphers::new`] forms them (written again there,
    /// so that the default build's code stays as it was).
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    fn keys(params: &Params, salt: &[u8], e: usize, keys: &mut [u8; (2 + EXPAND_BLOCKS) * 32]) {
        match params.lambda() {
            16 => Self::keys_fixed::<16>(params, salt, e, keys),
            24 => Self::keys_fixed::<24>(params, salt, e, keys),
            32 => Self::keys_fixed::<32>(params, salt, e, keys),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
    }

    /// [`LeafCiphers::keys`] for `L` = λ bytes: each key the salt whole, then its last bytes
    /// replaced by the tweak, as [`ggm::tweak_salt`] forms it, in copies of fixed sizes (the
    /// window of the big tree schedules the ciphers of every repetition again for each of its
    /// groups, and a copy of λ bytes known only at run time was a call of `memmove`).
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    fn keys_fixed<const L: usize>(
        params: &Params,
        salt: &[u8],
        e: usize,
        keys: &mut [u8; (2 + EXPAND_BLOCKS) * 32],
    ) {
        // the tape's blocks, |x| + |u| bytes rounded up to λ (checked against the constant)
        assert!(params.x_bytes() + params.u_bytes() <= EXPAND_BLOCKS * L);
        assert!(params.x_bytes() + params.u_bytes() > (EXPAND_BLOCKS - 1) * L);
        let salt: &[u8; L] = salt.try_into().expect("a salt of λ bytes");
        let n_sep = match params.variant() {
            Variant::Ct => 2,
            Variant::Ot { .. } => 3,
        };
        let tweaks = [
            (sel::COMMIT_LEFT, e),
            (sel::COMMIT_RIGHT, e),
            (sel::EXPAND, index_identifier(e, 0)),
            (sel::EXPAND, index_identifier(e, 1)),
            (sel::EXPAND, index_identifier(e, 2)),
        ];
        for (key, (s, v)) in keys.as_chunks_mut::<L>().0.iter_mut().zip(tweaks) {
            let tweak = ((s + 4 * v) as u32).to_le_bytes();
            debug_assert!(
                (s + 4 * v) < 1 << (8 * n_sep - 1),
                "the top bit of the tweak is zero"
            );
            *key = *salt;
            for (k, &t) in key[L - n_sep..].iter_mut().zip(&tweak) {
                *k = t;
            }
        }
    }
}

/// Commits, expands and folds one group of at most [`GROUP`] leaves of a repetition, the leaves
/// `first..` whose seeds `group` holds: their commitments, two blocks per leaf (`left ‖ right`),
/// into `coms`, and each block of their tapes folded into `fold` (`Σ raw_i`, then the Gray-code
/// buckets) as it comes. The tape of a leaf is `SeedExpand(salt, e, lseed[i], |x| + |u|)`
/// (Algorithms 34 and 35): for `ct` its block 0 is the seed and block `b` `Enc_b(seed) ⊕
/// Enc_0(seed)`, for `ot` block `b` is `Enc_b(seed) ⊕ ψ(seed)`. The hidden leaf `hidden` (or
/// [`NO_LEAF`]) has a zero tape. `cur` and `base` hold the group's bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn process_group(
    params: &Params,
    ciphers: &LeafCiphers,
    group: &[u8],
    first: usize,
    hidden: usize,
    cur: &mut [u8],
    base: &mut [u8],
    fold: &mut [u8],
    coms: &mut [u8],
) {
    let lambda = params.lambda();
    let raw_bytes = params.x_bytes() + params.u_bytes();
    let correlated = params.variant() == Variant::Ct;
    let (acc, fd) = fold.split_at_mut(raw_bytes);
    // the seed commitments, two blocks per leaf
    for (cipher, off) in [(&ciphers.left, 0), (&ciphers.right, lambda)] {
        ggm::encrypt_ff(cipher, group, cur);
        match lambda {
            16 => place_half::<16>(coms, cur, off),
            24 => place_half::<24>(coms, cur, off),
            32 => place_half::<32>(coms, cur, off),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
    }
    // the tapes, block by block, each block folded as it comes
    if correlated {
        ciphers.expand[0].encrypt_blocks_into(group, base);
    } else {
        ggm::psi(group, base, lambda);
    }
    for (b, cipher) in ciphers.expand.iter().enumerate() {
        let len = lambda.min(raw_bytes - b * lambda);
        let tape: &[u8] = if correlated && b == 0 {
            group
        } else {
            cipher.encrypt_blocks_into(group, cur);
            xor_into(cur, base);
            cur
        };
        let acc_b = &mut acc[b * lambda..b * lambda + len];
        let fold = Fold {
            first,
            hidden,
            n_leaves: params.n_evals(),
            log2_n: params.log2_n() as usize,
            stride: raw_bytes,
            at: b * lambda,
        };
        match (len == lambda, lambda) {
            (true, 16) => fold.full::<16>(acc_b, fd, tape),
            (true, 24) => fold.full::<24>(acc_b, fd, tape),
            (true, 32) => fold.full::<32>(acc_b, fd, tape),
            _ => fold.partial(acc_b, fd, tape, lambda),
        }
    }
}

/// Commits, expands and folds the leaves of repetition `e`, which `bufs.nodes` holds from
/// [`first_leaf`] on, [`GROUP`] leaves at a time ([`process_group`]), and writes the input of
/// `com1[e]` (`Hash_7(e, salt, ls_com[e], …)`) up to ∆x into `com1` (`BLC.ConvertToLine`,
/// Algorithm 38, and `BLC.ConvertToLineEvaluation`, Algorithm 12). Each block of a group's tapes is
/// folded as it comes (Algorithm 37), every byte over the leaves in their order, the hidden leaf's
/// tape being zero. The commitment of the hidden leaf `hidden` (or [`NO_LEAF`]) is `hidden_com`.
#[cfg(not(quadric_mqom_memory = "low"))]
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
    let start = first_leaf(params);
    let ciphers = LeafCiphers::new(params, salt, e);
    let prefix = 2 + lambda;
    com1[0] = domain::COM1;
    com1[1] = e as u8;
    com1[2..prefix].copy_from_slice(salt);

    bufs.fold.fill(0);
    for g in (0..n_leaves).step_by(GROUP) {
        let count = GROUP.min(n_leaves - g);
        let group = &bufs.nodes[start + g * lambda..start + (g + count) * lambda];
        // the seed commitments into their places in com1
        let coms = &mut com1[prefix + 2 * lambda * g..prefix + 2 * lambda * (g + count)];
        process_group(
            params,
            &ciphers,
            group,
            g,
            hidden,
            &mut bufs.cur[..count * lambda],
            &mut bufs.base[..count * lambda],
            &mut bufs.fold,
            coms,
        );
    }
    if hidden != NO_LEAF {
        let at = prefix + 2 * lambda * hidden;
        com1[at..at + 2 * lambda]
            .copy_from_slice(hidden_com.expect("the hidden leaf's commitment"));
    }
    finish_fold(params, &bufs.fold, hidden)
}

/// `x[k] ^= cb` where bit `B` of the nibble `v[k]` is set, under the mask of that bit (`one`, the
/// mask 1 that the optimizer cannot see on x86): the terms of one bit of one bucket in
/// [`finish_fold`].
#[inline(always)]
fn fold_bit<const B: u32>(x: &mut [u16], v: &[u8], cb: u16, one: u8) {
    for (xf, &v) in x.iter_mut().zip(v) {
        // through a barrier where the target has AVX but not AVX2, against AVX's floating-point
        // logic (`VANDPS`, `VXORPS`)
        *xf = crate::barrier::opaque_avx1_u16(
            *xf ^ (cb & 0u16.wrapping_sub(u16::from((v >> B) & one))),
        );
    }
}

/// The folded shares of a repetition from its folding buffer (`Σ raw_i` and the Gray-code
/// buckets), once every leaf is in.
pub(crate) fn finish_fold(params: &Params, fold: &[u8], hidden: usize) -> Folded {
    let (x_bytes, u_bytes) = (params.x_bytes(), params.u_bytes());
    let raw_bytes = x_bytes + u_bytes;
    let log2_n = params.log2_n() as usize;
    let (acc, fd) = fold.split_at(raw_bytes);

    // x̄_Fold = Σ_j (1 << j)·lift(fd_j), with 1 << j the basis element j of K: for GF(2) the bit
    // of bucket j in place j, for GF(16) the images under (1 << j)·lift of the bits of each nibble,
    // public constants under the masks of secret bits (lift is GF(2)-linear)
    let (ext, base, n, eta) = (params.ext(), params.base(), params.n(), params.eta());
    let mut x_fold = wipe::SecretVec::from_vec(vec![0u16; n]);
    let mut u_fold = wipe::SecretVec::from_vec(vec![0u16; eta]);
    let mut nibbles = wipe::Scratch::zeroed(if base == Base::Gf16 { n } else { 0 });
    // the masks of the bits and nibbles hidden on x86 (`crate::barrier::mask8`): the shifts and
    // the `AND`s of the secret buckets stay `SHR` and `AND`, never BMI's `BEXTR`
    let (one, nibble) = (crate::barrier::mask8(1), crate::barrier::mask8(0xf));
    for j in 0..log2_n {
        let fdj = &fd[j * raw_bytes..(j + 1) * raw_bytes];
        match base {
            Base::Gf2 => {
                for (k, xf) in x_fold.iter_mut().enumerate() {
                    *xf ^= u16::from((fdj[k / 8] >> (k % 8)) & one) << j;
                }
            }
            Base::Gf16 => {
                let c = match ext {
                    Ext::Gf256 => FOLD_GF256[j],
                    Ext::Gf65536 => FOLD_GF65536[j],
                };
                // the nibbles of bucket j, both of a byte at once, then a pass over the
                // coordinates per bit, each shift a constant: the vectorizer then works across
                // coordinates from memory, where over the four bits of one coordinate it took
                // the sum back from a vector register by FMOV (general), which DIT does not cover.
                // A nibble a step, its byte at k/2 and its shift by k, had stayed scalar (5 % of
                // the signing of L1-gf16-fast-ct on an AMD EPYC 9B14). On x86 each byte in a
                // general register ([`crate::barrier::opaque`]): vectorized, the pairs of nibbles
                // took AVX-512 VBMI's `VPERMB` and `VPERMT2B`, which Intel's list does not name.
                for (pair, &v) in nibbles.as_chunks_mut::<2>().0.iter_mut().zip(fdj) {
                    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                    let v = crate::barrier::opaque(u64::from(v)) as u8;
                    *pair = [v & nibble, (v >> 4) & nibble];
                }
                fold_bit::<0>(&mut x_fold, &nibbles, c[0], one);
                fold_bit::<1>(&mut x_fold, &nibbles, c[1], one);
                fold_bit::<2>(&mut x_fold, &nibbles, c[2], one);
                fold_bit::<3>(&mut x_fold, &nibbles, c[3], one);
            }
        }
    }
    // ū_Fold = Σ_j (1 << j)·fd_j over K, where 1 << j is ξʲ for j < 8 and ξʲ⁻⁸·ν above (K is
    // GF(256)[ν] with ν² = ν + ξ⁵, or GF(256) itself, N ≤ 256 then): Σ_{j<8} ξʲ·fd_j + ν·Σ_{j≥8}
    // ξʲ⁻⁸·fd_j, each sum by Horner's rule, products by ξ on every byte (xtime), no product of
    // secrets
    let mut lo = wipe::Scratch::zeroed(u_bytes);
    let mut hi = wipe::Scratch::zeroed(u_bytes);
    for j in (0..log2_n).rev() {
        let s = if j >= 8 { &mut hi } else { &mut lo };
        for (a, &v) in s
            .iter_mut()
            .zip(&fd[j * raw_bytes + x_bytes..(j + 1) * raw_bytes])
        {
            *a = crate::barrier::opaque_avx1_u8(xtime(*a) ^ v);
        }
    }
    for (k, uf) in u_fold.iter_mut().enumerate() {
        *uf = ext.get(&lo, k);
        if log2_n > 8 {
            // (h0 + h1·ν)·ν = ξ⁵·h1 + (h0 + h1)·ν
            let (h0, h1) = (hi[2 * k], hi[2 * k + 1]);
            let xi5_h1 = xtime(xtime(xtime(xtime(xtime(h1)))));
            *uf ^= u16::from(xi5_h1) | (u16::from(h0 ^ h1) << 8);
        }
    }
    let mut acc_out = wipe::Scratch::zeroed(raw_bytes);
    acc_out.copy_from_slice(acc);
    Folded {
        acc: acc_out,
        x_fold,
        u_fold,
        hidden_slot: hidden,
    }
}

/// What signing keeps between the commitment and the opening (the memory-optimized opening key
/// of section 4.2): the salt, the master seed, δ, the auxiliary values ∆x, and for `ot` the tree.
pub(crate) struct Key {
    salt: Vec<u8>,
    mseed: wipe::SecretVec<u8>,
    delta: wipe::SecretVec<u8>,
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

    /// The compressed key of a pre-signature (`ckey`, Algorithm 44): `mseed ‖ ∆x[0] ‖ … ‖
    /// ∆x[τ − 1]`, without the salt, which the pre-signature carries apart, δ, which the secret key
    /// gives, and the tree, which the opening derives again ([`BigTree::open_without_tree`]).
    pub(crate) fn ckey(&self) -> wipe::Scratch {
        // every ∆x[e] has one length
        let len = self.mseed.len() + self.delta_x.len() * self.delta_x.first().map_or(0, Vec::len);
        let mut out = wipe::Scratch::zeroed(len);
        let (m, mut rest) = out.split_at_mut(self.mseed.len());
        m.copy_from_slice(&self.mseed);
        for dx in &self.delta_x {
            let (d, next) = rest.split_at_mut(dx.len());
            d.copy_from_slice(dx);
            rest = next;
        }
        out
    }

    /// The key of [`Key::ckey`] with its salt and δ (the first λ bytes of x, used by correlated
    /// trees only), without a tree (Algorithm 45).
    pub(crate) fn from_ckey(params: &Params, salt: &[u8], ckey: &[u8], delta: &[u8]) -> Self {
        let lambda = params.lambda();
        let (mseed, dx) = ckey.split_at(lambda);
        Self {
            salt: salt.to_vec(),
            mseed: wipe::SecretVec::from_vec(mseed.to_vec()),
            delta: wipe::SecretVec::from_vec(delta.to_vec()),
            delta_x: dx
                .chunks_exact(params.delta_x_bytes())
                .map(<[u8]>::to_vec)
                .collect(),
            tree: None,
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
    pub(crate) u0: Vec<wipe::SecretVec<u16>>,
    pub(crate) u1: Vec<wipe::SecretVec<u16>>,
    pub(crate) key: Key,
}

/// `BLC.Commit(mseed, salt, x)` (Algorithms 13 and 14).
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn commit(params: &Params, mseed: &[u8], salt: &[u8], x: &[u8]) -> Commitment {
    let (lambda, tau, n_leaves) = (params.lambda(), params.tau(), params.n_evals());
    let (ext, n, eta) = (params.ext(), params.n(), params.eta());
    let x_bytes = params.x_bytes();
    let delta = wipe::SecretVec::from_vec(x[..lambda].to_vec());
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
            Some(tree) => tree.gather(tau, e, &mut bufs.nodes[..n_leaves * lambda]),
        }
        let mut input = com1.buffer(com1_input_bytes(params));
        let folded = process_leaves(params, salt, e, NO_LEAF, None, &mut bufs, &mut input);
        // ∆x[e] = x − x̄_Acc, public once signed
        let mut dx = x[..x_bytes].to_vec();
        crate::xor::xor_in(&mut dx, &folded.acc[..x_bytes]);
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
        let mut u1e = wipe::SecretVec::from_vec(vec![0u16; eta]);
        for k in 0..eta {
            u1e[k] = ext.get(&folded.acc[x_bytes..], k);
        }
        u1.push(u1e);
        u0.push(folded.u_fold);
    }
    Commitment {
        com1: com1.finish(),
        x0,
        u0,
        u1,
        key: Key {
            salt: salt.to_vec(),
            mseed: wipe::SecretVec::from_vec(mseed.to_vec()),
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
    if key.tree.is_none() && params.variant() != Variant::Ct {
        // a key without its tree (a pre-signature's): the opening derived from mseed
        let hidden = ggm::hidden_leaf_indexes(params, i_star);
        let (path, leaves) = BigTree::open_without_tree(params, salt, &key.mseed, &hidden);
        out.extend_from_slice(&path);
        for (e, leaf) in leaves.iter().enumerate() {
            out.extend_from_slice(&commit_leaf(e, leaf));
        }
        for dx in &key.delta_x {
            out.extend_from_slice(dx);
        }
        for a in alpha1 {
            out.extend_from_slice(a);
        }
        debug_assert_eq!(out.len(), params.opening_bytes());
        return out;
    }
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
#[cfg(not(quadric_mqom_memory = "low"))]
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
#[cfg(not(quadric_mqom_memory = "low"))]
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
                tree.gather(tau, e, &mut bufs.nodes[..n_leaves * lambda]);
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
#[cfg(not(quadric_mqom_memory = "low"))]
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

// The low-memory mode (`--cfg quadric_mqom_memory="low"`): the leaves come from the walks of the
// trees a piece at a time (`ggm::CtWalk`, `BigTree::walk`), each repetition's commitments go into
// its sponge as they come, the sponges of a batch of repetitions in lockstep, and its tapes into
// its folding buffer, and no tree, array of leaves or input of `com1` is ever whole.

/// One repetition in the low-memory mode: the folding buffer of its leaves and its hidden leaf
/// (the verifier's `i*[e]`, or [`NO_LEAF`]).
#[cfg(quadric_mqom_memory = "low")]
struct Repetition {
    fold: wipe::Scratch,
    hidden: usize,
}

#[cfg(quadric_mqom_memory = "low")]
impl Repetition {
    fn new(params: &Params, hidden: usize) -> Self {
        let raw_bytes = params.x_bytes() + params.u_bytes();
        Self {
            fold: wipe::Scratch::zeroed((1 + params.log2_n() as usize) * raw_bytes),
            hidden,
        }
    }
}

/// The scratch of the low-memory leaf processing: the blocks of a group, and the commitments of a
/// group of each of the repetitions whose sponges absorb in lockstep.
#[cfg(quadric_mqom_memory = "low")]
struct Groups {
    cur: wipe::Scratch,
    base: wipe::Scratch,
    coms: Vec<wipe::Scratch>,
}

#[cfg(quadric_mqom_memory = "low")]
impl Groups {
    /// The buffers for groups of at most `leaves` leaves (the walk's piece or the window's run of a
    /// repetition) and `lanes` repetitions in lockstep.
    fn new(params: &Params, lanes: usize, leaves: usize) -> Self {
        let group = leaves * params.lambda();
        Self {
            cur: wipe::Scratch::zeroed(group),
            base: wipe::Scratch::zeroed(group),
            coms: (0..lanes)
                .map(|_| wipe::Scratch::zeroed(2 * group))
                .collect(),
        }
    }

    /// Commits, expands and folds the leaves `first..` of a repetition whose seeds `seeds` holds
    /// (at most [`GROUP`]) into `rep` ([`process_group`]), their commitments into `coms[lane]`,
    /// the hidden leaf's replaced by `hidden_com` (the verifier's, from the opening). Returns the
    /// bytes of the commitments.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        params: &Params,
        ciphers: &LeafCiphers,
        rep: &mut Repetition,
        lane: usize,
        first: usize,
        seeds: &[u8],
        hidden_com: Option<&[u8]>,
    ) -> usize {
        let lambda = params.lambda();
        let count = seeds.len() / lambda;
        let coms = &mut self.coms[lane][..2 * lambda * count];
        process_group(
            params,
            ciphers,
            seeds,
            first,
            rep.hidden,
            &mut self.cur[..count * lambda],
            &mut self.base[..count * lambda],
            &mut rep.fold,
            coms,
        );
        if rep.hidden != NO_LEAF && (first..first + count).contains(&rep.hidden) {
            let at = 2 * lambda * (rep.hidden - first);
            coms[at..at + 2 * lambda]
                .copy_from_slice(hidden_com.expect("the hidden leaf's commitment"));
        }
        coms.len()
    }
}

/// The sponges of `com1[e] = Hash_7(e, salt, ls_com[e], …)` of every repetition, in batches of
/// [`crate::xof::walk_width`] whose calls absorb in lockstep ([`crate::xof::WalkSponges`]): the
/// repetitions `b·w..b·w + w` in batch `b`, the last batch's spare calls repeating its last
/// repetition (their outputs dropped).
#[cfg(quadric_mqom_memory = "low")]
struct Com1Sponges {
    lambda: usize,
    tau: usize,
    width: usize,
    batches: crate::xof::WalkSponges,
}

#[cfg(quadric_mqom_memory = "low")]
impl Com1Sponges {
    /// The sponges of the repetitions `first..first + count` (a batch each `width`), the prefix
    /// `e ‖ salt` absorbed.
    fn new(params: &Params, salt: &[u8], first: usize, count: usize, width: usize) -> Self {
        let lambda = params.lambda();
        let mut batches =
            crate::xof::WalkSponges::new(lambda, domain::COM1, width, count.div_ceil(width));
        for b in 0..count.div_ceil(width) {
            let es: [[u8; 1]; 2] =
                core::array::from_fn(|k| [(first + (b * width + k).min(count - 1)) as u8]);
            let es: [&[u8]; 2] = [&es[0], &es[1]];
            batches.update(b, &es[..width]);
            batches.update(b, &[salt; 2][..width]);
        }
        Self {
            lambda,
            tau: count,
            width,
            batches,
        }
    }

    /// Absorbs the lanes' parts of batch `b`: `part(k)` for each of its repetitions `k`, the
    /// last one's again in the spare calls.
    fn update<'p>(&mut self, b: usize, part: impl Fn(usize) -> &'p [u8]) {
        let live = (self.tau - b * self.width).min(self.width);
        let parts: [&[u8]; 2] = core::array::from_fn(|k| part(k.min(live - 1)));
        self.batches.update(b, &parts[..self.width]);
    }

    /// The commitments of batch `b`'s repetitions, its sponges finalized, pushed onto `com1`: one
    /// allocation a repetition, the spare call's output on the stack.
    fn finish(&mut self, b: usize, com1: &mut Vec<Vec<u8>>) {
        let live = (self.tau - b * self.width).min(self.width);
        let len = 2 * self.lambda;
        let mut outs: [Vec<u8>; 2] =
            core::array::from_fn(|k| vec![0u8; if k < live { len } else { 0 }]);
        let mut spare = [0u8; 64];
        {
            let [o0, o1] = &mut outs;
            let second: &mut [u8] = if live == 2 { o1 } else { &mut spare[..len] };
            let mut refs: [&mut [u8]; 2] = [o0, second];
            self.batches.finish(b, &mut refs[..self.width]);
        }
        com1.extend(outs.into_iter().take(live));
    }
}

/// The bytes of leaves that a window of the big tree's walk holds at most ([`Window`]).
#[cfg(quadric_mqom_memory = "low")]
const WINDOW_BYTES: usize = 16 * 1024;

/// The leaves of the big tree in their order, as its walk gives them, regrouped by repetition: a
/// window of `per` leaves of every repetition (`τ·j + e` for the j of the window), then each
/// repetition's group handed on, in the order of the repetitions. `per` is the largest power of
/// two from 8 to [`GROUP`] whose window fits in [`WINDOW_BYTES`]: fewer leaves a group for more
/// repetitions and longer seeds (8 blocks under one key still fill the AES units). Each leaf goes
/// straight to its place in its repetition's group, so that a group is one run of the window and
/// is handed on without a copy.
#[cfg(quadric_mqom_memory = "low")]
struct Window {
    tau: usize,
    lambda: usize,
    per: usize,
    /// Leaf `j` of the window's group of repetition `e` at `(e·per + j)·λ`.
    leaves: wipe::Scratch,
    /// The first leaf of the window in the big tree's order.
    start: usize,
    /// That leaf's index in each repetition's leaves (the window's first `j`).
    run: usize,
    /// The repetition of the next leaf.
    e: usize,
    /// The index of the next leaf in its repetition's group.
    j: usize,
}

#[cfg(quadric_mqom_memory = "low")]
impl Window {
    fn new(params: &Params) -> Self {
        let (tau, lambda) = (params.tau(), params.lambda());
        let fit = (WINDOW_BYTES / (tau * lambda)).max(1);
        let per = (1usize << (usize::BITS - 1 - fit.leading_zeros())).clamp(8, GROUP);
        debug_assert_eq!(params.n_evals() % per, 0, "whole windows");
        Self {
            tau,
            lambda,
            per,
            leaves: wipe::Scratch::zeroed(per * tau * lambda),
            start: 0,
            run: 0,
            e: 0,
            j: 0,
        }
    }

    /// The leaves `first..` (λ bytes each), the next ones of the walk: `flush(e, j, group)` for
    /// every repetition `e` once a window is whole, `group` its leaves `j..j + per`.
    fn push(&mut self, first: usize, seeds: &[u8], flush: &mut impl FnMut(usize, usize, &[u8])) {
        match self.lambda {
            16 => self.push_fixed::<16>(first, seeds, flush),
            24 => self.push_fixed::<24>(first, seeds, flush),
            32 => self.push_fixed::<32>(first, seeds, flush),
            _ => unreachable!("λ of 16, 24 or 32 bytes"),
        }
    }

    /// [`Window::push`] with leaves of `L` = λ bytes, each one copy of a fixed size.
    fn push_fixed<const L: usize>(
        &mut self,
        first: usize,
        seeds: &[u8],
        flush: &mut impl FnMut(usize, usize, &[u8]),
    ) {
        let (tau, per) = (self.tau, self.per);
        for (t, seed) in seeds.as_chunks::<L>().0.iter().enumerate() {
            debug_assert_eq!(
                first + t,
                self.start + self.j * tau + self.e,
                "the leaves in their order"
            );
            self.leaves.as_chunks_mut::<L>().0[self.e * per + self.j] = *seed;
            self.e += 1;
            if self.e < tau {
                continue;
            }
            self.e = 0;
            self.j += 1;
            if self.j < per {
                continue;
            }
            // the groups by index: a chunk iterator would divide by the group's bytes
            for e in 0..tau {
                let at = e * per * L;
                flush(e, self.run, &self.leaves[at..at + per * L]);
            }
            self.start += per * tau;
            self.run += per;
            self.j = 0;
        }
    }
}

/// The leaves of every repetition from the walks of the trees, a group at a time into the
/// repetitions' folding buffers and the sponges of their commitments, and `com1[e]` of every
/// repetition: one correlated tree after another, or the big tree regrouped by repetition
/// ([`Window`]), the sponges of a batch of repetitions absorbing in lockstep
/// ([`Com1Sponges`]). Once a repetition's leaves are all in, `tail(e, fold)` takes its folding
/// buffer and gives the bytes its sponge absorbs last (∆x). `hidden` gives the hidden leaf of a
/// repetition (or [`NO_LEAF`]), `known_ct` and `known_ot` the walk's start (the signer's or the
/// verifier's), `hidden_com` the verifier's commitment of a repetition's hidden leaf.
#[cfg(quadric_mqom_memory = "low")]
fn walk_leaves<'a>(
    params: &Params,
    salt: &[u8],
    hidden: impl Fn(usize) -> usize,
    known_ct: impl Fn(usize) -> crate::ggm::CtKnown<'a>,
    known_ot: crate::ggm::OtKnown<'_>,
    hidden_com: impl Fn(usize) -> Option<&'a [u8]>,
    mut tail: impl FnMut(usize, &[u8]) -> Vec<u8>,
) -> Vec<Vec<u8>> {
    let tau = params.tau();
    let mut com1 = Vec::with_capacity(tau);
    match params.variant() {
        Variant::Ct => {
            // the trees of a batch of repetitions walked in lockstep, a piece of each at a time,
            // so that their sponges absorb together
            let width = crate::xof::walk_width();
            let mut groups = Groups::new(params, width, ggm::ct_piece_leaves(params));
            for first_e in (0..tau).step_by(width) {
                let es = first_e..(first_e + width).min(tau);
                let known: Vec<crate::ggm::CtKnown<'a>> = es.clone().map(&known_ct).collect();
                let mut walks: Vec<ggm::CtWalk> = es
                    .clone()
                    .zip(&known)
                    .map(|(e, k)| ggm::CtWalk::new(params, salt, e, k))
                    .collect();
                let ciphers: Vec<LeafCiphers> = es
                    .clone()
                    .map(|e| LeafCiphers::new(params, salt, e))
                    .collect();
                let mut reps: Vec<Repetition> = es
                    .clone()
                    .map(|e| Repetition::new(params, hidden(e)))
                    .collect();
                let mut sponges = Com1Sponges::new(params, salt, first_e, es.len(), width);
                'pieces: loop {
                    let mut n = 0;
                    for (k, walk) in walks.iter_mut().enumerate() {
                        let Some((first, seeds)) = walk.next_piece() else {
                            break 'pieces;
                        };
                        let e = first_e + k;
                        n = groups.add(
                            params,
                            &ciphers[k],
                            &mut reps[k],
                            k,
                            first,
                            seeds,
                            hidden_com(e),
                        );
                    }
                    sponges.update(0, |k| &groups.coms[k][..n]);
                }
                let mut tails: [Vec<u8>; 2] = Default::default();
                for ((t, e), rep) in tails.iter_mut().zip(es).zip(&reps) {
                    *t = tail(e, &rep.fold);
                }
                sponges.update(0, |k| &tails[k]);
                sponges.finish(0, &mut com1);
            }
        }
        Variant::Ot { .. } => {
            let width = crate::xof::walk_width();
            let mut window = Window::new(params);
            let mut groups = Groups::new(params, width, window.per);
            let mut sponges = Com1Sponges::new(params, salt, 0, tau, width);
            let mut reps: Vec<Repetition> = (0..tau)
                .map(|e| Repetition::new(params, hidden(e)))
                .collect();
            // one set of ciphers, scheduled in place for each repetition's group in turn
            let mut ciphers = LeafCiphers::new(params, salt, 0);
            BigTree::walk(params, salt, &known_ot, &mut |first, seeds| {
                window.push(first, seeds, &mut |e, j, group| {
                    ciphers.schedule(params, salt, e);
                    let lane = e % width;
                    let n = groups.add(
                        params,
                        &ciphers,
                        &mut reps[e],
                        lane,
                        j,
                        group,
                        hidden_com(e),
                    );
                    // a batch's groups in, its sponges absorb them together
                    if lane == width - 1 || e == tau - 1 {
                        sponges.update(e / width, |k| &groups.coms[k][..n]);
                    }
                });
            });
            for b in 0..tau.div_ceil(width) {
                let es = b * width..(b * width + width).min(tau);
                let mut tails: [Vec<u8>; 2] = Default::default();
                for (t, e) in tails.iter_mut().zip(es) {
                    *t = tail(e, &reps[e].fold);
                }
                sponges.update(b, |k| &tails[k]);
                sponges.finish(b, &mut com1);
            }
        }
    }
    com1
}

/// `BLC.Commit(mseed, salt, x)` in the low-memory mode: the outputs of the default commitment,
/// but `x0` in τ + 1 lanes (the last one for the PIOP's `lift(x)`) and a key without a tree, the
/// leaves from the walks of the trees.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn commit(params: &Params, mseed: &[u8], salt: &[u8], x: &[u8]) -> Commitment {
    let (lambda, tau) = (params.lambda(), params.tau());
    let (ext, n, eta) = (params.ext(), params.n(), params.eta());
    let x_bytes = params.x_bytes();
    let delta = wipe::SecretVec::from_vec(x[..lambda].to_vec());
    let mut x0 = Lanes::zeroed(ext, n, tau + 1);
    let (mut u0, mut u1) = (Vec::with_capacity(tau), Vec::with_capacity(tau));
    let mut delta_x = Vec::with_capacity(tau);
    let com1 = walk_leaves(
        params,
        salt,
        |_| NO_LEAF,
        |_| crate::ggm::CtKnown::Signer {
            mseed,
            delta: &delta,
        },
        crate::ggm::OtKnown::Signer { mseed },
        |_| None,
        |e, fold| {
            let folded = finish_fold(params, fold, NO_LEAF);
            // ∆x[e] = x − x̄_Acc, public once signed
            let mut dx = x[..x_bytes].to_vec();
            crate::xor::xor_in(&mut dx, &folded.acc[..x_bytes]);
            if params.variant() == Variant::Ct {
                debug_assert!(dx[..lambda].iter().all(|&b| b == 0), "correlated trees");
                dx.drain(..lambda);
            }
            delta_x.push(dx.clone());
            for k in 0..n {
                x0.set(k, e, folded.x_fold[k]);
            }
            let mut u1e = wipe::SecretVec::from_vec(vec![0u16; eta]);
            for k in 0..eta {
                u1e[k] = ext.get(&folded.acc[x_bytes..], k);
            }
            u1.push(u1e);
            u0.push(folded.u_fold);
            dx
        },
    );
    Commitment {
        com1,
        x0,
        u0,
        u1,
        key: Key {
            salt: salt.to_vec(),
            mseed: wipe::SecretVec::from_vec(mseed.to_vec()),
            delta,
            delta_x,
            tree: None,
        },
    }
}

/// The verifier's view of every repetition in the low-memory mode: `com1[e]`, `P_x(r)` of every
/// repetition in τ lanes, `P_u(r)` and α1 of each.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) struct Evaluations {
    pub(crate) com1: Vec<Vec<u8>>,
    pub(crate) x_eval: Lanes,
    pub(crate) u_eval: Vec<Vec<u16>>,
    pub(crate) alpha1: Vec<Vec<u8>>,
}

/// `BLC.Eval(salt, opening, i*)` in the low-memory mode, the leaves from the walks of the trees
/// below the opening. The opening has the right length.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn eval(params: &Params, salt: &[u8], opening: &[u8], i_star: &[usize]) -> Evaluations {
    let (lambda, tau) = (params.lambda(), params.tau());
    let (ext, base, n, eta) = (params.ext(), params.base(), params.n(), params.eta());
    let (x_bytes, u_bytes) = (params.x_bytes(), params.u_bytes());
    // the parts of the opening of each repetition: its path (ct), the commitment of its hidden
    // leaf, ∆x (all of it, the λ first bytes zero for ct) and the bytes of it that com1 hashes, α1
    let path_bytes = params.log2_n() as usize * lambda;
    let ct_chunk = path_bytes + 2 * lambda + x_bytes - lambda + u_bytes;
    let (ot_path, ot_rest) = match params.variant() {
        Variant::Ct => (&opening[..0], opening),
        Variant::Ot { t_open } => opening.split_at(t_open * lambda),
    };
    let part = |e: usize| -> (&[u8], &[u8], &[u8], &[u8]) {
        match params.variant() {
            Variant::Ct => {
                let c = &opening[e * ct_chunk..(e + 1) * ct_chunk];
                let (path, rest) = c.split_at(path_bytes);
                let (hidden_com, rest) = rest.split_at(2 * lambda);
                let (dx_part, alpha1) = rest.split_at(x_bytes - lambda);
                (path, hidden_com, dx_part, alpha1)
            }
            Variant::Ot { .. } => {
                let (hidden_coms, rest) = ot_rest.split_at(tau * 2 * lambda);
                let (dxs, alphas) = rest.split_at(tau * x_bytes);
                (
                    &[][..],
                    &hidden_coms[e * 2 * lambda..(e + 1) * 2 * lambda],
                    &dxs[e * x_bytes..(e + 1) * x_bytes],
                    &alphas[e * u_bytes..(e + 1) * u_bytes],
                )
            }
        }
    };
    let hidden = match params.variant() {
        Variant::Ct => Vec::new(),
        Variant::Ot { .. } => ggm::hidden_leaf_indexes(params, i_star),
    };
    let mut out = Evaluations {
        com1: Vec::with_capacity(tau),
        x_eval: Lanes::zeroed(ext, n, tau),
        u_eval: Vec::with_capacity(tau),
        alpha1: Vec::with_capacity(tau),
    };
    out.com1 = walk_leaves(
        params,
        salt,
        |e| i_star[e],
        |e| crate::ggm::CtKnown::Verifier {
            path: part(e).0,
            i_star: i_star[e],
        },
        crate::ggm::OtKnown::Verifier {
            path: ot_path,
            hidden_leaves: &hidden,
        },
        |e| Some(part(e).1),
        |e, fold| {
            let (_, _, dx_hashed, alpha1) = part(e);
            let folded = finish_fold(params, fold, i_star[e]);
            debug_assert_eq!(folded.hidden_slot, i_star[e]);
            // ∆x whole: for ct its λ first bytes are zero and left out of the opening
            let dx_at = |k: usize| -> u8 {
                match params.variant() {
                    Variant::Ct => {
                        let bits = params.base_bits();
                        let skip = 8 * lambda / bits;
                        if k < skip {
                            0
                        } else {
                            base.get(dx_hashed, k - skip)
                        }
                    }
                    Variant::Ot { .. } => base.get(dx_hashed, k),
                }
            };
            let r = Ext::omega(i_star[e]);
            // P_x(r) = (∆x + x̄_Acc)·r − x̄_Fold, P_u(r) = ū_Acc·r − ū_Fold
            for k in 0..n {
                let v = dx_at(k) ^ base.get(&folded.acc[..x_bytes], k);
                out.x_eval
                    .set(k, e, ext.mul(base.lift(v), r) ^ folded.x_fold[k]);
            }
            out.u_eval.push(
                (0..eta)
                    .map(|k| ext.mul(ext.get(&folded.acc[x_bytes..], k), r) ^ folded.u_fold[k])
                    .collect(),
            );
            out.alpha1.push(alpha1.to_vec());
            dx_hashed.to_vec()
        },
    );
    out
}
