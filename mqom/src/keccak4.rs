//! SHAKE of four messages of one length at once on AVX2 (x86-64): Keccak-f\[1600\] (FIPS 202) on
//! four states, each 256-bit register holding one lane of the four. It hashes the commitments
//! `com1[e]` of four repetitions together (`Hash_7`, whose inputs have one length), as the
//! package's `BLC_Hash_com1_batch` does. The low-memory mode also runs two states on 128-bit
//! registers (SSE2), the same permutation. Where the processor has AVX-512 F and VL
//! ([`crate::x86::proof::Avx512vl`]), the permutation takes θ's parities and χ by `VPTERNLOGQ`
//! (three inputs an instruction) and the rotations by `VPROLQ`, on the same registers, about half
//! the instructions of a round, and the state stays in the 32 vector registers. No branch and no
//! address depends on the data.

#[cfg(quadric_mqom_memory = "low")]
use core::arch::x86_64::__m128i;
use core::arch::x86_64::{
    __m256i, _mm256_andnot_si256, _mm256_or_si256, _mm256_rol_epi64, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256,
    _mm256_ternarylogic_epi64, _mm256_xor_si256,
};
#[cfg(quadric_mqom_memory = "low")]
use core::arch::x86_64::{
    _mm_andnot_si128, _mm_or_si128, _mm_rol_epi64, _mm_set1_epi64x, _mm_setzero_si128,
    _mm_slli_epi64, _mm_srli_epi64, _mm_ternarylogic_epi64, _mm_xor_si128,
};

use crate::x86::v256;

/// The round constants of ι (FIPS 202, section 3.2.5), the single sponge's.
pub(crate) use crate::xof::sponge::RC;

/// The largest rate, SHAKE-128's, in bytes.
const RATE_MAX: usize = 168;

/// The first `outs[i].len()` bytes of SHAKE-128 (`lambda` = 16) or SHAKE-256 of `msgs[i]`, for
/// four messages of one length and four outputs of one length.
///
/// # Panics
/// If the processor lacks AVX2 or the lengths differ.
pub(crate) fn shake_x4(lambda: usize, msgs: [&[u8]; 4], outs: [&mut [u8]; 4]) {
    let Some(_proof) = crate::x86::proof::Avx2::detect() else {
        panic!("AVX2");
    };
    let rate = if lambda == 16 { 168 } else { 136 };
    let len = msgs[0].len();
    assert!(
        msgs.iter().all(|m| m.len() == len),
        "messages of one length"
    );
    assert!(
        outs.iter().all(|o| o.len() == outs[0].len()),
        "outputs of one length"
    );
    if let Some(_vl) = crate::x86::proof::Avx512vl::detect() {
        // SAFETY: the processor has AVX2, AVX-512 F and VL: `_vl` is the proof.
        unsafe { sponge::<true>(rate, msgs, outs) }
    } else {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        unsafe { sponge::<false>(rate, msgs, outs) }
    }
}

/// The permutation of the four states: [`permute_vl`] with `VL`, else [`permute`].
///
/// # Safety
/// The processor has AVX2, and with `VL` AVX-512 F and VL too.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn permute_x4<const VL: bool>(a: &mut [__m256i; 25]) {
    if VL {
        // SAFETY: the caller's processor has AVX-512 F and VL.
        unsafe { permute_vl(a) }
    } else {
        permute(a)
    }
}

/// [`shake_x4`] once checked, on [`permute_x4::<VL>`].
///
/// # Safety
/// The processor has AVX2, and with `VL` AVX-512 F and VL too.
#[target_feature(enable = "avx2")]
unsafe fn sponge<const VL: bool>(rate: usize, msgs: [&[u8]; 4], mut outs: [&mut [u8]; 4]) {
    let lanes = rate / 8;
    let len = msgs[0].len();
    let mut a = [_mm256_setzero_si256(); 25];
    let mut off = 0;
    while off + rate <= len {
        for (i, lane) in a.iter_mut().enumerate().take(lanes) {
            *lane = absorb_word(*lane, &msgs, off + 8 * i);
        }
        // SAFETY: the processor has the instructions (the caller).
        unsafe { permute_x4::<VL>(&mut a) };
        off += rate;
    }
    // the last block: the rest of each message, SHAKE's domain bits 1111 and the padding 10*1
    let mut last = [[0u8; RATE_MAX]; 4];
    for (block, msg) in last.iter_mut().zip(&msgs) {
        let rest = &msg[off..];
        block[..rest.len()].copy_from_slice(rest);
        block[rest.len()] ^= 0x1f;
        block[rate - 1] ^= 0x80;
    }
    let blocks = [&last[0][..], &last[1][..], &last[2][..], &last[3][..]];
    for (i, lane) in a.iter_mut().enumerate().take(lanes) {
        *lane = absorb_word(*lane, &blocks, 8 * i);
    }
    // SAFETY: the processor has the instructions (the caller).
    unsafe { permute_x4::<VL>(&mut a) };
    // the output, a block of the rate at a time
    let total = outs[0].len();
    let mut start = 0;
    loop {
        let mut words = [0u64; 4];
        for (i, lane) in a.iter().enumerate().take(lanes) {
            let at = start + 8 * i;
            if at >= total {
                break;
            }
            // SAFETY: four words, 32 bytes, unaligned store.
            unsafe { _mm256_storeu_si256(words.as_mut_ptr().cast(), *lane) };
            let n = (total - at).min(8);
            for (out, w) in outs.iter_mut().zip(words) {
                // from a general register (`MOV`): left to it, LLVM stores the word straight
                // from the vector register by `VMOVLPS`, which Intel's list does not name
                let w = crate::barrier::opaque(w);
                out[at..at + n].copy_from_slice(&w.to_le_bytes()[..n]);
            }
        }
        start += rate;
        if start >= total {
            break;
        }
        // SAFETY: the processor has the instructions (the caller).
        unsafe { permute_x4::<VL>(&mut a) };
    }
}

/// A sponge of `$calls` SHAKE calls absorbed and then squeezed in lockstep on registers of type
/// `$v`, each holding one lane of every call, compiled for `$feature` (`$permute`, `$absorb`,
/// `$zero` and `$word` of the same registers). The sponge holds the proof of `$what` that
/// `$detect` makes (`$proof`), on which the calls of that code rest.
#[cfg(quadric_mqom_memory = "low")]
macro_rules! lockstep_sponge {
    (
        $(#[$doc:meta])*
        $name:ident, $calls:literal, $v:ty, $feature:tt, $what:literal, $proof:ty, $detect:expr,
        $permute:ident, $absorb:ident, $zero:ident, $setzero:ident, $word:ident
    ) => {
        $(#[$doc])*
        pub(crate) struct $name {
            a: [$v; 25],
            rate: usize,
            /// The bytes of the current block absorbed (absorbing) or read (squeezing).
            pos: usize,
            _proof: $proof,
        }

        impl $name {
            #[doc = concat!("Empty calls of SHAKE-128 (`lambda` = 16) or SHAKE-256.\n\n",
                "# Panics\nIf the processor lacks ", $what, ".")]
            pub(crate) fn new(lambda: usize) -> Self {
                let Some(proof) = $detect else {
                    panic!($what);
                };
                Self {
                    // SAFETY: the processor has the instructions: `proof` is the proof.
                    a: unsafe { $zero() },
                    rate: if lambda == 16 { 168 } else { 136 },
                    pos: 0,
                    _proof: proof,
                }
            }

            /// Byte `at` of the rate of call `k`: the state as bytes, lane `x + 5y` of the calls
            /// side by side, the first call's in the low eight bytes.
            fn byte(&mut self, k: usize, at: usize) -> &mut u8 {
                // SAFETY: the state is initialized bytes of plain data, 25 registers.
                let bytes = unsafe {
                    core::slice::from_raw_parts_mut(
                        self.a.as_mut_ptr().cast::<u8>(),
                        core::mem::size_of::<[$v; 25]>(),
                    )
                };
                &mut bytes[8 * $calls * (at / 8) + 8 * k + at % 8]
            }

            /// Lane `lane` of call `k` as a word: the state as words, the lanes of the calls side
            /// by side.
            fn word(&mut self, k: usize, lane: usize) -> &mut u64 {
                // SAFETY: the state is initialized words of plain data, 25 registers, aligned
                // for its registers and so for words.
                let words = unsafe {
                    core::slice::from_raw_parts_mut(
                        self.a.as_mut_ptr().cast::<u64>(),
                        core::mem::size_of::<[$v; 25]>() / 8,
                    )
                };
                &mut words[$calls * lane + k]
            }

            /// The bytes before the first whole lane, and the whole lanes, of `take` bytes of
            /// the rate from byte `self.pos` on (within one block).
            fn split(&self, take: usize) -> (usize, usize) {
                let head = ((8 - self.pos % 8) % 8).min(take);
                (head, (take - head) / 8)
            }

            /// XORs `part` into the rate of call `k` from byte `self.pos` on, within one block:
            /// the bytes up to the first whole lane one at a time, then a word a lane through a
            /// general register ([`crate::barrier::opaque`], so that LLVM keeps the words in
            /// `MOV` and `XOR`), then the last bytes.
            fn xor_part(&mut self, k: usize, part: &[u8]) {
                let pos = self.pos;
                let (head, lanes) = self.split(part.len());
                for (i, &b) in part[..head].iter().enumerate() {
                    *self.byte(k, pos + i) ^= b;
                }
                let words = part[head..head + 8 * lanes].as_chunks::<8>().0;
                for (l, w) in words.iter().enumerate() {
                    let w = crate::barrier::opaque(u64::from_le_bytes(*w));
                    *self.word(k, (pos + head) / 8 + l) ^= w;
                }
                for (i, &b) in part.iter().enumerate().skip(head + 8 * lanes) {
                    *self.byte(k, pos + i) ^= b;
                }
            }

            /// The bytes of the rate of call `k` from byte `self.pos` on into `out`, within one
            /// block, as `xor_part` reads them.
            fn copy_part(&mut self, k: usize, out: &mut [u8]) {
                let pos = self.pos;
                let (head, lanes) = self.split(out.len());
                for (i, o) in out[..head].iter_mut().enumerate() {
                    *o = *self.byte(k, pos + i);
                }
                let words = out[head..head + 8 * lanes].as_chunks_mut::<8>().0;
                for (l, o) in words.iter_mut().enumerate() {
                    *o = crate::barrier::opaque(*self.word(k, (pos + head) / 8 + l)).to_le_bytes();
                }
                for (i, o) in out.iter_mut().enumerate().skip(head + 8 * lanes) {
                    *o = *self.byte(k, pos + i);
                }
            }

            /// Absorbs `parts[i]` into call `i`, parts of one length.
            pub(crate) fn update(&mut self, parts: [&[u8]; $calls]) {
                let len = parts[0].len();
                assert!(parts.iter().all(|p| p.len() == len), "parts of one length");
                let rate = self.rate;
                let mut off = 0;
                while off < len {
                    if self.pos == 0 && len - off >= rate {
                        // a whole block straight from the parts, a word of each call at a time
                        // SAFETY: the processor has the instructions: the sponge holds the proof.
                        unsafe { $absorb(&mut self.a, rate, &parts, off) };
                        off += rate;
                        continue;
                    }
                    let take = (rate - self.pos).min(len - off);
                    for (k, part) in parts.iter().enumerate() {
                        self.xor_part(k, &part[off..off + take]);
                    }
                    self.pos += take;
                    off += take;
                    if self.pos == rate {
                        // SAFETY: the processor has the instructions: the sponge holds the proof.
                        unsafe { $permute(&mut self.a) };
                        self.pos = 0;
                    }
                }
            }

            /// Ends the input of the calls (SHAKE's domain bits 1111 and the padding 10*1): the
            /// output follows (`read`).
            pub(crate) fn finalize(&mut self) {
                let (rate, pos) = (self.rate, self.pos);
                for k in 0..$calls {
                    *self.byte(k, pos) ^= 0x1f;
                    *self.byte(k, rate - 1) ^= 0x80;
                }
                // SAFETY: the processor has the instructions: the sponge holds the proof.
                unsafe { $permute(&mut self.a) };
                self.pos = 0;
            }

            /// The next `outs[i].len()` bytes of the output of call `i`, outputs of one length.
            pub(crate) fn read(&mut self, mut outs: [&mut [u8]; $calls]) {
                let len = outs[0].len();
                assert!(outs.iter().all(|o| o.len() == len), "outputs of one length");
                let rate = self.rate;
                let mut done = 0;
                while done < len {
                    if self.pos == rate {
                        // SAFETY: the processor has the instructions: the sponge holds the proof.
                        unsafe { $permute(&mut self.a) };
                        self.pos = 0;
                    }
                    let take = (rate - self.pos).min(len - done);
                    for (k, out) in outs.iter_mut().enumerate() {
                        self.copy_part(k, &mut out[done..done + take]);
                    }
                    self.pos += take;
                    done += take;
                }
            }
        }

        /// A state of zeros.
        ///
        /// # Safety
        /// The processor has the instructions.
        #[target_feature(enable = $feature)]
        unsafe fn $zero() -> [$v; 25] {
            [$setzero(); 25]
        }

        /// XORs the rate's words at byte `at` of the sources into the state, then the
        /// permutation.
        ///
        /// # Safety
        /// The processor has the instructions.
        #[target_feature(enable = $feature)]
        unsafe fn $absorb(a: &mut [$v; 25], rate: usize, src: &[&[u8]; $calls], at: usize) {
            for (i, lane) in a.iter_mut().enumerate().take(rate / 8) {
                *lane = $word(*lane, src, at + 8 * i);
            }
            // SAFETY: the processor has the instructions (the caller).
            unsafe { $permute(a) };
        }
    };
}

/// [`permute_vl`] where the processor has AVX-512 F and VL ([`crate::x86::proof::Avx512vl`]),
/// else [`permute`]: the permutation of [`Sponge4`].
///
/// # Safety
/// The processor has AVX2.
#[cfg(quadric_mqom_memory = "low")]
#[inline]
unsafe fn permute4_any(a: &mut [__m256i; 25]) {
    if let Some(_vl) = crate::x86::proof::Avx512vl::detect() {
        // SAFETY: the processor has AVX-512 F and VL: `_vl` is the proof.
        unsafe { permute_vl(a) }
    } else {
        // SAFETY: the processor has AVX2 (the caller).
        unsafe { permute(a) }
    }
}

/// [`permute2_vl`] where the processor has AVX-512 F and VL, else [`permute2`]: the permutation
/// of [`Sponge2`].
///
/// # Safety
/// The processor has AVX2 (the condition of [`Sponge2::new`]).
#[cfg(quadric_mqom_memory = "low")]
#[inline]
unsafe fn permute2_any(a: &mut [__m128i; 25]) {
    if let Some(_vl) = crate::x86::proof::Avx512vl::detect() {
        // SAFETY: the processor has AVX-512 F and VL: `_vl` is the proof.
        unsafe { permute2_vl(a) }
    } else {
        // SAFETY: the target enables SSE2 (the cfg of this module).
        unsafe { permute2(a) }
    }
}

#[cfg(quadric_mqom_memory = "low")]
lockstep_sponge!(
    /// Four SHAKE calls absorbed and then squeezed in lockstep on AVX2, the same number of bytes
    /// into or out of each at every step: the low-memory mode's matrices Γ, read a row at a time.
    /// Bytes that do not fill a block go straight into the state, so that the state is the
    /// sponge's only memory. Public data only (not wiped).
    Sponge4,
    4,
    __m256i,
    "avx2",
    "AVX2",
    crate::x86::proof::Avx2,
    crate::x86::proof::Avx2::detect(),
    permute4_any,
    absorb,
    zero_state,
    _mm256_setzero_si256,
    absorb_word
);

#[cfg(quadric_mqom_memory = "low")]
lockstep_sponge!(
    /// Two SHAKE calls absorbed and then squeezed in lockstep on 128-bit registers (SSE2), as
    /// [`Sponge4`]: the low-memory mode's commitments `com1[e]` of two repetitions, whose inputs
    /// come a group of leaves at a time, where the processor has AVX2 (the walks of two trees
    /// at a time, whose heap stays below that of one tree in 0.1.4, where four did not). The
    /// four-way permutation with two of its lanes in use took as long as this one (555 against
    /// 557 ns on an AMD EPYC, Zen 3), and this state is half the size (400 bytes).
    Sponge2,
    2,
    __m128i,
    "sse2",
    "AVX2",
    crate::x86::proof::Avx2,
    crate::x86::proof::Avx2::detect(),
    permute2_any,
    absorb2,
    zero_state2,
    _mm_setzero_si128,
    absorb_word2
);

/// `lane` XORed with the words at byte `at` of the four messages, the first message's in the low
/// lane: `VMOVQ`, `VPUNPCKLQDQ`, `VINSERTI128` and `VPXOR` in assembly, where LLVM would take
/// `VMOVHPS` or `VMOVLHPS` and `VXORPS`, which Intel's list of data-operand-independent-timing
/// instructions does not name.
#[target_feature(enable = "avx2")]
#[inline]
fn absorb_word(lane: __m256i, msgs: &[&[u8]; 4], at: usize) -> __m256i {
    let p = |m: &[u8]| m[at..at + 8].as_ptr();
    let r: __m256i;
    // SAFETY: four reads of eight bytes in bounds (above), instructions of AVX2 (this
    // function's).
    unsafe {
        core::arch::asm!(
            "vmovq {a}, qword ptr [{p0}]",
            "vmovq {b}, qword ptr [{p1}]",
            "vpunpcklqdq {a}, {a}, {b}",
            "vmovq {b}, qword ptr [{p2}]",
            "vmovq {c}, qword ptr [{p3}]",
            "vpunpcklqdq {b}, {b}, {c}",
            "vinserti128 {r}, {a:y}, {b}, 1",
            "vpxor {r}, {r}, {lane}",
            p0 = in(reg) p(msgs[0]),
            p1 = in(reg) p(msgs[1]),
            p2 = in(reg) p(msgs[2]),
            p3 = in(reg) p(msgs[3]),
            lane = in(ymm_reg) lane,
            a = out(xmm_reg) _,
            b = out(xmm_reg) _,
            c = out(xmm_reg) _,
            r = out(ymm_reg) r,
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    r
}

/// `lane` XORed with the words at byte `at` of the two messages, the first message's in the low
/// lane: `MOVQ` and `PUNPCKLQDQ` (VEX where the target has AVX) in assembly, and `PXOR`, as
/// [`absorb_word`].
#[cfg(quadric_mqom_memory = "low")]
#[target_feature(enable = "sse2")]
#[inline]
fn absorb_word2(lane: __m128i, msgs: &[&[u8]; 2], at: usize) -> __m128i {
    crate::x86::v128::xor(lane, gather2(msgs, at))
}

/// The words at byte `at` of the two messages, the first message's in the low lane: `MOVQ` and
/// `PUNPCKLQDQ` (VEX where the target has AVX) in assembly.
#[cfg(quadric_mqom_memory = "low")]
#[target_feature(enable = "sse2")]
#[inline]
fn gather2(msgs: &[&[u8]; 2], at: usize) -> __m128i {
    let p = |m: &[u8]| m[at..at + 8].as_ptr();
    let r: __m128i;
    // SAFETY: two reads of eight bytes in bounds (above), instructions of SSE2 (or their VEX
    // forms where the target has AVX).
    unsafe {
        #[cfg(target_feature = "avx")]
        core::arch::asm!(
            "vmovq {r}, qword ptr [{p0}]",
            "vmovq {t}, qword ptr [{p1}]",
            "vpunpcklqdq {r}, {r}, {t}",
            p0 = in(reg) p(msgs[0]),
            p1 = in(reg) p(msgs[1]),
            r = out(xmm_reg) r,
            t = out(xmm_reg) _,
            options(pure, readonly, nostack, preserves_flags),
        );
        #[cfg(not(target_feature = "avx"))]
        core::arch::asm!(
            "movq {r}, qword ptr [{p0}]",
            "movq {t}, qword ptr [{p1}]",
            "punpcklqdq {r}, {t}",
            p0 = in(reg) p(msgs[0]),
            p1 = in(reg) p(msgs[1]),
            r = out(xmm_reg) r,
            t = out(xmm_reg) _,
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    r
}

/// Keccak-f\[1600\] on as many states as a register of `$v` has 64-bit lanes, lane `x + 5y` of
/// every state in `a[x + 5y]` (`$permute`), and the rotation of every lane (`$rol`), compiled for
/// `$feature` on its intrinsics.
macro_rules! keccak_f1600 {
    (
        $feature:tt, $v:ty, $permute:ident, $rol:ident, $xor:ident, $pxor:path, $or:ident,
        $andnot:ident, $slli:ident, $srli:ident, $setzero:ident, $set1:ident
    ) => {
        /// Rotation of every lane left by `L` bits, `R = 64 − L`.
        #[target_feature(enable = $feature)]
        #[inline]
        fn $rol<const L: i32, const R: i32>(v: $v) -> $v {
            $or($slli::<L>(v), $srli::<R>(v))
        }

        /// Keccak-f\[1600\] on the states, lane `x + 5y` of every state in `a[x + 5y]`.
        #[target_feature(enable = $feature)]
        fn $permute(a: &mut [$v; 25]) {
            for rc in RC {
                // θ, the parities by `$pxor` in assembly: LLVM took `VXORPS` for them, which
                // Intel's list does not name (the other XORs meet the shifts of the rotations,
                // integer instructions, and stay `VPXOR`)
                let mut c = [$setzero(); 5];
                for (x, cx) in c.iter_mut().enumerate() {
                    *cx = $pxor(
                        $pxor($pxor(a[x], a[x + 5]), a[x + 10]),
                        $pxor(a[x + 15], a[x + 20]),
                    );
                }
                for x in 0..5 {
                    let d = $xor(c[(x + 4) % 5], $rol::<1, 63>(c[(x + 1) % 5]));
                    for y in 0..5 {
                        a[x + 5 * y] = $xor(a[x + 5 * y], d);
                    }
                }
                // ρ and π: lane (x, y) rotated by its offset into lane (y, 2x + 3y)
                let b = [
                    a[0],
                    $rol::<44, 20>(a[6]),
                    $rol::<43, 21>(a[12]),
                    $rol::<21, 43>(a[18]),
                    $rol::<14, 50>(a[24]),
                    $rol::<28, 36>(a[3]),
                    $rol::<20, 44>(a[9]),
                    $rol::<3, 61>(a[10]),
                    $rol::<45, 19>(a[16]),
                    $rol::<61, 3>(a[22]),
                    $rol::<1, 63>(a[1]),
                    $rol::<6, 58>(a[7]),
                    $rol::<25, 39>(a[13]),
                    $rol::<8, 56>(a[19]),
                    $rol::<18, 46>(a[20]),
                    $rol::<27, 37>(a[4]),
                    $rol::<36, 28>(a[5]),
                    $rol::<10, 54>(a[11]),
                    $rol::<15, 49>(a[17]),
                    $rol::<56, 8>(a[23]),
                    $rol::<62, 2>(a[2]),
                    $rol::<55, 9>(a[8]),
                    $rol::<39, 25>(a[14]),
                    $rol::<41, 23>(a[15]),
                    $rol::<2, 62>(a[21]),
                ];
                // χ
                for y in 0..5 {
                    for x in 0..5 {
                        a[x + 5 * y] = $xor(
                            b[x + 5 * y],
                            $andnot(b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]),
                        );
                    }
                }
                // ι
                a[0] = $xor(a[0], $set1(rc as i64));
            }
        }
    };
}

keccak_f1600!(
    "avx2",
    __m256i,
    permute,
    rol,
    _mm256_xor_si256,
    v256::xor,
    _mm256_or_si256,
    _mm256_andnot_si256,
    _mm256_slli_epi64,
    _mm256_srli_epi64,
    _mm256_setzero_si256,
    _mm256_set1_epi64x
);

#[cfg(quadric_mqom_memory = "low")]
keccak_f1600!(
    "sse2",
    __m128i,
    permute2,
    rol2,
    _mm_xor_si128,
    crate::x86::v128::xor,
    _mm_or_si128,
    _mm_andnot_si128,
    _mm_slli_epi64,
    _mm_srli_epi64,
    _mm_setzero_si128,
    _mm_set1_epi64x
);

/// Keccak-f\[1600\] as [`keccak_f1600`] (`$permute`), with AVX-512 F and VL on registers of `$v`:
/// each parity of θ is two `VPTERNLOGQ` of three inputs (`0x96`, `a ⊕ b ⊕ c`), χ one `VPTERNLOGQ`
/// a lane (`0xd2`, `a ⊕ (¬b ∧ c)`), every rotation one `VPROLQ`. Every lane is a local of its
/// own, indexed by no variable, so that the 25 lanes of the states stay in registers (32 with
/// AVX-512) from the first round to the last.
macro_rules! keccak_f1600_vl {
    ($v:ty, $permute:ident, $tern:ident, $rol:ident, $xor:ident, $set1:ident) => {
        /// Keccak-f\[1600\] on the states, lane `x + 5y` of every state in `a[x + 5y]`.
        #[target_feature(enable = "avx512f,avx512vl")]
        fn $permute(a: &mut [$v; 25]) {
            let [
                mut a00,
                mut a01,
                mut a02,
                mut a03,
                mut a04,
                mut a05,
                mut a06,
                mut a07,
                mut a08,
                mut a09,
                mut a10,
                mut a11,
                mut a12,
                mut a13,
                mut a14,
                mut a15,
                mut a16,
                mut a17,
                mut a18,
                mut a19,
                mut a20,
                mut a21,
                mut a22,
                mut a23,
                mut a24,
            ] = *a;
            for rc in RC {
                // θ: the parities of the columns, each lane plus the parities beside it
                let c0 = $tern::<0x96>($tern::<0x96>(a00, a05, a10), a15, a20);
                let c1 = $tern::<0x96>($tern::<0x96>(a01, a06, a11), a16, a21);
                let c2 = $tern::<0x96>($tern::<0x96>(a02, a07, a12), a17, a22);
                let c3 = $tern::<0x96>($tern::<0x96>(a03, a08, a13), a18, a23);
                let c4 = $tern::<0x96>($tern::<0x96>(a04, a09, a14), a19, a24);
                let d0 = $xor(c4, $rol::<1>(c1));
                let d1 = $xor(c0, $rol::<1>(c2));
                let d2 = $xor(c1, $rol::<1>(c3));
                let d3 = $xor(c2, $rol::<1>(c4));
                let d4 = $xor(c3, $rol::<1>(c0));
                // ρ and π: lane (x, y) rotated by its offset into lane (y, 2x + 3y)
                let b00 = $xor(a00, d0);
                let b01 = $rol::<44>($xor(a06, d1));
                let b02 = $rol::<43>($xor(a12, d2));
                let b03 = $rol::<21>($xor(a18, d3));
                let b04 = $rol::<14>($xor(a24, d4));
                let b05 = $rol::<28>($xor(a03, d3));
                let b06 = $rol::<20>($xor(a09, d4));
                let b07 = $rol::<3>($xor(a10, d0));
                let b08 = $rol::<45>($xor(a16, d1));
                let b09 = $rol::<61>($xor(a22, d2));
                let b10 = $rol::<1>($xor(a01, d1));
                let b11 = $rol::<6>($xor(a07, d2));
                let b12 = $rol::<25>($xor(a13, d3));
                let b13 = $rol::<8>($xor(a19, d4));
                let b14 = $rol::<18>($xor(a20, d0));
                let b15 = $rol::<27>($xor(a04, d4));
                let b16 = $rol::<36>($xor(a05, d0));
                let b17 = $rol::<10>($xor(a11, d1));
                let b18 = $rol::<15>($xor(a17, d2));
                let b19 = $rol::<56>($xor(a23, d3));
                let b20 = $rol::<62>($xor(a02, d2));
                let b21 = $rol::<55>($xor(a08, d3));
                let b22 = $rol::<39>($xor(a14, d4));
                let b23 = $rol::<41>($xor(a15, d0));
                let b24 = $rol::<2>($xor(a21, d1));
                // χ
                a00 = $tern::<0xd2>(b00, b01, b02);
                a01 = $tern::<0xd2>(b01, b02, b03);
                a02 = $tern::<0xd2>(b02, b03, b04);
                a03 = $tern::<0xd2>(b03, b04, b00);
                a04 = $tern::<0xd2>(b04, b00, b01);
                a05 = $tern::<0xd2>(b05, b06, b07);
                a06 = $tern::<0xd2>(b06, b07, b08);
                a07 = $tern::<0xd2>(b07, b08, b09);
                a08 = $tern::<0xd2>(b08, b09, b05);
                a09 = $tern::<0xd2>(b09, b05, b06);
                a10 = $tern::<0xd2>(b10, b11, b12);
                a11 = $tern::<0xd2>(b11, b12, b13);
                a12 = $tern::<0xd2>(b12, b13, b14);
                a13 = $tern::<0xd2>(b13, b14, b10);
                a14 = $tern::<0xd2>(b14, b10, b11);
                a15 = $tern::<0xd2>(b15, b16, b17);
                a16 = $tern::<0xd2>(b16, b17, b18);
                a17 = $tern::<0xd2>(b17, b18, b19);
                a18 = $tern::<0xd2>(b18, b19, b15);
                a19 = $tern::<0xd2>(b19, b15, b16);
                a20 = $tern::<0xd2>(b20, b21, b22);
                a21 = $tern::<0xd2>(b21, b22, b23);
                a22 = $tern::<0xd2>(b22, b23, b24);
                a23 = $tern::<0xd2>(b23, b24, b20);
                a24 = $tern::<0xd2>(b24, b20, b21);
                // ι
                a00 = $xor(a00, $set1(rc as i64));
            }
            *a = [
                a00, a01, a02, a03, a04, a05, a06, a07, a08, a09, a10, a11, a12, a13, a14, a15,
                a16, a17, a18, a19, a20, a21, a22, a23, a24,
            ];
        }
    };
}

keccak_f1600_vl!(
    __m256i,
    permute_vl,
    _mm256_ternarylogic_epi64,
    _mm256_rol_epi64,
    _mm256_xor_si256,
    _mm256_set1_epi64x
);

#[cfg(quadric_mqom_memory = "low")]
keccak_f1600_vl!(
    __m128i,
    permute2_vl,
    _mm_ternarylogic_epi64,
    _mm_rol_epi64,
    _mm_xor_si128,
    _mm_set1_epi64x
);

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    #[cfg(quadric_mqom_memory = "low")]
    use core::arch::x86_64::_mm_set_epi64x;
    use core::arch::x86_64::_mm256_set_epi64x;

    use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

    use super::*;

    /// The AVX-512 permutations against the AVX2 and SSE2 ones, on states of random words, where
    /// the processor has AVX-512 F and VL ([`shake_x4`] then runs only the first).
    #[test]
    fn avx512_permutations_match() {
        let Some(_vl) = crate::x86::proof::Avx512vl::detect() else {
            return;
        };
        let mut state = 0x7065_726d_7574u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as i64
        };
        for _ in 0..50 {
            let mut a: [__m256i; 25] = core::array::from_fn(|_| unsafe {
                _mm256_set_epi64x(next(), next(), next(), next())
            });
            let mut b = a;
            // SAFETY: the processor has AVX2, AVX-512 F and VL: `_vl` is the proof.
            unsafe {
                permute(&mut a);
                permute_vl(&mut b);
            }
            // SAFETY: plain data of the same size.
            let (wa, wb) = unsafe {
                (
                    core::mem::transmute::<[__m256i; 25], [[u64; 4]; 25]>(a),
                    core::mem::transmute::<[__m256i; 25], [[u64; 4]; 25]>(b),
                )
            };
            assert_eq!(wa, wb);
            #[cfg(quadric_mqom_memory = "low")]
            {
                let mut a: [__m128i; 25] =
                    core::array::from_fn(|_| unsafe { _mm_set_epi64x(next(), next()) });
                let mut b = a;
                // SAFETY: SSE2, and the processor has AVX-512 F and VL: `_vl` is the proof.
                unsafe {
                    permute2(&mut a);
                    permute2_vl(&mut b);
                }
                // SAFETY: plain data of the same size.
                let (wa, wb) = unsafe {
                    (
                        core::mem::transmute::<[__m128i; 25], [[u64; 2]; 25]>(a),
                        core::mem::transmute::<[__m128i; 25], [[u64; 2]; 25]>(b),
                    )
                };
                assert_eq!(wa, wb);
            }
        }
    }

    /// The four-way sponge against the `shake` crate's, for both rates, messages around the block
    /// boundaries and outputs of 2λ bytes, then outputs around the rates.
    #[test]
    fn four_way_sponge_is_shake() {
        if crate::x86::proof::Avx2::detect().is_none() {
            return;
        }
        let mut state = 0x6b65_6363_616bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        for lambda in [16, 24, 32] {
            for len in [
                0usize, 1, 7, 8, 135, 136, 137, 167, 168, 169, 335, 336, 1000, 4099,
            ] {
                let msgs: Vec<Vec<u8>> =
                    (0..4).map(|_| (0..len).map(|_| next()).collect()).collect();
                let outs = if len == 335 {
                    [0usize, 1, 135, 136, 137, 167, 168, 169, 336, 337, 600, 2048].to_vec()
                } else {
                    [2 * lambda].to_vec()
                };
                for out_len in outs {
                    let mut o: Vec<Vec<u8>> = (0..4).map(|_| alloc::vec![0u8; out_len]).collect();
                    {
                        let [o0, o1, o2, o3] = &mut o[..] else {
                            unreachable!()
                        };
                        shake_x4(
                            lambda,
                            [&msgs[0], &msgs[1], &msgs[2], &msgs[3]],
                            [&mut o0[..], &mut o1[..], &mut o2[..], &mut o3[..]],
                        );
                    }
                    for (msg, out) in msgs.iter().zip(&o) {
                        let mut want = alloc::vec![0u8; out_len];
                        if lambda == 16 {
                            let mut h = Shake128::default();
                            h.update(msg);
                            h.finalize_xof().read(&mut want);
                        } else {
                            let mut h = Shake256::default();
                            h.update(msg);
                            h.finalize_xof().read(&mut want);
                        }
                        assert_eq!(*out, want, "λ {lambda}, {len} bytes, {out_len} out");
                    }
                }
            }
        }
    }
}
