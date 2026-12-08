//! Rejection sampling (Algorithm 10, `RejSamp`): τ pseudorandom bytes, each masked to ⌈log2 q⌉
//! bits, give n elements of F_q. The masked value q is rejected: each occurrence among the first n
//! is replaced, from left to right, by the next value other than q among the τ − n bytes after
//! them, and by 0 once those run out.
//!
//! [`public`] does so with branches, for P1, P2 and the hash of the message in verification.
//! [`secret`] gives the same output with no branch and no address that depends on the bytes, for
//! the secret matrix S', the vinegar variables, the free variables of the solution and the hashes
//! of the salts that signing tries: two order-preserving compactions and one expansion, each a
//! logarithmic number of data-parallel rounds.

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

/// Rejection sampling on public bytes: the first `n` bytes of `buf` become the elements. For
/// q = 31 and 127 the head is masked eight bytes at a time, and a word test finds the bytes equal
/// to q: a word without one, the common case, costs a few instructions, and each rejected byte
/// takes the next accepted byte of the tail, read only as far as needed. For q = 7 one byte in
/// eight is rejected, which would mispredict that loop often, so the selections are branch-free
/// ([`public_dense`]).
pub(crate) fn public(buf: &mut [u8], n: usize, q: u8) {
    if q == 7 {
        return public_dense(buf, n, q);
    }
    const LOW: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let (head, aux) = buf.split_at_mut(n);
    let mut tail = aux.iter().map(|&x| x & q).filter(|&x| x != q);
    let qs = u64::from_le_bytes([q; 8]);
    let (words, rest) = head.as_chunks_mut::<8>();
    for w in words {
        let v = u64::from_le_bytes(*w) & qs;
        // t has a zero byte exactly where v holds q, and every byte of t is below 128, so
        // `t + 0x7f` sets the top bit of a byte exactly where that byte of t is not zero
        let t = v ^ qs;
        let mut rejected = !(t + LOW) & HIGH;
        let mut bytes = v.to_le_bytes();
        while rejected != 0 {
            let i = (rejected.trailing_zeros() / 8) as usize;
            bytes[i] = tail.next().unwrap_or(0);
            rejected &= rejected - 1;
        }
        *w = bytes;
    }
    for x in rest {
        let v = *x & q;
        *x = if v == q { tail.next().unwrap_or(0) } else { v };
    }
}

/// [`public`] for a q that rejects often: the accepted bytes of the tail move to its front, zeros
/// after them, then each rejected byte of the head takes the next of them without a branch.
#[inline(never)]
fn public_dense(buf: &mut [u8], n: usize, q: u8) {
    let (head, aux) = buf.split_at_mut(n);
    let mut accepted = 0;
    for i in 0..aux.len() {
        let x = aux[i] & q;
        aux[accepted] = x;
        accepted += usize::from(x != q);
    }
    // the tail, read 16 bytes past its last accepted byte: zeros, the value once they run out
    let mut tail = vec![0u8; accepted + 32];
    tail[..accepted].copy_from_slice(&aux[..accepted]);
    let mut next = 0;
    let (chunks, rest) = head.as_chunks_mut::<16>();
    for chunk in chunks {
        next = fill_rejected(chunk, q, &tail, next.min(accepted));
    }
    for x in rest.iter_mut() {
        let v = *x & q;
        let rejected = v == q;
        *x = if rejected {
            tail[next.min(accepted)]
        } else {
            v
        };
        next += usize::from(rejected);
    }
}

/// Masks the 16 bytes of `chunk`, replaces the bytes equal to q by `tail[next..]` in order, and
/// returns the new `next`: the place of each among the rejected ones is a prefix count, eight
/// bytes at a time by a multiplication by `0x0101…01` (each count below 256), and the values come
/// from a window of 16 bytes of the tail.
#[inline(always)]
fn fill_rejected(chunk: &mut [u8; 16], q: u8, tail: &[u8], next: usize) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let window = tail[next..].first_chunk::<16>().unwrap();
    let mut v = [0u8; 16];
    let mut rejected = [0u64; 2];
    for (half, r) in rejected.iter_mut().enumerate() {
        let mut flags = 0u64;
        for i in 0..8 {
            let x = chunk[8 * half + i] & q;
            v[8 * half + i] = x;
            flags |= u64::from(x == q) << (8 * i);
        }
        *r = flags;
    }
    let [lo, hi] = rejected;
    let before = lo.wrapping_mul(ONES);
    let count_lo = (before >> 56) as usize;
    let after = hi
        .wrapping_mul(ONES)
        .wrapping_add(ONES.wrapping_mul(count_lo as u64));
    let count = count_lo + (hi.wrapping_mul(ONES) >> 56) as usize;
    let places = [before.to_le_bytes(), after.to_le_bytes()];
    for (half, (p, f)) in places.iter().zip([lo, hi]).enumerate() {
        for i in 0..8 {
            let x = v[8 * half + i];
            let take = (f >> (8 * i)) & 1 == 1;
            // the inclusive count less one is the place of this byte among the rejected ones
            let from = window[usize::from(p[i].wrapping_sub(1)) & 15];
            chunk[8 * half + i] = if take { from } else { x };
        }
    }
    next + count
}

/// The flag of an element in a compaction: it holds a value that still has to move.
const VALID: u32 = 1 << 31;
/// The shift of an element, the places it moves in all, in bits 8 to 30.
const SHIFT: u32 = 8;
/// The value carried, in the low byte.
const VALUE: u32 = 0xff;

/// All ones if the element `e` moves in the round of `bit`: valid, with that bit of its shift set.
#[inline(always)]
fn moves(e: u32, bit: u32) -> u32 {
    0u32.wrapping_sub((e >> 31) & (e >> (SHIFT + bit)) & 1)
}

/// All ones if `x == q`.
#[inline(always)]
fn is_q(x: u8, q: u8) -> u32 {
    (u32::from(x ^ q).wrapping_sub(1)) >> 31
}

/// The rounds of an order-preserving compaction: each valid element moves down by its shift, the
/// shifts never decreasing along the array and each at most the number of invalid elements
/// before it, so that no two elements meet (the bits of the shifts from the lowest, Goodrich's
/// argument). Each round is data-parallel: an element either receives the one `2^bit` above it,
/// or is left empty by its own move, or stays.
fn compact(a: &mut [u32], tmp: &mut [u32], rounds: u32) {
    for bit in 0..rounds {
        let d = 1usize << bit;
        let len = a.len();
        let split = len.saturating_sub(d);
        for ((t, &here), &up) in tmp.iter_mut().zip(&a[..split]).zip(&a[d.min(len)..]) {
            let mu = moves(up, bit);
            *t = (up & mu) | (here & !moves(here, bit) & !mu);
        }
        for (t, &here) in tmp[split..].iter_mut().zip(&a[split..]) {
            *t = here & !moves(here, bit);
        }
        a.copy_from_slice(tmp);
    }
}

/// The inverse of [`compact`]: each valid element moves up by its shift, the bits of the shifts
/// from the highest.
fn expand(a: &mut [u32], tmp: &mut [u32], rounds: u32) {
    for bit in (0..rounds).rev() {
        let d = 1usize << bit;
        let len = a.len();
        let split = d.min(len);
        for (t, &here) in tmp[..split].iter_mut().zip(&a[..split]) {
            *t = here & !moves(here, bit);
        }
        for ((t, &here), &down) in tmp[split..]
            .iter_mut()
            .zip(&a[split..])
            .zip(&a[..len - split])
        {
            let md = moves(down, bit);
            *t = (down & md) | (here & !moves(here, bit) & !md);
        }
        a.copy_from_slice(tmp);
    }
}

/// The rounds for shifts below `len`.
fn rounds_for(len: usize) -> u32 {
    usize::BITS - len.leading_zeros()
}

/// Rejection sampling on secret bytes, with the output of [`public`]: the first `n` bytes of
/// `buf` become the elements.
///
/// The accepted bytes of the tail are first compacted to its front, in order (`aux`). The
/// rejected places of the head are then compacted too, each carrying the number of accepted
/// places before it, which is how far the r-th accepted byte of `aux` has to move to reach the
/// r-th rejected place. Expanding `aux` by those distances puts every replacement in place, and a
/// masked selection writes them over the rejected bytes.
pub(crate) fn secret(buf: &mut [u8], n: usize, q: u8) {
    for b in buf.iter_mut() {
        *b &= q;
    }
    let (head, aux) = buf.split_at_mut(n);
    let len = n.max(aux.len());
    let mut a = wipe::Secret::new(vec![0u32; len]);
    let mut tmp = wipe::Secret::new(vec![0u32; len]);

    // the accepted bytes of the tail, each to move down by the number of rejected ones before it
    let mut rejected = 0u32;
    for (e, &x) in a.iter_mut().zip(aux.iter()) {
        let r = is_q(x, q);
        *e = (VALID & !0u32.wrapping_sub(r)) | (rejected << SHIFT) | u32::from(x);
        rejected += r;
    }
    let tail = aux.len();
    compact(&mut a[..tail], &mut tmp[..tail], rounds_for(tail));
    let mut replacements: Vec<u32> = a[..tail.min(n)]
        .iter()
        .map(|&e| e & VALUE & 0u32.wrapping_sub(e >> 31))
        .collect();
    replacements.resize(n, 0);

    // the rejected places of the head, each carrying the number of accepted places before it
    let mut accepted = 0u32;
    for (e, &x) in a.iter_mut().zip(head.iter()) {
        let r = is_q(x, q);
        *e = (VALID & 0u32.wrapping_sub(r)) | (accepted << SHIFT);
        accepted += 1 - r;
    }
    compact(&mut a[..n], &mut tmp[..n], rounds_for(n));
    // the r-th replacement, to move up to the r-th rejected place
    for (e, &v) in a[..n].iter_mut().zip(replacements.iter()) {
        *e = (*e & !VALUE) | v;
    }
    expand(&mut a[..n], &mut tmp[..n], rounds_for(n));
    for (x, &e) in head.iter_mut().zip(a.iter()) {
        let r = 0u8.wrapping_sub(is_q(*x, q) as u8);
        *x = (*x & !r) | ((e & VALUE) as u8 & r);
    }
    wipe::wipe_vec(&mut replacements);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule of Algorithm 10 as the package writes it (`fastop_rejection_sample`), one byte
    /// after the other.
    fn reference(buf: &[u8], n: usize, q: u8) -> Vec<u8> {
        let masked: Vec<u8> = buf.iter().map(|&x| x & q).collect();
        let mut aux = masked[n..].iter().copied().filter(|&x| x != q);
        masked[..n]
            .iter()
            .map(|&x| if x == q { aux.next().unwrap_or(0) } else { x })
            .collect()
    }

    /// The public sampler against the rule, for the three q, on streams with few and with many
    /// values to reject, tails that run out and lengths around the words of eight bytes.
    #[test]
    fn public_sampling_follows_the_rule() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u8, 31, 127] {
            for (n, extra) in [
                (0, 0),
                (1, 0),
                (7, 3),
                (8, 1),
                (9, 40),
                (63, 5),
                (64, 0),
                (300, 30),
                (4134, 133),
            ] {
                for heavy in [false, true] {
                    let buf: Vec<u8> = (0..n + extra)
                        .map(|_| {
                            let r = next();
                            // a quarter of the bytes are q when heavy
                            if heavy && r % 4 == 0 {
                                q | (r >> 8) as u8 & !q
                            } else {
                                (r >> 8) as u8
                            }
                        })
                        .collect();
                    let mut got = buf.clone();
                    public(&mut got, n, q);
                    assert_eq!(
                        &got[..n],
                        &reference(&buf, n, q)[..],
                        "q {q}, n {n}, extra {extra}"
                    );
                }
            }
        }
    }

    /// The constant-time sampler against the branching one, on bytes from a generator that
    /// draws the rejected value often, for tails shorter and longer than the head, and tails too
    /// short to replace every rejected value.
    #[test]
    fn secret_sampling_agrees_with_public_sampling() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u8, 31, 127] {
            for (n, tau) in [
                (0, 5),
                (1, 1),
                (1, 2),
                (5, 5),
                (10, 13),
                (54, 82),
                (100, 300),
                (2808, 2916),
                (1900, 2400),
            ] {
                for density in [0u64, 1, 4, 16, 64] {
                    for _ in 0..8 {
                        let mut buf: Vec<u8> = (0..tau)
                            .map(|_| {
                                let r = next();
                                if density > 0 && r % 64 < density {
                                    q | (r >> 8) as u8
                                } else {
                                    (r >> 16) as u8
                                }
                            })
                            .collect();
                        let mut expected = buf.clone();
                        public(&mut expected, n, q);
                        secret(&mut buf, n, q);
                        assert_eq!(
                            buf[..n],
                            expected[..n],
                            "q {q}, n {n}, τ {tau}, density {density}"
                        );
                        assert!(buf[..n].iter().all(|&x| x < q));
                    }
                }
            }
        }
    }
}
