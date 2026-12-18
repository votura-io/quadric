//! The evaluation and interpolation transform (EMI) of the package's optimized code
//! (`Optimized_Implementation/opt`, `emi_transform.c` and `emi_matrix.c`), for the matrices P3 of
//! key generation.
//!
//! A ring element a becomes LL values in F_q, `E·a` for a matrix E (LL × ℓ), and for any sum of
//! products in the ring, `Σ a_k·b_k mod f = I·Σ (E·a_k) ⊙ (E·b_k)` with a matrix I (ℓ × LL) that
//! folds the reduction modulo f in: a bilinear algorithm of rank LL, at the points 0, ±1, …, ∞
//! for q = 31 and 127 (LL = 2ℓ − 1) and of a matrix of 23 rows for q = 7 (ℓ = 10). A product of
//! matrices over the ring then costs LL products of matrices over F_q, one per "plane", rather than
//! ℓ² as F_q dot products of the coefficients do (`Field::mul_rows`). `R = E·I` (LL × LL) reduces
//! a sum of products modulo f and evaluates it again, for a product of three matrices.
//!
//! The tables are the package's (`MAT_EVAL`, `MAT_INTERP`, `MAT_REEVAL`, the same in `opt` and
//! `avx2`), for the f of every instance with that q and ℓ, and the tests check them against the
//! multiplication of the ring. Everything derived from S' is secret, the values of P3 before the
//! interpolation too (they determine the products before their reduction modulo f): the
//! transforms and the products of the planes are sums of products and masked reductions, with no
//! branch and no address that depends on them.

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::field::Field;
use crate::layout;
use crate::params::{Params, SEED_PK_BYTES};
use crate::qr::Expander;
#[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
use crate::simd::dispatched;
use crate::simd::{Dots, Folds, Simd};

/// The matrices of one (q, ℓ): `eval` (LL × ℓ), `interp` (ℓ × LL), `reeval = eval·interp`
/// (LL × LL), row by row.
struct Tables<const LL: usize, const L: usize> {
    eval: [[u8; L]; LL],
    interp: [[u8; LL]; L],
    reeval: [[u8; LL]; LL],
}

/// q = 127, ℓ = 3: 5 planes.
static Q127_L3: Tables<5, 3> = Tables {
    eval: [[1, 0, 0], [1, 1, 1], [1, 126, 1], [1, 2, 4], [0, 0, 1]],
    interp: [
        [65, 63, 21, 106, 125],
        [0, 64, 63, 0, 1],
        [126, 64, 64, 0, 0],
    ],
    reeval: [
        [65, 63, 21, 106, 125],
        [64, 64, 21, 106, 126],
        [64, 63, 22, 106, 124],
        [61, 66, 22, 106, 0],
        [126, 64, 64, 0, 0],
    ],
};

/// q = 31, ℓ = 3: 5 planes.
static Q31_L3: Tables<5, 3> = Tables {
    eval: [[1, 0, 0], [1, 1, 1], [1, 30, 1], [1, 2, 4], [0, 0, 1]],
    interp: [[17, 15, 5, 26, 29], [0, 16, 15, 0, 1], [30, 16, 16, 0, 0]],
    reeval: [
        [17, 15, 5, 26, 29],
        [16, 16, 5, 26, 30],
        [16, 15, 6, 26, 28],
        [13, 18, 6, 26, 0],
        [30, 16, 16, 0, 0],
    ],
};

/// q = 127, ℓ = 10: 19 planes.
static Q127_L10: Tables<19, 10> = Tables {
    eval: [
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
        [1, 126, 1, 126, 1, 126, 1, 126, 1, 126],
        [1, 2, 4, 8, 16, 32, 64, 1, 2, 4],
        [1, 125, 4, 119, 16, 95, 64, 126, 2, 123],
        [1, 3, 9, 27, 81, 116, 94, 28, 84, 125],
        [1, 124, 9, 100, 81, 11, 94, 99, 84, 2],
        [1, 4, 16, 64, 2, 8, 32, 1, 4, 16],
        [1, 123, 16, 63, 2, 119, 32, 126, 4, 111],
        [1, 5, 25, 125, 117, 77, 4, 20, 100, 119],
        [1, 122, 25, 2, 117, 50, 4, 107, 100, 8],
        [1, 6, 36, 89, 26, 29, 47, 28, 41, 119],
        [1, 121, 36, 38, 26, 98, 47, 99, 41, 8],
        [1, 7, 49, 89, 115, 43, 47, 75, 17, 119],
        [1, 120, 49, 38, 115, 84, 47, 52, 17, 8],
        [1, 8, 64, 4, 32, 2, 16, 1, 8, 64],
        [1, 119, 64, 123, 32, 125, 16, 126, 8, 63],
        [1, 9, 81, 94, 84, 121, 73, 22, 71, 4],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ],
    interp: [
        [
            98, 124, 68, 76, 42, 85, 83, 97, 108, 35, 114, 29, 85, 21, 104, 66, 105, 58, 23,
        ],
        [
            85, 95, 6, 75, 94, 105, 61, 59, 50, 94, 112, 96, 120, 118, 32, 81, 118, 123, 12,
        ],
        [
            25, 53, 53, 67, 67, 111, 111, 18, 18, 94, 94, 113, 113, 22, 22, 81, 81, 0, 13,
        ],
        [
            36, 72, 63, 112, 28, 65, 73, 93, 86, 90, 100, 7, 72, 68, 75, 92, 31, 107, 5,
        ],
        [
            69, 108, 86, 67, 106, 17, 105, 25, 34, 37, 29, 42, 1, 39, 65, 46, 66, 74, 7,
        ],
        [
            103, 50, 62, 44, 50, 32, 100, 44, 82, 29, 86, 20, 120, 36, 30, 56, 0, 72, 24,
        ],
        [
            82, 26, 8, 57, 22, 42, 78, 31, 6, 27, 111, 89, 56, 34, 42, 111, 91, 103, 80,
        ],
        [
            120, 108, 28, 110, 93, 41, 24, 77, 72, 115, 88, 22, 112, 0, 108, 66, 64, 22, 23,
        ],
        [
            68, 101, 3, 7, 36, 111, 28, 78, 40, 44, 78, 41, 67, 19, 116, 28, 45, 106, 108,
        ],
        [
            82, 42, 95, 116, 124, 47, 28, 111, 116, 8, 108, 4, 91, 54, 70, 111, 17, 46, 112,
        ],
    ],
    reeval: [
        [
            98, 124, 68, 76, 42, 85, 83, 97, 108, 35, 114, 29, 85, 21, 104, 66, 105, 58, 23,
        ],
        [
            6, 17, 91, 96, 27, 21, 56, 125, 104, 65, 31, 82, 75, 30, 29, 103, 110, 76, 26,
        ],
        [
            43, 45, 91, 71, 11, 76, 119, 119, 54, 28, 59, 38, 61, 113, 34, 53, 31, 98, 55,
        ],
        [
            93, 95, 2, 105, 118, 106, 121, 39, 56, 103, 64, 110, 5, 15, 68, 56, 14, 101, 95,
        ],
        [
            71, 18, 28, 18, 123, 77, 38, 45, 34, 74, 108, 36, 28, 37, 108, 6, 52, 116, 29,
        ],
        [
            16, 4, 113, 12, 22, 90, 113, 13, 15, 88, 122, 105, 11, 77, 58, 89, 0, 69, 100,
        ],
        [
            40, 37, 26, 89, 49, 7, 75, 119, 38, 70, 82, 26, 9, 7, 106, 108, 71, 58, 81,
        ],
        [
            50, 83, 90, 93, 88, 41, 70, 99, 87, 120, 33, 42, 14, 98, 27, 31, 51, 27, 24,
        ],
        [
            29, 66, 82, 79, 69, 86, 13, 77, 21, 106, 125, 45, 22, 84, 62, 45, 55, 78, 100,
        ],
        [
            44, 68, 9, 89, 79, 116, 81, 51, 97, 106, 8, 33, 77, 58, 71, 61, 5, 91, 33,
        ],
        [
            54, 123, 70, 119, 102, 114, 107, 8, 5, 113, 0, 31, 13, 58, 105, 37, 90, 122, 30,
        ],
        [
            43, 110, 111, 87, 122, 113, 117, 80, 123, 86, 44, 81, 95, 19, 86, 84, 107, 17, 43,
        ],
        [
            29, 103, 40, 81, 78, 12, 15, 82, 16, 90, 17, 54, 98, 7, 4, 47, 21, 96, 26,
        ],
        [
            106, 15, 31, 41, 123, 91, 122, 8, 20, 52, 61, 126, 124, 5, 11, 17, 63, 1, 53,
        ],
        [
            109, 77, 25, 124, 36, 110, 49, 58, 20, 57, 52, 73, 96, 19, 49, 47, 75, 68, 99,
        ],
        [
            95, 75, 69, 17, 83, 44, 83, 106, 119, 37, 19, 41, 76, 116, 109, 2, 7, 46, 37,
        ],
        [
            126, 61, 86, 76, 4, 0, 79, 9, 75, 126, 101, 99, 87, 26, 115, 43, 12, 19, 59,
        ],
        [
            86, 40, 59, 21, 125, 67, 7, 124, 10, 114, 124, 17, 56, 108, 14, 23, 68, 81, 50,
        ],
        [
            82, 42, 95, 116, 124, 47, 28, 111, 116, 8, 108, 4, 91, 54, 70, 111, 17, 46, 112,
        ],
    ],
};

/// q = 31, ℓ = 10: 19 planes.
static Q31_L10: Tables<19, 10> = Tables {
    eval: [
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
        [1, 30, 1, 30, 1, 30, 1, 30, 1, 30],
        [1, 2, 4, 8, 16, 1, 2, 4, 8, 16],
        [1, 29, 4, 23, 16, 30, 2, 27, 8, 15],
        [1, 3, 9, 27, 19, 26, 16, 17, 20, 29],
        [1, 28, 9, 4, 19, 5, 16, 14, 20, 2],
        [1, 4, 16, 2, 8, 1, 4, 16, 2, 8],
        [1, 27, 16, 29, 8, 30, 4, 15, 2, 23],
        [1, 5, 25, 1, 5, 25, 1, 5, 25, 1],
        [1, 26, 25, 30, 5, 6, 1, 26, 25, 30],
        [1, 6, 5, 30, 25, 26, 1, 6, 5, 30],
        [1, 25, 5, 1, 25, 5, 1, 25, 5, 1],
        [1, 7, 18, 2, 14, 5, 4, 28, 10, 8],
        [1, 24, 18, 29, 14, 26, 4, 3, 10, 23],
        [1, 8, 2, 16, 4, 1, 8, 2, 16, 4],
        [1, 23, 2, 15, 4, 30, 8, 29, 16, 27],
        [1, 9, 19, 16, 20, 25, 8, 10, 28, 4],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ],
    interp: [
        [
            20, 10, 2, 19, 25, 17, 4, 30, 7, 9, 1, 30, 9, 29, 21, 3, 27, 17, 3,
        ],
        [
            14, 30, 13, 17, 25, 10, 12, 2, 26, 24, 28, 13, 0, 1, 14, 23, 19, 8, 13,
        ],
        [
            23, 13, 13, 6, 6, 26, 26, 23, 23, 16, 16, 15, 15, 13, 13, 16, 16, 0, 6,
        ],
        [
            27, 24, 22, 2, 14, 1, 6, 20, 29, 17, 24, 16, 14, 25, 6, 25, 14, 24, 16,
        ],
        [
            11, 20, 6, 15, 1, 16, 16, 3, 12, 25, 28, 30, 17, 29, 17, 11, 24, 29, 16,
        ],
        [
            10, 0, 10, 0, 24, 1, 2, 14, 8, 20, 22, 28, 6, 25, 16, 2, 25, 4, 18,
        ],
        [
            6, 10, 13, 27, 30, 18, 6, 24, 8, 12, 19, 19, 23, 2, 4, 29, 10, 19, 22,
        ],
        [
            27, 16, 7, 8, 4, 29, 2, 9, 4, 1, 9, 19, 24, 2, 28, 17, 26, 16, 7,
        ],
        [
            22, 12, 21, 18, 6, 15, 7, 8, 26, 28, 0, 15, 5, 8, 5, 10, 7, 4, 16,
        ],
        [
            7, 3, 11, 25, 15, 17, 2, 13, 0, 17, 18, 2, 22, 3, 14, 18, 28, 2, 5,
        ],
    ],
    reeval: [
        [
            20, 10, 2, 19, 25, 17, 4, 30, 7, 9, 1, 30, 9, 29, 21, 3, 27, 17, 3,
        ],
        [
            12, 14, 25, 13, 26, 26, 21, 22, 19, 14, 10, 1, 11, 13, 14, 30, 10, 30, 29,
        ],
        [
            28, 23, 23, 2, 17, 3, 4, 30, 9, 11, 25, 0, 3, 25, 13, 15, 3, 15, 4,
        ],
        [
            20, 25, 16, 2, 26, 20, 19, 22, 17, 23, 29, 26, 1, 28, 15, 24, 7, 22, 22,
        ],
        [
            2, 10, 21, 30, 10, 23, 8, 15, 21, 24, 19, 4, 16, 20, 27, 25, 10, 26, 20,
        ],
        [
            30, 20, 22, 8, 15, 11, 4, 15, 26, 27, 15, 5, 4, 13, 19, 23, 11, 12, 4,
        ],
        [
            23, 27, 26, 29, 17, 12, 2, 18, 15, 5, 25, 7, 6, 29, 22, 2, 14, 1, 16,
        ],
        [
            5, 22, 7, 4, 8, 4, 14, 7, 14, 3, 4, 25, 27, 8, 12, 20, 27, 7, 12,
        ],
        [
            29, 25, 15, 10, 18, 20, 11, 7, 11, 19, 25, 29, 17, 17, 26, 16, 8, 8, 0,
        ],
        [
            21, 10, 7, 5, 18, 14, 20, 11, 5, 14, 4, 29, 24, 5, 12, 7, 12, 0, 17,
        ],
        [
            4, 23, 16, 11, 20, 3, 12, 3, 22, 29, 0, 9, 1, 2, 23, 10, 26, 4, 22,
        ],
        [
            6, 26, 0, 13, 10, 14, 21, 30, 20, 14, 2, 22, 15, 13, 10, 4, 18, 11, 17,
        ],
        [
            23, 24, 19, 15, 22, 26, 13, 11, 15, 13, 17, 16, 14, 4, 16, 2, 29, 1, 30,
        ],
        [
            17, 19, 28, 25, 14, 3, 7, 26, 2, 15, 19, 21, 15, 27, 2, 14, 15, 11, 9,
        ],
        [
            4, 16, 20, 16, 20, 30, 23, 27, 24, 13, 7, 11, 1, 30, 0, 6, 19, 13, 10,
        ],
        [
            30, 2, 24, 11, 25, 27, 21, 22, 29, 30, 25, 14, 24, 20, 5, 16, 13, 4, 24,
        ],
        [
            29, 30, 30, 1, 16, 15, 12, 19, 17, 7, 11, 14, 5, 21, 15, 27, 30, 12, 6,
        ],
        [
            29, 8, 3, 30, 11, 24, 11, 6, 27, 0, 9, 30, 17, 23, 2, 16, 30, 4, 21,
        ],
        [
            7, 3, 11, 25, 15, 17, 2, 13, 0, 17, 18, 2, 22, 3, 14, 18, 28, 2, 5,
        ],
    ],
};

/// q = 7, ℓ = 10: 23 planes.
static Q7_L10: Tables<23, 10> = Tables {
    eval: [
        [1, 2, 6, 0, 6, 5, 6, 3, 1, 5],
        [1, 2, 3, 6, 2, 6, 4, 2, 3, 6],
        [1, 4, 4, 0, 0, 4, 1, 2, 2, 5],
        [1, 5, 4, 2, 2, 3, 5, 5, 1, 0],
        [1, 0, 6, 1, 4, 3, 5, 2, 5, 3],
        [1, 2, 1, 2, 1, 1, 2, 0, 4, 2],
        [1, 4, 4, 6, 6, 4, 1, 6, 0, 5],
        [1, 6, 2, 0, 3, 3, 2, 1, 3, 2],
        [1, 1, 4, 1, 2, 3, 5, 2, 1, 5],
        [1, 2, 6, 3, 5, 0, 6, 1, 6, 6],
        [1, 6, 6, 1, 2, 4, 1, 4, 1, 3],
        [1, 5, 2, 6, 2, 0, 1, 3, 0, 3],
        [1, 6, 4, 3, 6, 1, 0, 4, 4, 6],
        [1, 4, 2, 4, 6, 3, 2, 6, 0, 3],
        [1, 6, 2, 4, 2, 6, 3, 5, 0, 1],
        [1, 4, 2, 1, 0, 5, 4, 1, 5, 5],
        [1, 4, 5, 0, 2, 3, 5, 5, 5, 5],
        [1, 1, 3, 0, 6, 3, 0, 6, 1, 5],
        [1, 5, 5, 6, 2, 6, 6, 1, 6, 3],
        [1, 6, 6, 2, 0, 6, 2, 5, 1, 0],
        [1, 6, 1, 2, 0, 3, 6, 1, 1, 6],
        [1, 3, 6, 6, 0, 5, 5, 2, 5, 4],
        [1, 0, 4, 4, 5, 4, 0, 1, 4, 0],
    ],
    interp: [
        [
            4, 6, 6, 2, 6, 3, 5, 5, 3, 6, 5, 1, 0, 6, 6, 4, 6, 2, 5, 5, 0, 4, 2,
        ],
        [
            3, 3, 5, 6, 0, 3, 5, 5, 4, 6, 5, 3, 1, 5, 3, 0, 4, 4, 4, 0, 3, 0, 5,
        ],
        [
            0, 4, 6, 3, 3, 6, 3, 3, 1, 2, 3, 0, 3, 3, 5, 0, 2, 2, 5, 3, 4, 1, 1,
        ],
        [
            6, 1, 5, 3, 5, 2, 6, 2, 4, 2, 4, 4, 6, 1, 6, 2, 4, 6, 4, 5, 5, 3, 5,
        ],
        [
            0, 2, 3, 2, 4, 5, 6, 1, 3, 2, 5, 6, 4, 5, 4, 4, 4, 1, 6, 4, 5, 6, 2,
        ],
        [
            2, 4, 4, 6, 3, 1, 2, 2, 4, 3, 3, 0, 4, 4, 0, 3, 1, 4, 5, 4, 0, 0, 4,
        ],
        [
            6, 3, 1, 2, 1, 5, 4, 0, 3, 0, 6, 2, 1, 6, 6, 0, 1, 4, 1, 4, 4, 6, 4,
        ],
        [
            0, 3, 0, 5, 5, 3, 3, 3, 1, 6, 0, 0, 5, 6, 4, 1, 3, 1, 0, 6, 2, 5, 1,
        ],
        [
            4, 4, 4, 1, 0, 5, 1, 2, 5, 1, 6, 6, 4, 1, 1, 1, 5, 3, 4, 4, 0, 6, 2,
        ],
        [
            2, 2, 0, 1, 5, 3, 5, 4, 6, 3, 1, 0, 6, 0, 0, 0, 5, 1, 6, 3, 2, 4, 4,
        ],
    ],
    reeval: [
        [
            0, 4, 2, 2, 4, 6, 5, 3, 6, 0, 6, 5, 0, 6, 3, 5, 2, 6, 4, 2, 2, 4, 1,
        ],
        [
            1, 2, 5, 3, 3, 2, 6, 2, 0, 0, 5, 6, 1, 6, 1, 5, 1, 6, 6, 1, 6, 1, 2,
        ],
        [
            6, 0, 5, 4, 3, 2, 5, 5, 0, 2, 2, 6, 4, 4, 5, 6, 6, 3, 2, 2, 4, 0, 2,
        ],
        [
            1, 5, 1, 3, 5, 6, 3, 1, 1, 1, 0, 3, 6, 2, 0, 3, 1, 0, 5, 3, 4, 3, 0,
        ],
        [
            2, 0, 5, 0, 0, 3, 0, 0, 6, 0, 0, 6, 0, 6, 3, 3, 1, 6, 2, 5, 2, 0, 0,
        ],
        [
            0, 1, 1, 6, 3, 5, 4, 6, 2, 4, 2, 0, 6, 4, 0, 5, 5, 2, 4, 0, 2, 5, 4,
        ],
        [
            6, 1, 3, 3, 0, 4, 3, 3, 1, 6, 2, 5, 6, 6, 2, 2, 0, 1, 5, 2, 2, 6, 2,
        ],
        [
            0, 5, 6, 5, 1, 1, 5, 4, 0, 6, 6, 3, 4, 6, 2, 1, 2, 2, 0, 4, 6, 4, 5,
        ],
        [
            0, 0, 4, 1, 3, 5, 0, 4, 1, 0, 2, 1, 4, 5, 5, 5, 4, 1, 1, 2, 5, 5, 6,
        ],
        [
            2, 1, 0, 3, 2, 3, 4, 6, 3, 6, 1, 6, 3, 5, 0, 2, 1, 3, 4, 4, 3, 3, 6,
        ],
        [
            3, 3, 6, 1, 1, 6, 6, 0, 5, 1, 3, 1, 6, 0, 0, 3, 0, 6, 6, 2, 5, 6, 1,
        ],
        [
            4, 1, 3, 3, 4, 5, 0, 1, 2, 6, 2, 5, 5, 0, 2, 6, 3, 4, 6, 3, 2, 6, 5,
        ],
        [
            0, 1, 1, 2, 5, 6, 2, 0, 6, 5, 3, 0, 3, 1, 1, 3, 4, 0, 0, 6, 1, 2, 5,
        ],
        [
            1, 0, 6, 6, 0, 0, 5, 4, 6, 3, 3, 6, 1, 0, 0, 2, 6, 4, 6, 1, 5, 3, 3,
        ],
        [
            1, 6, 3, 2, 0, 6, 2, 5, 4, 4, 6, 4, 4, 2, 6, 1, 3, 0, 1, 3, 3, 0, 5,
        ],
        [
            2, 1, 3, 4, 3, 6, 5, 6, 1, 0, 4, 6, 4, 4, 4, 6, 1, 1, 2, 2, 4, 4, 5,
        ],
        [
            5, 2, 1, 3, 2, 5, 4, 2, 5, 5, 5, 2, 0, 2, 1, 3, 1, 3, 2, 6, 5, 0, 0,
        ],
        [
            6, 0, 0, 6, 5, 4, 0, 1, 4, 0, 6, 4, 5, 1, 3, 2, 0, 2, 4, 0, 4, 1, 6,
        ],
        [
            0, 0, 4, 5, 5, 1, 6, 0, 2, 3, 4, 2, 1, 1, 3, 0, 2, 0, 3, 5, 2, 2, 6,
        ],
        [
            6, 1, 0, 2, 2, 6, 3, 2, 4, 2, 6, 2, 0, 4, 1, 4, 1, 6, 5, 1, 0, 3, 3,
        ],
        [
            1, 2, 4, 5, 6, 6, 2, 0, 3, 5, 5, 3, 0, 5, 5, 5, 3, 2, 5, 5, 0, 5, 1,
        ],
        [
            5, 2, 6, 3, 6, 0, 2, 1, 5, 1, 1, 4, 3, 0, 5, 3, 3, 4, 5, 4, 4, 2, 2,
        ],
        [
            3, 1, 6, 6, 5, 3, 2, 0, 5, 5, 3, 1, 2, 3, 1, 0, 0, 5, 2, 4, 0, 2, 5,
        ],
    ],
};

/// The most planes of an instance (q = 7), the most rows of a matrix of the transform.
#[cfg_attr(
    not(all(target_arch = "x86_64", target_feature = "sse2")),
    allow(dead_code)
)]
const MAX_ROWS: usize = 23;

/// Whether `planes` planes of `n` bytes, the first at 0 and each `stride` bytes after the one
/// before it, lie within `len` bytes: no plane, or the last one ending at or before `len`, the
/// arithmetic checked for overflow. The SIMD kernels of the transform (the `combine` and
/// `combine_pair` of SSE2, AVX2 and NEON, and AVX2's `transform`, `evaluate3` and `interpolate3`)
/// assert it of their planes themselves, so that each is sound as a safe function whatever its
/// caller checked.
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
        target_arch = "x86",
        target_feature = "sse2",
        not(quadric_qruov_backend = "portable")
    )
))]
fn planes_fit(len: usize, planes: usize, stride: usize, n: usize) -> bool {
    planes == 0
        || (planes - 1)
            .checked_mul(stride)
            .and_then(|start| start.checked_add(n))
            .is_some_and(|end| end <= len)
}

/// The transform of an instance: its tables as slices, and the folds of its reductions.
#[derive(Clone, Copy)]
pub(crate) struct Emi {
    /// LL, the number of planes.
    planes: usize,
    q: u16,
    /// k with q = 2^k − 1.
    bits: u32,
    eval: &'static [u8],
    interp: &'static [u8],
    reeval: &'static [u8],
    simd: Simd,
}

impl Emi {
    /// The transform of `params` (q and ℓ pick the tables, whose interpolation folds in the f of
    /// every instance with that q and ℓ: `x^ℓ − fc·x^fe − 1`).
    pub(crate) fn new(params: &Params) -> Self {
        fn of<const LL: usize, const L: usize>(params: &Params, t: &'static Tables<LL, L>) -> Emi {
            Emi {
                planes: LL,
                q: params.q() as u16,
                bits: params.q_bits(),
                eval: t.eval.as_flattened(),
                interp: t.interp.as_flattened(),
                reeval: t.reeval.as_flattened(),
                simd: Simd::detect(),
            }
        }
        match (params.q(), params.ell(), params.fc(), params.fe()) {
            (127, 3, 1, 1) => of(params, &Q127_L3),
            (31, 3, 1, 1) => of(params, &Q31_L3),
            (127, 10, 2, 3) => of(params, &Q127_L10),
            (31, 10, 5, 3) => of(params, &Q31_L10),
            (7, 10, 2, 1) => of(params, &Q7_L10),
            _ => unreachable!("an instance of the specification"),
        }
    }

    /// LL, the number of planes.
    pub(crate) const fn planes(&self) -> usize {
        self.planes
    }

    /// `out[r][e] = Σ_c w[r][c]·input[c][e]` for the `rows` rows of the matrix `w` (`rows × cols`,
    /// row by row), the `cols` planes of `input` (`in_stride` apart) and the `rows` planes of
    /// `out` (`out_stride` apart), each of `n` elements, a multiple of 16. The inputs are below
    /// q, and so is every entry of `w`. Each result is reduced below q (`full`) or only below 256
    /// (for a product that comes next: 126·255 < 2^16).
    ///
    /// The sums run in 16-bit lanes: below 2^16 for q = 7 and 31 at every length here (at most
    /// 23·6² and 19·30²), and for q = 127 folded after every four products (a fold leaves at most
    /// 127 + 511 = 638, and four more products add at most 4·126² = 63,504). Two folds then leave
    /// at most 131 (q = 127), 48 (q = 31) or 20 (q = 7), and a third and one subtraction of q
    /// where the result is not negative reduce below q.
    #[allow(clippy::too_many_arguments)]
    fn combine(
        &self,
        w: &[u8],
        rows: usize,
        cols: usize,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
        full: bool,
    ) {
        assert_eq!(n % 16, 0);
        assert_eq!(w.len(), rows * cols);
        assert!(input.len() >= (cols - 1) * in_stride + n);
        assert!(out.len() >= (rows - 1) * out_stride + n);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = self.simd
            && n >= 32
            && rows <= MAX_ROWS
            && cols <= 2 * MAX_ROWS
        {
            let groups: [EvalGroup; MAX_ROWS] = core::array::from_fn(EvalGroup::Single);
            // SAFETY: the token proves AVX2
            unsafe {
                avx2::transform(
                    token,
                    self,
                    w,
                    cols,
                    &groups[..rows],
                    false,
                    input,
                    in_stride,
                    out,
                    out_stride,
                    n,
                );
            }
            return;
        }
        let batch = if self.q == 127 { 4 } else { cols };
        for (r, wr) in w.chunks_exact(cols).enumerate() {
            let o = &mut out[r * out_stride..][..n];
            // a row with a single 1 (the points 0 and ∞) copies its plane, below q already
            let mut ones = wr.iter().enumerate().filter(|&(_, &x)| x != 0);
            if let (Some((c, 1)), None) = (ones.next().map(|(c, &x)| (c, x)), ones.next()) {
                o.copy_from_slice(&input[c * in_stride..][..n]);
                continue;
            }
            match self.simd {
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Simd::Avx2(token) => {
                    // SAFETY: the token proves AVX2
                    unsafe { avx2::combine(token, self, wr, batch, input, in_stride, o, full) }
                }
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                _ => neon::combine(self, wr, cols, batch, input, in_stride, o, 0, n, full),
                #[cfg(all(
                    any(target_arch = "x86_64", target_arch = "x86"),
                    target_feature = "sse2",
                    not(quadric_qruov_backend = "portable")
                ))]
                _ => sse2::combine(self, wr, batch, input, in_stride, o, full),
                #[cfg(not(any(
                    all(target_arch = "aarch64", target_feature = "neon"),
                    all(
                        any(target_arch = "x86_64", target_arch = "x86"),
                        target_feature = "sse2",
                        not(quadric_qruov_backend = "portable")
                    )
                )))]
                _ => portable::combine(self, wr, cols, batch, input, in_stride, o, 0, n, full),
            }
        }
    }

    /// The evaluations at a pair of opposite points ±x of the `cols` planes of `input`
    /// (`in_stride` apart, `n` elements each, a multiple of 16), `w` the row of +x (that of −x
    /// is `(−1)^t·w[t]`), into `plus` and `minus`, reduced below q: the sums over the even and
    /// the odd coefficients once, then their sum and their difference, half the products of two
    /// rows of [`Emi::combine`].
    fn combine_pair(
        &self,
        w: &[u8],
        input: &[u8],
        in_stride: usize,
        plus: &mut [u8],
        minus: &mut [u8],
    ) {
        let n = plus.len();
        assert_eq!(n % 16, 0);
        assert_eq!(minus.len(), n);
        assert!(input.len() >= (w.len() - 1) * in_stride + n);
        let batch = if self.q == 127 { 4 } else { w.len() };
        match self.simd {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Simd::Avx2(token) => {
                // SAFETY: the token proves AVX2
                unsafe { avx2::combine_pair(token, self, w, batch, input, in_stride, plus, minus) }
            }
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            _ => neon::combine_pair(self, w, batch, input, in_stride, plus, minus),
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2",
                not(quadric_qruov_backend = "portable")
            ))]
            _ => sse2::combine_pair(self, w, batch, input, in_stride, plus, minus),
            #[cfg(not(any(
                all(target_arch = "aarch64", target_feature = "neon"),
                all(
                    any(target_arch = "x86_64", target_arch = "x86"),
                    target_feature = "sse2",
                    not(quadric_qruov_backend = "portable")
                )
            )))]
            _ => portable::combine_pair(self, w, batch, input, in_stride, plus, minus),
        }
    }

    /// The LL evaluations of the ℓ coefficient planes of `input` (`in_stride` apart, `n` elements
    /// each, a multiple of 16) into the planes of `out` (`out_stride` apart), reduced below q:
    /// the rows of the matrix of the evaluation in their `groups` ([`Emi::eval_groups`]), all in
    /// one pass over the elements on AVX2.
    fn evaluate(
        &self,
        groups: &[EvalGroup],
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
    ) {
        let ell = self.eval.len() / self.planes;
        assert!(out.len() >= (self.planes - 1) * out_stride + n);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = self.simd
            && n >= 32
        {
            if ell == 3 {
                // the points 0, ±1, 2 and ∞ of both tables with ℓ = 3, by byte additions
                // SAFETY: the token proves AVX2
                unsafe {
                    avx2::evaluate3(token, self.q as u8, input, in_stride, out, out_stride, n);
                }
                return;
            }
            let parity = groups.iter().any(|g| matches!(g, EvalGroup::Pair(_)));
            // SAFETY: the token proves AVX2
            unsafe {
                avx2::transform(
                    token, self, self.eval, ell, groups, parity, input, in_stride, out, out_stride,
                    n,
                );
            }
            return;
        }
        for &g in groups {
            match g {
                EvalGroup::Single(p) => {
                    let ep = &self.eval[p * ell..][..ell];
                    let o = &mut out[p * out_stride..][..n];
                    self.combine(ep, 1, ell, input, in_stride, o, 0, n, true);
                }
                EvalGroup::Pair(p) => {
                    let ep = &self.eval[p * ell..][..ell];
                    let (plus, minus) = out[p * out_stride..].split_at_mut(out_stride);
                    self.combine_pair(ep, input, in_stride, &mut plus[..n], &mut minus[..n]);
                }
            }
        }
    }

    /// The ℓ coefficient planes of the reductions modulo f of the products whose LL evaluations
    /// are the planes of `input` (`in_stride` apart, `n` elements each, a multiple of 16), into the
    /// planes of `out` (`out_stride` apart), reduced below q: [`Emi::combine`] by the
    /// interpolation, for ℓ = 3 on AVX2 by `avx2::interpolate3`.
    fn interpolate(
        &self,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
    ) {
        let ell = self.eval.len() / self.planes;
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = self.simd
            && ell == 3
            && n >= 32
        {
            // SAFETY: the token proves AVX2
            unsafe {
                avx2::interpolate3::<false>(token, self, input, in_stride, out, out_stride, n);
            }
            return;
        }
        let ll = self.planes;
        self.combine(
            self.interp,
            ell,
            ll,
            input,
            in_stride,
            out,
            out_stride,
            n,
            true,
        );
    }

    /// The LL evaluations of the reductions modulo f of the products whose evaluations are the
    /// planes of `input`, into the planes of `out`, reduced below q: [`Emi::combine`] by the
    /// reevaluation, for ℓ = 3 on AVX2 by `avx2::interpolate3` with its evaluation.
    fn reevaluate(
        &self,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
    ) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = self.simd
            && self.eval.len() / self.planes == 3
            && n >= 32
        {
            // SAFETY: the token proves AVX2
            unsafe {
                avx2::interpolate3::<true>(token, self, input, in_stride, out, out_stride, n);
            }
            return;
        }
        let ll = self.planes;
        self.combine(
            self.reeval,
            ll,
            ll,
            input,
            in_stride,
            out,
            out_stride,
            n,
            true,
        );
    }

    /// The rows of the evaluation in the order of the planes: a single point (`Single(p)`), or
    /// the points +x and −x of planes p and p + 1 (`Pair(p)`), row p + 1 being `(−1)^t` times row
    /// p (the points ±1, …, ±8 for q = 31 and 127). The unit rows (the points 0 and ∞) are
    /// singles. On the public tables only, and out of line, so that its divisions stay apart from
    /// the code on secrets in an audit of the assembly.
    #[inline(never)]
    fn eval_groups(&self) -> Vec<EvalGroup> {
        let (ell, q) = (self.eval.len() / self.planes, self.q);
        let row = |p: usize| &self.eval[p * ell..][..ell];
        // scalar where the count's vector code takes AVX's `VANDPS` or SSE4a's `EXTRQ`
        // (`barrier::KEEP_SCALAR`)
        let unit = |r: &[u8]| {
            r.iter()
                .filter(|&&x| crate::barrier::keep_scalar_u8(x) != 0)
                .count()
                == 1
        };
        let mut groups = Vec::new();
        let mut p = 0;
        while p < self.planes {
            let opposite = p + 1 < self.planes
                && !unit(row(p))
                && row(p)
                    .iter()
                    .zip(row(p + 1))
                    .enumerate()
                    .all(|(t, (&a, &b))| {
                        let want = if t % 2 == 1 {
                            (q - u16::from(a)) % q
                        } else {
                            u16::from(a)
                        };
                        u16::from(b) == want
                    });
            if opposite {
                groups.push(EvalGroup::Pair(p));
                p += 2;
            } else {
                groups.push(EvalGroup::Single(p));
                p += 1;
            }
        }
        groups
    }
}

/// A group of rows of the evaluation ([`Emi::eval_groups`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvalGroup {
    Single(usize),
    Pair(usize),
}

/// [`Emi::combine`] on NEON: 16 elements at a time in two vectors of 16-bit lanes, `UMLAL` by
/// the entries of the matrix (public), the folds by `AND`, `USHL` and `ADD`, the last subtraction
/// by `SUB` and `UMIN`, narrowed by `UZP1`: data-independent-time instructions (DDI 0487 M.d,
/// C7.2.426, C7.2.11, C7.2.449, C7.2.2, C7.2.392, C7.2.422, C7.2.458), and no secret leaves the
/// vector registers but through memory.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint16x8_t, vaddq_u16, vandq_u16, vdupq_n_s16, vdupq_n_u8, vdupq_n_u16, vget_low_u8,
        vld1q_u8, vminq_u16, vmlal_high_u8, vmlal_u8, vreinterpretq_u8_u16, vshlq_u16, vst1q_u8,
        vsubq_u16, vuzp1q_u8,
    };

    use super::{Emi, planes_fit};

    /// [`super::Emi::combine`] on NEON for the rows of `w` (`cols` entries each) into the planes of
    /// `out` (`out_stride` apart), `n` elements, a multiple of 16: the sums in 16-bit lanes
    /// (`UMLAL`), folded before each batch of products but the first, then twice, and with `full`
    /// once more and reduced below q. It asserts the bounds of its loads and stores itself.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine(
        emi: &Emi,
        w: &[u8],
        cols: usize,
        batch: usize,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
        full: bool,
    ) {
        assert_eq!(n % 16, 0);
        assert!(planes_fit(input.len(), cols, in_stride, n));
        assert!(planes_fit(out.len(), w.len() / cols, out_stride, n));
        // SAFETY: NEON is in the target (the cfg). Each load reads 16 bytes of plane c below
        // `cols` at an element k with k + 16 ≤ n, within `input`, and each store 16 bytes of a row
        // below `w.len() / cols` there, within `out` (all asserted above).
        unsafe {
            let q = vdupq_n_u16(emi.q);
            let right = vdupq_n_s16(-(emi.bits as i16));
            let fold = |x: uint16x8_t| vaddq_u16(vandq_u16(x, q), vshlq_u16(x, right));
            // the sums of 16 elements folded, reduced below q with `full`, narrowed and stored
            let store = |o: *mut u8, mut lo: uint16x8_t, mut hi: uint16x8_t| {
                lo = fold(fold(lo));
                hi = fold(fold(hi));
                if full {
                    lo = fold(lo);
                    hi = fold(hi);
                    lo = vminq_u16(lo, vsubq_u16(lo, q));
                    hi = vminq_u16(hi, vsubq_u16(hi, q));
                }
                vst1q_u8(
                    o,
                    vuzp1q_u8(vreinterpretq_u8_u16(lo), vreinterpretq_u8_u16(hi)),
                );
            };
            for (r, wr) in w.chunks_exact(cols).enumerate() {
                let o = out.as_mut_ptr().add(r * out_stride);
                let mut k = 0;
                // 32 elements a pass, four accumulators: the multiply-adds into one accumulator
                // wait on each other, so that two would leave the loop bound by their latency
                while k + 32 <= n {
                    let zero = vdupq_n_u16(0);
                    let (mut lo0, mut hi0, mut lo1, mut hi1) = (zero, zero, zero, zero);
                    let mut c = 0;
                    for wb in wr.chunks(batch) {
                        if c > 0 {
                            lo0 = fold(lo0);
                            hi0 = fold(hi0);
                            lo1 = fold(lo1);
                            hi1 = fold(hi1);
                        }
                        for &wc in wb {
                            let p = input.as_ptr().add(c * in_stride + k);
                            let x0 = vld1q_u8(p);
                            let x1 = vld1q_u8(p.add(16));
                            let wv = vdupq_n_u8(wc);
                            lo0 = vmlal_u8(lo0, vget_low_u8(x0), vget_low_u8(wv));
                            hi0 = vmlal_high_u8(hi0, x0, wv);
                            lo1 = vmlal_u8(lo1, vget_low_u8(x1), vget_low_u8(wv));
                            hi1 = vmlal_high_u8(hi1, x1, wv);
                            c += 1;
                        }
                    }
                    store(o.add(k), lo0, hi0);
                    store(o.add(k + 16), lo1, hi1);
                    k += 32;
                }
                while k < n {
                    let (mut lo, mut hi) = (vdupq_n_u16(0), vdupq_n_u16(0));
                    let mut c = 0;
                    for wb in wr.chunks(batch) {
                        if c > 0 {
                            lo = fold(lo);
                            hi = fold(hi);
                        }
                        for &wc in wb {
                            let x = vld1q_u8(input.as_ptr().add(c * in_stride + k));
                            let wv = vdupq_n_u8(wc);
                            lo = vmlal_u8(lo, vget_low_u8(x), vget_low_u8(wv));
                            hi = vmlal_high_u8(hi, x, wv);
                            c += 1;
                        }
                    }
                    store(o.add(k), lo, hi);
                    k += 16;
                }
            }
        }
    }

    /// [`super::Emi::combine_pair`] on NEON: the even and the odd sums in their own 16-bit lanes
    /// (`UMLAL`), each folded and reduced below q, then `e + o` and `e + q − o` reduced by `SUB`
    /// and `UMIN`, narrowed by `UZP1`. It asserts the bounds of its loads and stores itself.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine_pair(
        emi: &Emi,
        w: &[u8],
        batch: usize,
        input: &[u8],
        in_stride: usize,
        plus: &mut [u8],
        minus: &mut [u8],
    ) {
        let n = plus.len();
        assert_eq!(n % 16, 0);
        assert_eq!(minus.len(), n);
        assert!(planes_fit(input.len(), w.len(), in_stride, n));
        // SAFETY: NEON is in the target (the cfg). Each load reads 16 bytes of plane c below
        // `w.len()` at an element k with k + 16 ≤ n, within `input`, and each store 16 bytes at k
        // of `plus` and `minus` (n bytes each), all asserted above.
        unsafe {
            let q = vdupq_n_u16(emi.q);
            let right = vdupq_n_s16(-(emi.bits as i16));
            let fold = |x: uint16x8_t| vaddq_u16(vandq_u16(x, q), vshlq_u16(x, right));
            let below_q = |x: uint16x8_t| vminq_u16(x, vsubq_u16(x, q));
            let reduce = |x: uint16x8_t| below_q(fold(fold(fold(x))));
            // the sum over the coefficients of one parity, [low, high], reduced below q
            let part = |k: usize, parity: usize| {
                let (mut lo, mut hi) = (vdupq_n_u16(0), vdupq_n_u16(0));
                let mut count = 0;
                for c in (parity..w.len()).step_by(2) {
                    if count == batch {
                        lo = fold(lo);
                        hi = fold(hi);
                        count = 0;
                    }
                    let x = vld1q_u8(input.as_ptr().add(c * in_stride + k));
                    let wv = vdupq_n_u8(w[c]);
                    lo = vmlal_u8(lo, vget_low_u8(x), vget_low_u8(wv));
                    hi = vmlal_high_u8(hi, x, wv);
                    count += 1;
                }
                [reduce(lo), reduce(hi)]
            };
            let narrow = |lo: uint16x8_t, hi: uint16x8_t| {
                vuzp1q_u8(vreinterpretq_u8_u16(lo), vreinterpretq_u8_u16(hi))
            };
            // the same for the columns k and k + 16 at once, [low, high] of each: four
            // accumulators, since the multiply-adds into one wait on each other
            let part2 = |k: usize, parity: usize| {
                let zero = vdupq_n_u16(0);
                let (mut lo0, mut hi0, mut lo1, mut hi1) = (zero, zero, zero, zero);
                let mut count = 0;
                for c in (parity..w.len()).step_by(2) {
                    if count == batch {
                        lo0 = fold(lo0);
                        hi0 = fold(hi0);
                        lo1 = fold(lo1);
                        hi1 = fold(hi1);
                        count = 0;
                    }
                    let p = input.as_ptr().add(c * in_stride + k);
                    let x0 = vld1q_u8(p);
                    let x1 = vld1q_u8(p.add(16));
                    let wv = vdupq_n_u8(w[c]);
                    lo0 = vmlal_u8(lo0, vget_low_u8(x0), vget_low_u8(wv));
                    hi0 = vmlal_high_u8(hi0, x0, wv);
                    lo1 = vmlal_u8(lo1, vget_low_u8(x1), vget_low_u8(wv));
                    hi1 = vmlal_high_u8(hi1, x1, wv);
                    count += 1;
                }
                [reduce(lo0), reduce(hi0), reduce(lo1), reduce(hi1)]
            };
            let mut k = 0;
            while k + 32 <= n {
                let e = part2(k, 0);
                let o = part2(k, 1);
                let sum = |h: usize| below_q(vaddq_u16(e[h], o[h]));
                let diff = |h: usize| below_q(vsubq_u16(vaddq_u16(e[h], q), o[h]));
                vst1q_u8(plus.as_mut_ptr().add(k), narrow(sum(0), sum(1)));
                vst1q_u8(minus.as_mut_ptr().add(k), narrow(diff(0), diff(1)));
                vst1q_u8(plus.as_mut_ptr().add(k + 16), narrow(sum(2), sum(3)));
                vst1q_u8(minus.as_mut_ptr().add(k + 16), narrow(diff(2), diff(3)));
                k += 32;
            }
            while k < n {
                let e = part(k, 0);
                let o = part(k, 1);
                let sum = |h: usize| below_q(vaddq_u16(e[h], o[h]));
                let diff = |h: usize| below_q(vsubq_u16(vaddq_u16(e[h], q), o[h]));
                vst1q_u8(plus.as_mut_ptr().add(k), narrow(sum(0), sum(1)));
                vst1q_u8(minus.as_mut_ptr().add(k), narrow(diff(0), diff(1)));
                k += 16;
            }
        }
    }
}

/// [`Emi::combine`] and [`Emi::combine_pair`] in portable code: the same sums and folds on 16
/// lanes, left to the compiler's vectorizer. Not on x86 and x86-64 with SSE2, where the vectorizer
/// chose instructions not on Intel's list for them on some processors (`INSERTQ`, `SHUFPS`,
/// `VMOVW`, and for [`Emi::combine`] SSE4a's `EXTRQ` with `-C target-cpu=amdfam10` and AVX's
/// floating-point `VANDPS` with `sandybridge` and `bdver2`): the module `sse2` there, but with
/// `--cfg quadric_qruov_backend="portable"`, which the audit does not cover.
#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2",
        not(quadric_qruov_backend = "portable")
    )
)))]
mod portable {
    use super::Emi;

    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine(
        emi: &Emi,
        w: &[u8],
        cols: usize,
        batch: usize,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
        full: bool,
    ) {
        let (q, bits) = (emi.q, emi.bits);
        let fold = |acc: &mut [u16; 16]| {
            for a in acc.iter_mut() {
                *a = (*a & q) + (*a >> bits);
            }
        };
        for (r, wr) in w.chunks_exact(cols).enumerate() {
            let o = &mut out[r * out_stride..][..n];
            for (k, oc) in o.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                let mut acc = [0u16; 16];
                let mut c = 0;
                for wb in wr.chunks(batch) {
                    if c > 0 {
                        fold(&mut acc);
                    }
                    for &wc in wb {
                        let x = input[c * in_stride + 16 * k..].first_chunk::<16>().unwrap();
                        for (a, &xe) in acc.iter_mut().zip(x) {
                            *a += u16::from(wc) * u16::from(xe);
                        }
                        c += 1;
                    }
                }
                fold(&mut acc);
                fold(&mut acc);
                if full {
                    fold(&mut acc);
                    for a in acc.iter_mut() {
                        // q where the difference is negative (its top bit), then added back, the
                        // mask unknown to the compiler (`barrier::opaque_u16_other`: RISC-V
                        // without Zicond and Thumb-1 made the select a branch on the sign)
                        let d = a.wrapping_sub(q);
                        let negative = crate::barrier::opaque_u16_other(0u16.wrapping_sub(d >> 15));
                        *a = d.wrapping_add(q & negative);
                    }
                }
                for (oe, &a) in oc.iter_mut().zip(&acc) {
                    *oe = a as u8;
                }
            }
        }
    }

    /// [`super::Emi::combine_pair`] in portable code, the even and the odd sums on 16 lanes each.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine_pair(
        emi: &Emi,
        w: &[u8],
        batch: usize,
        input: &[u8],
        in_stride: usize,
        plus: &mut [u8],
        minus: &mut [u8],
    ) {
        let (q, bits) = (emi.q, emi.bits);
        let fold = |acc: &mut [u16; 16]| {
            for a in acc.iter_mut() {
                *a = (*a & q) + (*a >> bits);
            }
        };
        // q where the difference is negative (its top bit), then added back, the mask unknown to
        // the compiler as in `combine`
        let below_q = |a: u16| {
            let d = a.wrapping_sub(q);
            d.wrapping_add(q & crate::barrier::opaque_u16_other(0u16.wrapping_sub(d >> 15)))
        };
        for (k, (pc, mc)) in plus
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(minus.as_chunks_mut::<16>().0.iter_mut())
            .enumerate()
        {
            let mut acc = [[0u16; 16]; 2];
            for (parity, part) in acc.iter_mut().enumerate() {
                let mut count = 0;
                for c in (parity..w.len()).step_by(2) {
                    if count == batch {
                        fold(part);
                        count = 0;
                    }
                    let x = input[c * in_stride + 16 * k..].first_chunk::<16>().unwrap();
                    for (a, &xe) in part.iter_mut().zip(x) {
                        *a += u16::from(w[c]) * u16::from(xe);
                    }
                    count += 1;
                }
                fold(part);
                fold(part);
                fold(part);
                for a in part.iter_mut() {
                    *a = below_q(*a);
                }
            }
            for (e, ((p, m), &o)) in acc[0]
                .iter()
                .zip(pc.iter_mut().zip(mc.iter_mut()).zip(&acc[1]))
            {
                *p = below_q(e + o) as u8;
                *m = below_q(e + q - o) as u8;
            }
        }
    }
}

/// The probes of this module for the repository's `tools/sites` ([`crate::probes`]): [`sub_mod16`]
/// and [`add_mod16`] for each q, the differences P2 − W′ and the sums Zᵀ + Z of key generation, on
/// 16 secret bytes read through the probes' pointers. Not the portable evaluation
/// ([`portable::combine`], [`portable::combine_pair`]): LLVM does not inline it, and the checker
/// then takes the transform's constants, which it reads through `&Emi`, as secret and follows its
/// checks of bounds into the panic handler, findings of its model and not of the code (2026-12-17).
#[cfg(all(
    quadric_qruov_probes,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
pub(crate) mod probes {
    /// The probes of the differences and sums of key generation (P2 − W′, Zᵀ + Z) for one q.
    macro_rules! mod16_probes {
        ($($sub:ident, $add:ident: $q:literal;)*) => {$(
            /// [`super::sub_mod16`]: `a − b mod q` on 16 secret bytes below q.
            #[unsafe(no_mangle)]
            pub extern "C" fn $sub(ab: &[[u8; 16]; 2], out: &mut [u8; 16]) {
                super::sub_mod16($q, &ab[0], &ab[1], out);
            }

            /// [`super::add_mod16`]: `a + b mod q` on 16 secret bytes below q.
            #[unsafe(no_mangle)]
            pub extern "C" fn $add(ab: &[[u8; 16]; 2], out: &mut [u8; 16]) {
                super::add_mod16($q, &ab[0], &ab[1], out);
            }
        )*};
    }

    mod16_probes! {
        quadric_qruov_probe_emi_sub_mod16_q7, quadric_qruov_probe_emi_add_mod16_q7: 7;
        quadric_qruov_probe_emi_sub_mod16_q31, quadric_qruov_probe_emi_add_mod16_q31: 31;
        quadric_qruov_probe_emi_sub_mod16_q127, quadric_qruov_probe_emi_add_mod16_q127: 127;
    }

    /// The addresses of this module's probes.
    pub(crate) fn keep() -> usize {
        [
            quadric_qruov_probe_emi_sub_mod16_q7 as *const (),
            quadric_qruov_probe_emi_add_mod16_q7 as *const (),
            quadric_qruov_probe_emi_sub_mod16_q31 as *const (),
            quadric_qruov_probe_emi_add_mod16_q31 as *const (),
            quadric_qruov_probe_emi_sub_mod16_q127 as *const (),
            quadric_qruov_probe_emi_add_mod16_q127 as *const (),
        ]
        .iter()
        .fold(0, |a, &p| a ^ core::hint::black_box(p as usize))
    }
}

/// [`Emi::combine`] and [`Emi::combine_pair`] on x86-64 without AVX2 and on 32-bit x86 with SSE2
/// (but with `--cfg quadric_qruov_backend="portable"`): the sums and the folds of the portable
/// code on two registers of eight 16-bit lanes, by the SSE2 instructions named (`PUNPCKLBW`,
/// `PUNPCKHBW`, `PMULLW`, `PADDW`, `PAND`, `PSRLW`, `PSUBW`, `PCMPGTW`, `PACKUSWB`), all on
/// Intel's list, the count of the shifts put in a register by `MOVD`.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_qruov_backend = "portable")
))]
mod sse2 {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{
        __m128i, _mm_add_epi16, _mm_and_si128, _mm_cmpgt_epi16, _mm_cvtsi32_si128, _mm_loadu_si128,
        _mm_mullo_epi16, _mm_packus_epi16, _mm_set1_epi16, _mm_setzero_si128, _mm_srl_epi16,
        _mm_storeu_si128, _mm_sub_epi16, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
    };
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        __m128i, _mm_add_epi16, _mm_and_si128, _mm_cmpgt_epi16, _mm_cvtsi32_si128, _mm_loadu_si128,
        _mm_mullo_epi16, _mm_packus_epi16, _mm_set1_epi16, _mm_setzero_si128, _mm_srl_epi16,
        _mm_storeu_si128, _mm_sub_epi16, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
    };

    use super::{Emi, planes_fit};

    /// [`super::Emi::combine`] of one row `w` into `out` (n elements, a multiple of 16): the sums
    /// in two registers, folded before each batch of products but the first, then twice, and with
    /// `full` once more and reduced below q. It asserts the bounds of its loads itself.
    pub(super) fn combine(
        emi: &Emi,
        w: &[u8],
        batch: usize,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        full: bool,
    ) {
        let n = out.len();
        assert_eq!(n % 16, 0);
        assert!(planes_fit(input.len(), w.len(), in_stride, n));
        // SAFETY: SSE2, which the target has. Each load reads 16 bytes at c·in_stride + 16k with
        // c below w.len() and 16k + 16 ≤ n, within `input` (asserted above), each store 16 bytes
        // at 16k of `out` (n bytes).
        unsafe {
            let q = _mm_set1_epi16(emi.q as i16);
            let shift = _mm_cvtsi32_si128(emi.bits as i32);
            let zero = _mm_setzero_si128();
            let fold = |a: __m128i| _mm_add_epi16(_mm_and_si128(a, q), _mm_srl_epi16(a, shift));
            // q added back where the difference is negative (its top bit)
            let below_q = |a: __m128i| {
                let d = _mm_sub_epi16(a, q);
                _mm_add_epi16(d, _mm_and_si128(q, _mm_cmpgt_epi16(zero, d)))
            };
            for k in 0..n / 16 {
                let mut acc = [zero; 2];
                let mut count = 0;
                for (c, &wc) in w.iter().enumerate() {
                    if count == batch {
                        for a in acc.iter_mut() {
                            *a = fold(*a);
                        }
                        count = 0;
                    }
                    let x = _mm_loadu_si128(input.as_ptr().add(c * in_stride + 16 * k).cast());
                    let wv = _mm_set1_epi16(i16::from(wc));
                    let lo = _mm_mullo_epi16(_mm_unpacklo_epi8(x, zero), wv);
                    let hi = _mm_mullo_epi16(_mm_unpackhi_epi8(x, zero), wv);
                    acc[0] = _mm_add_epi16(acc[0], lo);
                    acc[1] = _mm_add_epi16(acc[1], hi);
                    count += 1;
                }
                for a in acc.iter_mut() {
                    *a = fold(fold(*a));
                    if full {
                        *a = below_q(fold(*a));
                    }
                }
                _mm_storeu_si128(
                    out.as_mut_ptr().add(16 * k).cast(),
                    _mm_packus_epi16(acc[0], acc[1]),
                );
            }
        }
    }

    /// [`super::Emi::combine_pair`]: the even and the odd sums in two registers each. It asserts
    /// the bounds of its loads and stores itself.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine_pair(
        emi: &Emi,
        w: &[u8],
        batch: usize,
        input: &[u8],
        in_stride: usize,
        plus: &mut [u8],
        minus: &mut [u8],
    ) {
        let n = plus.len();
        assert_eq!(n % 16, 0);
        assert_eq!(minus.len(), n);
        assert!(planes_fit(input.len(), w.len(), in_stride, n));
        // SAFETY: SSE2, which the target has. Each load reads 16 bytes at c·in_stride + 16k with
        // c below w.len() and 16k + 16 ≤ n, within `input`, each store 16 bytes at 16k of `plus`
        // and `minus` (n bytes each), all asserted above.
        unsafe {
            let q = _mm_set1_epi16(emi.q as i16);
            let shift = _mm_cvtsi32_si128(emi.bits as i32);
            let zero = _mm_setzero_si128();
            let fold = |a: __m128i| _mm_add_epi16(_mm_and_si128(a, q), _mm_srl_epi16(a, shift));
            // q added back where the difference is negative (its top bit)
            let below_q = |a: __m128i| {
                let d = _mm_sub_epi16(a, q);
                _mm_add_epi16(d, _mm_and_si128(q, _mm_cmpgt_epi16(zero, d)))
            };
            for k in 0..n / 16 {
                let mut acc = [[zero; 2]; 2];
                for (parity, part) in acc.iter_mut().enumerate() {
                    let mut count = 0;
                    for c in (parity..w.len()).step_by(2) {
                        if count == batch {
                            part[0] = fold(part[0]);
                            part[1] = fold(part[1]);
                            count = 0;
                        }
                        let x = _mm_loadu_si128(input.as_ptr().add(c * in_stride + 16 * k).cast());
                        let wc = _mm_set1_epi16(i16::from(w[c]));
                        let lo = _mm_mullo_epi16(_mm_unpacklo_epi8(x, zero), wc);
                        let hi = _mm_mullo_epi16(_mm_unpackhi_epi8(x, zero), wc);
                        part[0] = _mm_add_epi16(part[0], lo);
                        part[1] = _mm_add_epi16(part[1], hi);
                        count += 1;
                    }
                    for h in part.iter_mut() {
                        *h = below_q(fold(fold(fold(*h))));
                    }
                }
                let [e, o] = acc;
                let p: [__m128i; 2] = core::array::from_fn(|h| below_q(_mm_add_epi16(e[h], o[h])));
                let m: [__m128i; 2] =
                    core::array::from_fn(|h| below_q(_mm_sub_epi16(_mm_add_epi16(e[h], q), o[h])));
                _mm_storeu_si128(
                    plus.as_mut_ptr().add(16 * k).cast(),
                    _mm_packus_epi16(p[0], p[1]),
                );
                _mm_storeu_si128(
                    minus.as_mut_ptr().add(16 * k).cast(),
                    _mm_packus_epi16(m[0], m[1]),
                );
            }
        }
    }
}

/// [`Emi::combine`] and [`Emi::combine_pair`] on AVX2: 16 elements at a time in 16-bit lanes,
/// the bytes widened by `VPMOVZXBW`, multiplied by the entries of the matrix (public) with
/// `VPMULLW` and added, with the folds and bounds of the NEON code (a product of two elements is
/// at most 126² < 2^15, so a 16-bit lane holds it), narrowed by `VPACKUSWB`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_cvtsi32_si128, _mm_loadu_si128, _mm_packus_epi16, _mm_storeu_si128,
        _mm256_add_epi8, _mm256_add_epi16, _mm256_and_si256, _mm256_avg_epu8,
        _mm256_castsi256_si128, _mm256_cmpeq_epi8, _mm256_cvtepu8_epi16, _mm256_extracti128_si256,
        _mm256_loadu_si256, _mm256_maddubs_epi16, _mm256_min_epu8, _mm256_min_epu16,
        _mm256_mullo_epi16, _mm256_packus_epi16, _mm256_set1_epi8, _mm256_set1_epi16,
        _mm256_setzero_si256, _mm256_srl_epi16, _mm256_storeu_si256, _mm256_sub_epi8,
        _mm256_sub_epi16, _mm256_unpackhi_epi8, _mm256_unpacklo_epi8, _mm256_xor_si256,
    };

    use core::mem::MaybeUninit;

    use super::{Emi, EvalGroup, planes_fit};
    use crate::simd::Avx2Token;

    /// `x ↦ (x & q) + (x >> k)` on 16-bit lanes.
    #[inline(always)]
    unsafe fn fold(x: __m256i, q: __m256i, shift: __m128i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe { _mm256_add_epi16(_mm256_and_si256(x, q), _mm256_srl_epi16(x, shift)) }
    }

    /// `x mod q` for `x < 2q`.
    #[inline(always)]
    unsafe fn below_q(x: __m256i, q: __m256i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe { _mm256_min_epu16(x, _mm256_sub_epi16(x, q)) }
    }

    /// The 16 lanes, below 256, as bytes at `out`.
    #[inline(always)]
    unsafe fn store(out: *mut u8, x: __m256i) {
        // SAFETY: AVX2 and 16 bytes at `out`, the caller's.
        unsafe {
            let bytes =
                _mm_packus_epi16(_mm256_castsi256_si128(x), _mm256_extracti128_si256::<1>(x));
            _mm_storeu_si128(out.cast(), bytes);
        }
    }

    /// `acc + w·x` for the 16 bytes of `input` at `at`.
    #[inline(always)]
    unsafe fn mul_add(acc: __m256i, input: &[u8], at: usize, w: u8) -> __m256i {
        // SAFETY: AVX2 and 16 bytes of `input` at `at`, the caller's.
        unsafe {
            let x = _mm256_cvtepu8_epi16(_mm_loadu_si128(input.as_ptr().add(at).cast()));
            _mm256_add_epi16(acc, _mm256_mullo_epi16(x, _mm256_set1_epi16(i16::from(w))))
        }
    }

    /// One row `w` of [`Emi::combine`] into `out` (n elements, a multiple of 16). It asserts the
    /// bounds of its loads and stores itself.
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine(
        _token: Avx2Token,
        emi: &Emi,
        w: &[u8],
        batch: usize,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        full: bool,
    ) {
        let n = out.len();
        assert_eq!(n % 16, 0);
        assert!(planes_fit(input.len(), w.len(), in_stride, n));
        // SAFETY: AVX2 (this function's feature). Each load reads 16 bytes of plane c below
        // `w.len()` at an element k with k + 16 ≤ n, within `input`, and each store 16 bytes at k
        // of `out` (n bytes), all asserted above.
        unsafe {
            let q = _mm256_set1_epi16(emi.q as i16);
            let shift = _mm_cvtsi32_si128(emi.bits as i32);
            let mut k = 0;
            while k < n {
                let mut acc = _mm256_setzero_si256();
                let mut c = 0;
                for wb in w.chunks(batch) {
                    if c > 0 {
                        acc = fold(acc, q, shift);
                    }
                    for &wc in wb {
                        acc = mul_add(acc, input, c * in_stride + k, wc);
                        c += 1;
                    }
                }
                acc = fold(fold(acc, q, shift), q, shift);
                if full {
                    acc = below_q(fold(acc, q, shift), q);
                }
                store(out.as_mut_ptr().add(k), acc);
                k += 16;
            }
        }
    }

    /// `x mod q` for bytes `x < 2q` (q < 128): the smaller of x and x − q (`VPMINUB`).
    #[inline(always)]
    unsafe fn below_q8(x: __m256i, q: __m256i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe { _mm256_min_epu8(x, _mm256_sub_epi8(x, q)) }
    }

    /// [`Emi::evaluate`] for ℓ = 3, whose points are 0, 1, −1, 2 and ∞ for q = 31 and 127 (the
    /// tables' rows): of the planes a0, a1 and a2 the planes a0, a0 + a1 + a2, a0 − a1 + a2,
    /// a0 + 2·a1 + 4·a2 and a2, as the package's `evaluate_specialized_L3` takes them, by byte
    /// additions, each sum below 2q < 256 brought below q by [`below_q8`], 32 elements a step.
    /// q − a1 is a1 XOR q (q = 2^k − 1, a1 ≤ q), and a0 + 2·(a1 + 2·a2) needs three doublings. A
    /// last step of fewer than 32 elements is the 32 ending at n, some computed twice. No branch
    /// or address depends on the elements (S' passes through here).
    #[target_feature(enable = "avx2")]
    pub(super) fn evaluate3(
        _token: Avx2Token,
        q: u8,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
    ) {
        assert!(n >= 32 && q < 128);
        assert!(planes_fit(input.len(), 3, in_stride, n));
        assert!(planes_fit(out.len(), 5, out_stride, n));
        let (i, o) = (input.as_ptr(), out.as_mut_ptr());
        // SAFETY: AVX2 (this function's feature). Every load is of 32 bytes of planes 0 to 2 at an
        // element below n − 32, every store of 32 bytes of planes 0 to 4 there (asserted).
        unsafe {
            let bq = _mm256_set1_epi8(q as i8);
            let mut k = 0;
            loop {
                let at = k.min(n - 32);
                let a0 = load32(i.add(at));
                let a1 = load32(i.add(in_stride + at));
                let a2 = load32(i.add(2 * in_stride + at));
                store_evaluations3(o.add(at), out_stride, [a0, a1, a2], bq);
                if at + 32 >= n {
                    break;
                }
                k += 32;
            }
        }
    }

    /// `out = p2e − wre mod q` on the first V elements of each of the m rows of one plane (rows
    /// of `vp` bytes, below q), 32 at a time and the last 32 ending at V (v ≥ 32): the rows of
    /// `Gᵀ = P2ᵀ − W'ᵀ` of key generation ([`super::public_p3`]), whose bytes past V are left as
    /// they are. Secret bytes (`wre`): no branch or address depends on them.
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn difference_rows(
        _token: Avx2Token,
        q: u8,
        v: usize,
        m: usize,
        vp: usize,
        p2e: &[u8],
        wre: &[u8],
        out: &mut [u8],
    ) {
        assert!(v >= 32 && vp >= v && q < 128);
        assert!(p2e.len() >= m * vp && wre.len() >= m * vp && out.len() >= m * vp);
        let (p, w, o) = (p2e.as_ptr(), wre.as_ptr(), out.as_mut_ptr());
        // SAFETY: AVX2 (this function's feature). Every load and store is of 32 bytes of row i < m
        // from a column below v − 32 ≤ vp − 32 (asserted).
        unsafe {
            let bq = _mm256_set1_epi8(q as i8);
            for i in 0..m {
                let mut k = 0;
                loop {
                    let at = k.min(v - 32);
                    let x = load32(p.add(i * vp + at));
                    let y = load32(w.add(i * vp + at));
                    let d = below_q8(_mm256_add_epi8(x, _mm256_sub_epi8(bq, y)), bq);
                    _mm256_storeu_si256(o.add(i * vp + at).cast(), d);
                    if at + 32 >= v {
                        break;
                    }
                    k += 32;
                }
            }
        }
    }

    /// The five evaluations of [`evaluate3`] of the 32 elements `a` of three planes (below q),
    /// stored at `o` and the four places `out_stride` after it.
    ///
    /// # Safety
    /// AVX2, and `o` plus `r·out_stride` valid for writes of 32 bytes for r below 5.
    #[inline(always)]
    unsafe fn store_evaluations3(o: *mut u8, out_stride: usize, a: [__m256i; 3], bq: __m256i) {
        // SAFETY: the caller's.
        unsafe {
            let [a0, a1, a2] = a;
            let s = below_q8(_mm256_add_epi8(a0, a2), bq);
            let plus = below_q8(_mm256_add_epi8(s, a1), bq);
            let minus = below_q8(_mm256_add_epi8(s, _mm256_xor_si256(a1, bq)), bq);
            let a2d = below_q8(_mm256_add_epi8(a2, a2), bq);
            let h = below_q8(_mm256_add_epi8(a1, a2d), bq);
            let two = below_q8(_mm256_add_epi8(a0, below_q8(_mm256_add_epi8(h, h), bq)), bq);
            _mm256_storeu_si256(o.cast(), a0);
            _mm256_storeu_si256(o.add(out_stride).cast(), plus);
            _mm256_storeu_si256(o.add(2 * out_stride).cast(), minus);
            _mm256_storeu_si256(o.add(3 * out_stride).cast(), two);
            _mm256_storeu_si256(o.add(4 * out_stride).cast(), a2);
        }
    }

    /// Row 0 of the interpolation of [`interpolate3`] on 16 elements in 16-bit lanes: the planes
    /// paired by bytes (`p`: y0 with y1, y2 with y3, y4 with zeros) by the pairs of the row's
    /// entries (`w`), the sum folded twice and reduced below q.
    #[inline(always)]
    unsafe fn row0(p: [__m256i; 3], w: [__m256i; 3], q: __m256i, shift: __m128i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe {
            let s = _mm256_add_epi16(
                _mm256_add_epi16(
                    _mm256_maddubs_epi16(p[0], w[0]),
                    _mm256_maddubs_epi16(p[1], w[1]),
                ),
                _mm256_maddubs_epi16(p[2], w[2]),
            );
            below_q(fold(fold(s, q, shift), q, shift), q)
        }
    }

    /// `x/2 mod q` for bytes `x < q` (q odd): `VPAVGB` of x and of q where x is odd (0 where it
    /// is even), `(x + q + 1) >> 1 = (x + q)/2` or `(x + 1) >> 1 = x/2`, exact either way.
    #[inline(always)]
    unsafe fn half8(x: __m256i, q: __m256i, one: __m256i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe {
            let odd = _mm256_cmpeq_epi8(_mm256_and_si256(x, one), one);
            _mm256_avg_epu8(x, _mm256_and_si256(odd, q))
        }
    }

    /// [`Emi::combine`] by the interpolation of ℓ = 3 (q = 31 and 127), and with `EVALUATE` by
    /// the reevaluation: the interpolation, then the evaluation of [`store_evaluations3`] of its
    /// three planes, held in registers. Of the five planes y0 to y4, the values at 0, 1, −1, 2 and
    /// ∞ of a product h of degree 4, it takes the coefficients of h modulo f = x³ − x − 1 (x³ =
    /// x + 1, x⁴ = x² + x): r1 = h1 + h3 + h4 = (y1 − y2)/2 + y4 and r2 = h2 + h4 = (y1 + y2)/2 −
    /// y0 by byte additions and halvings ([`half8`]), and r0 = h0 + h3 by the table's first row,
    /// its products by `VPMADDUBSW` on the planes paired by bytes. A pair's products are at most
    /// 126·128 (q = 127) and the three pairs' sum at most 47,880 < 2^16 (at most 2,760 for q =
    /// 31), and two folds bring it below 2q (130 at most, 34 for q = 31). The tests pin the rows
    /// this assumes. Inputs and outputs below q. No branch or address depends on the elements
    /// (A and the evaluations of P3 are secret).
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn interpolate3<const EVALUATE: bool>(
        _token: Avx2Token,
        emi: &Emi,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
    ) {
        let rows_out = if EVALUATE { 5 } else { 3 };
        assert!(n >= 32 && emi.planes == 5 && emi.interp.len() == 15 && emi.q < 128);
        assert!(planes_fit(input.len(), 5, in_stride, n));
        assert!(planes_fit(out.len(), rows_out, out_stride, n));
        let w = &emi.interp[..5];
        let (i, o) = (input.as_ptr(), out.as_mut_ptr());
        // SAFETY: AVX2 (this function's feature). Every load is of 32 bytes of planes 0 to 4 at an
        // element below n − 32, every store of 32 bytes of the output planes there (asserted).
        unsafe {
            let bq = _mm256_set1_epi8(emi.q as i8);
            let one = _mm256_set1_epi8(1);
            let zero = _mm256_setzero_si256();
            let w01 = _mm256_set1_epi16(i16::from_le_bytes([w[0], w[1]]));
            let w23 = _mm256_set1_epi16(i16::from_le_bytes([w[2], w[3]]));
            let w4 = _mm256_set1_epi16(i16::from_le_bytes([w[4], 0]));
            let q16 = _mm256_set1_epi16(emi.q as i16);
            let shift = _mm_cvtsi32_si128(emi.bits as i32);
            let mut k = 0;
            loop {
                let at = k.min(n - 32);
                let y0 = load32(i.add(at));
                let y1 = load32(i.add(in_stride + at));
                let y2 = load32(i.add(2 * in_stride + at));
                let y3 = load32(i.add(3 * in_stride + at));
                let y4 = load32(i.add(4 * in_stride + at));
                let ws = [w01, w23, w4];
                let lo = row0(
                    [
                        _mm256_unpacklo_epi8(y0, y1),
                        _mm256_unpacklo_epi8(y2, y3),
                        _mm256_unpacklo_epi8(y4, zero),
                    ],
                    ws,
                    q16,
                    shift,
                );
                let hi = row0(
                    [
                        _mm256_unpackhi_epi8(y0, y1),
                        _mm256_unpackhi_epi8(y2, y3),
                        _mm256_unpackhi_epi8(y4, zero),
                    ],
                    ws,
                    q16,
                    shift,
                );
                let r0 = _mm256_packus_epi16(lo, hi);
                let d = below_q8(_mm256_add_epi8(y1, _mm256_xor_si256(y2, bq)), bq);
                let u = below_q8(_mm256_add_epi8(y1, y2), bq);
                let r1 = below_q8(_mm256_add_epi8(half8(d, bq, one), y4), bq);
                let r2 = below_q8(
                    _mm256_add_epi8(half8(u, bq, one), _mm256_xor_si256(y0, bq)),
                    bq,
                );
                if EVALUATE {
                    store_evaluations3(o.add(at), out_stride, [r0, r1, r2], bq);
                } else {
                    _mm256_storeu_si256(o.add(at).cast(), r0);
                    _mm256_storeu_si256(o.add(out_stride + at).cast(), r1);
                    _mm256_storeu_si256(o.add(2 * out_stride + at).cast(), r2);
                }
                if at + 32 >= n {
                    break;
                }
                k += 32;
            }
        }
    }

    use super::MAX_ROWS;

    /// The most pairs of planes of [`transform`]: the 23 planes of q = 7.
    const MAX_PAIRS: usize = 12;

    /// The weights of [`transform`]: for row r and pair p, the two entries of the row for the two
    /// planes of the pair as the bytes of a 16-bit lane, in every lane, set for the rows and the
    /// pairs of the call only.
    type Weights = [[MaybeUninit<__m256i>; MAX_PAIRS]; MAX_ROWS];

    /// 32 bytes at `p`.
    ///
    /// # Safety
    /// AVX2, and `p` valid for reads of 32 bytes.
    #[inline(always)]
    unsafe fn load32(p: *const u8) -> __m256i {
        // SAFETY: the caller's.
        unsafe { _mm256_loadu_si256(p.cast()) }
    }

    /// The bounds of [`transform`]: the folds that bring the largest sum below 2q.
    #[derive(Clone, Copy)]
    struct Reduction {
        q: __m256i,
        shift: __m128i,
        folds: u32,
    }

    /// `Σ_p x[p]·wv[p]` over the pairs `from..to` in 16-bit lanes, folded after every two pairs
    /// with `FOLD_PAIRS` (q = 127), reduced below q and packed to bytes.
    #[inline(always)]
    unsafe fn pair_sum<const NP: usize, const FOLD_PAIRS: bool>(
        x: &[[__m256i; 2]; NP],
        wv: &[MaybeUninit<__m256i>; MAX_PAIRS],
        from: usize,
        to: usize,
        s: Reduction,
    ) -> __m256i {
        // SAFETY: AVX2, the caller's, and the weights of the pairs of the call are set.
        unsafe {
            let w = wv[from].assume_init();
            let mut lo = _mm256_maddubs_epi16(x[from][0], w);
            let mut hi = _mm256_maddubs_epi16(x[from][1], w);
            for p in from + 1..to {
                if FOLD_PAIRS && (p - from).is_multiple_of(2) {
                    lo = fold(lo, s.q, s.shift);
                    hi = fold(hi, s.q, s.shift);
                }
                let w = wv[p].assume_init();
                lo = _mm256_add_epi16(lo, _mm256_maddubs_epi16(x[p][0], w));
                hi = _mm256_add_epi16(hi, _mm256_maddubs_epi16(x[p][1], w));
            }
            for _ in 0..s.folds {
                lo = fold(lo, s.q, s.shift);
                hi = fold(hi, s.q, s.shift);
            }
            _mm256_packus_epi16(below_q(lo, s.q), below_q(hi, s.q))
        }
    }

    /// The blocks of [`transform`] for NP pairs of planes (`pairs`), paired by parity (`PARITY`,
    /// the even ones in the first half) or in order, folded after every two pairs (`FOLD_PAIRS`).
    ///
    /// # Safety
    /// AVX2, and the bounds that [`transform`] checks.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn blocks<const NP: usize, const PARITY: bool, const FOLD_PAIRS: bool>(
        pairs: &[(usize, Option<usize>); MAX_PAIRS],
        wv: &Weights,
        unit: &[Option<usize>; MAX_ROWS],
        groups: &[EvalGroup],
        s: Reduction,
        q: u8,
        input: *const u8,
        in_stride: usize,
        out: *mut u8,
        out_stride: usize,
        n: usize,
    ) {
        // SAFETY: the caller's.
        unsafe {
            let bq = _mm256_set1_epi8(q as i8);
            let mut k = 0;
            loop {
                let at = k.min(n - 32);
                let mut x = [[_mm256_setzero_si256(); 2]; NP];
                for (xp, &(a, b)) in x.iter_mut().zip(pairs) {
                    let xa = load32(input.add(a * in_stride + at));
                    let xb = match b {
                        Some(b) => load32(input.add(b * in_stride + at)),
                        None => _mm256_setzero_si256(),
                    };
                    *xp = [_mm256_unpacklo_epi8(xa, xb), _mm256_unpackhi_epi8(xa, xb)];
                }
                for &g in groups {
                    match g {
                        EvalGroup::Single(r) => {
                            let v = match unit[r] {
                                Some(c) => load32(input.add(c * in_stride + at)),
                                None => pair_sum::<NP, FOLD_PAIRS>(&x, &wv[r], 0, NP, s),
                            };
                            _mm256_storeu_si256(out.add(r * out_stride + at).cast(), v);
                        }
                        EvalGroup::Pair(r) if PARITY => {
                            // bytes below q: their sum and q plus their difference stay below 2q
                            let e = pair_sum::<NP, FOLD_PAIRS>(&x, &wv[r], 0, NP / 2, s);
                            let o = pair_sum::<NP, FOLD_PAIRS>(&x, &wv[r], NP / 2, NP, s);
                            let plus = _mm256_add_epi8(e, o);
                            let minus = _mm256_sub_epi8(_mm256_add_epi8(e, bq), o);
                            let plus = _mm256_min_epu8(plus, _mm256_sub_epi8(plus, bq));
                            let minus = _mm256_min_epu8(minus, _mm256_sub_epi8(minus, bq));
                            _mm256_storeu_si256(out.add(r * out_stride + at).cast(), plus);
                            _mm256_storeu_si256(out.add((r + 1) * out_stride + at).cast(), minus);
                        }
                        EvalGroup::Pair(_) => {
                            unreachable!("pairs of points pair the planes by parity")
                        }
                    }
                }
                if at + 32 >= n {
                    break;
                }
                k += 32;
            }
        }
    }

    /// The rows `groups` of the linear map `w` (`cols` columns) on the planes of `input`
    /// ([`Emi::combine`], [`Emi::evaluate`]) by `VPMADDUBSW`: the input planes interleaved byte
    /// by byte in pairs, 32 elements a block, so that one instruction multiplies two planes by
    /// two entries of a row (public) and adds the products in 16-bit lanes, for every row of the
    /// block. A pair of opposite points ([`EvalGroup::Pair`]) takes the sums over the even and
    /// over the odd coefficients once, its planes paired by parity (`parity`, as many pairs of
    /// each parity), then their sum and their difference. A unit row copies its plane. Compiled
    /// for each count of pairs of the instances, so that the pairs stay in registers.
    ///
    /// A product of a pair is at most 2·126² < 2^15 (no saturation), the sums are taken modulo
    /// 2^16 and stay below it: folded after every two pairs for q = 127 (to at most 638, then at
    /// most 64,142), never for q = 31 and 7 (at most 12·2·30² and 12·2·6²). Then folded below 2q
    /// and reduced by a subtraction where it does not wrap (`VPMINUW`), packed by `VPACKUSWB`,
    /// whose order of the lanes is that of the interleaving. A last block of fewer than 32
    /// elements is the 32 ending at `n`, some computed twice.
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn transform(
        _token: Avx2Token,
        emi: &Emi,
        w: &[u8],
        cols: usize,
        groups: &[EvalGroup],
        parity: bool,
        input: &[u8],
        in_stride: usize,
        out: &mut [u8],
        out_stride: usize,
        n: usize,
    ) {
        let rows = w.len() / cols;
        assert!(n >= 32 && (1..=2 * MAX_PAIRS).contains(&cols) && rows <= MAX_ROWS);
        assert_eq!(w.len(), rows * cols);
        assert!(planes_fit(input.len(), cols, in_stride, n));
        assert!(planes_fit(out.len(), rows, out_stride, n));
        for g in groups {
            match *g {
                EvalGroup::Single(r) => assert!(r < rows),
                EvalGroup::Pair(r) => assert!(parity && r + 1 < rows),
            }
        }
        // the planes of each pair: by parity, the even ones first, or in order
        let mut pairs = [(0usize, None::<usize>); MAX_PAIRS];
        let mut np = 0;
        let mut add = |from: usize, step: usize| {
            let mut c = from;
            while c < cols {
                pairs[np] = (c, (c + step < cols).then_some(c + step));
                np += 1;
                c += 2 * step;
            }
        };
        if parity {
            add(0, 2);
            add(1, 2);
        } else {
            add(0, 1);
        }
        // a row with a single 1 (the points 0 and ∞) copies its plane
        let mut unit = [None::<usize>; MAX_ROWS];
        for (r, u) in unit.iter_mut().enumerate().take(rows) {
            let row = &w[r * cols..(r + 1) * cols];
            let mut nonzero = row.iter().enumerate().filter(|&(_, &x)| x != 0);
            if let (Some((c, 1)), None) = (nonzero.next().map(|(c, &x)| (c, x)), nonzero.next()) {
                *u = Some(c);
            }
        }
        // the folds that bring the largest sum below 2q
        let qq = u32::from(emi.q);
        let top = 2 * (qq - 1) * (qq - 1);
        let mut bound = if emi.q == 127 {
            qq + (0xffff >> emi.bits) + 2 * top
        } else {
            np as u32 * top
        };
        let mut folds = 0;
        while bound >= 2 * qq {
            bound = qq + (bound >> emi.bits);
            folds += 1;
        }
        // SAFETY: AVX2 (this function's feature). The kernels load 32 bytes from planes below
        // `cols` at elements below n − 32 and store to rows below `rows` at such elements, in
        // bounds (asserted above).
        unsafe {
            let mut wv: Weights = [[MaybeUninit::uninit(); MAX_PAIRS]; MAX_ROWS];
            for (r, wr) in wv.iter_mut().enumerate().take(rows) {
                for (p, &(a, b)) in pairs.iter().enumerate().take(np) {
                    let lo = w[r * cols + a];
                    let hi = b.map_or(0, |b| w[r * cols + b]);
                    wr[p] = MaybeUninit::new(_mm256_set1_epi16(i16::from_le_bytes([lo, hi])));
                }
            }
            let s = Reduction {
                q: _mm256_set1_epi16(emi.q as i16),
                shift: _mm_cvtsi32_si128(emi.bits as i32),
                folds,
            };
            let (i, o) = (input.as_ptr(), out.as_mut_ptr());
            macro_rules! run {
                ($np:literal, $parity:literal) => {
                    if emi.q == 127 {
                        blocks::<$np, $parity, true>(
                            &pairs,
                            &wv,
                            &unit,
                            groups,
                            s,
                            emi.q as u8,
                            i,
                            in_stride,
                            o,
                            out_stride,
                            n,
                        )
                    } else {
                        blocks::<$np, $parity, false>(
                            &pairs,
                            &wv,
                            &unit,
                            groups,
                            s,
                            emi.q as u8,
                            i,
                            in_stride,
                            o,
                            out_stride,
                            n,
                        )
                    }
                };
            }
            match (np, parity) {
                (2, true) => run!(2, true),
                (6, true) => run!(6, true),
                (2, false) => run!(2, false),
                (3, false) => run!(3, false),
                (5, false) => run!(5, false),
                (10, false) => run!(10, false),
                (12, false) => run!(12, false),
                _ => unreachable!("the planes of an instance"),
            }
        }
    }

    /// [`Emi::combine_pair`]: the even and the odd sums apart, each reduced below q, then their
    /// sum and their difference. It asserts the bounds of its loads and stores itself.
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn combine_pair(
        _token: Avx2Token,
        emi: &Emi,
        w: &[u8],
        batch: usize,
        input: &[u8],
        in_stride: usize,
        plus: &mut [u8],
        minus: &mut [u8],
    ) {
        let n = plus.len();
        assert_eq!(n % 16, 0);
        assert_eq!(minus.len(), n);
        assert!(planes_fit(input.len(), w.len(), in_stride, n));
        // SAFETY: AVX2 (this function's feature). Each load reads 16 bytes of plane c below
        // `w.len()` at an element k with k + 16 ≤ n, within `input`, and each store 16 bytes at k
        // of `plus` and `minus` (n bytes each), all asserted above.
        unsafe {
            let q = _mm256_set1_epi16(emi.q as i16);
            let shift = _mm_cvtsi32_si128(emi.bits as i32);
            let mut k = 0;
            while k < n {
                // the even and the odd sums, each in its own loop so that it stays in a register
                let mut e = _mm256_setzero_si256();
                let mut count = 0;
                for c in (0..w.len()).step_by(2) {
                    if count == batch {
                        e = fold(e, q, shift);
                        count = 0;
                    }
                    e = mul_add(e, input, c * in_stride + k, w[c]);
                    count += 1;
                }
                let mut o = _mm256_setzero_si256();
                count = 0;
                for c in (1..w.len()).step_by(2) {
                    if count == batch {
                        o = fold(o, q, shift);
                        count = 0;
                    }
                    o = mul_add(o, input, c * in_stride + k, w[c]);
                    count += 1;
                }
                // no closure here: it might not inherit this function's target feature
                let e = below_q(fold(fold(fold(e, q, shift), q, shift), q, shift), q);
                let o = below_q(fold(fold(fold(o, q, shift), q, shift), q, shift), q);
                store(plus.as_mut_ptr().add(k), below_q(_mm256_add_epi16(e, o), q));
                store(
                    minus.as_mut_ptr().add(k),
                    below_q(_mm256_sub_epi16(_mm256_add_epi16(e, q), o), q),
                );
                k += 16;
            }
        }
    }
}

/// Rounds a row of `n` elements up to a multiple of 16 bytes, so that the products of the planes
/// run without a scalar tail.
pub(crate) const fn padded(n: usize) -> usize {
    n.div_ceil(16) * 16
}

/// The entries of a plane that [`products`] computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entries {
    /// All of them.
    All,
    /// All of them, row j of b zero before column j (the rows of an upper triangular matrix, the
    /// products of a by its transpose): the tile of rows j to j + 3 of b takes its dot products from
    /// column j rounded down to 16, past the zeros of its rows before it.
    FromDiagonal,
}

/// `out[i·out_stride + j] = Σ_e a_i[e]·b_j[e] mod q` for the rows a_i (i < `a_rows`) and b_j
/// (j < `b_rows`) of `width` bytes, a multiple of 16, elements of F_q (below q): one plane of a
/// product of matrices, by tiles of four rows of each ([`Dots::tile4`]), with the backend `simd`,
/// the `entries` asked. Which tiles and columns are taken depends on the dimensions alone. On
/// x86-64 `simd` is the portable backend (SSE2): where the processor has AVX2 the callers take
/// the products of `vnni::gemm` instead, so no code of the AVX2 or AVX-512 backends is compiled
/// here.
#[allow(clippy::too_many_arguments)]
fn products(
    simd: Simd,
    field: &Field,
    a: &[u8],
    a_rows: usize,
    b: &[u8],
    b_rows: usize,
    width: usize,
    out: &mut [u8],
    out_stride: usize,
    entries: Entries,
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        debug_assert!(matches!(simd, Simd::Portable), "{simd:?}");
        products_with(
            crate::simd::Portable,
            field,
            a,
            a_rows,
            b,
            b_rows,
            width,
            out,
            out_stride,
            entries,
        );
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    {
        products_of(
            simd, field, a, a_rows, b, b_rows, width, out, out_stride, entries,
        );
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
dispatched! {
    /// [`products`] with the backend `simd`.
    #[allow(clippy::too_many_arguments)]
    fn products_of(
        field: &Field,
        a: &[u8],
        a_rows: usize,
        b: &[u8],
        b_rows: usize,
        width: usize,
        out: &mut [u8],
        out_stride: usize,
        entries: Entries,
    ) => products_with
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn products_with<D: Dots>(
    dots: D,
    field: &Field,
    a: &[u8],
    a_rows: usize,
    b: &[u8],
    b_rows: usize,
    width: usize,
    out: &mut [u8],
    out_stride: usize,
    entries: Entries,
) {
    assert_eq!(width % 16, 0);
    assert!(a.len() >= a_rows * width && b.len() >= b_rows * width);
    assert!(a_rows == 0 || b_rows == 0 || out.len() >= (a_rows - 1) * out_stride + b_rows);
    let folds = Folds::new(field, width);
    // tiles of four rows of a by four of b, the last ones of each padded by repeating a row, the
    // products of the repeated rows computed and not stored
    let mut j = 0;
    while j < b_rows {
        let jn = (b_rows - j).min(4);
        // with `FromDiagonal`, the columns before j rounded down to 16 meet zeros of b only
        let from = if entries == Entries::FromDiagonal {
            j / 16 * 16
        } else {
            0
        };
        // SAFETY (of the pointers and the tile): every row index is below `b_rows` (`a_rows`), so
        // the row lies within the slice, as checked above, and `from` is below `width`
        let bj: [*const u8; 4] =
            core::array::from_fn(|k| unsafe { b.as_ptr().add((j + k.min(jn - 1)) * width + from) });
        let mut i = 0;
        while i < a_rows {
            let i_n = (a_rows - i).min(4);
            let ai: [*const u8; 4] = core::array::from_fn(|k| unsafe {
                a.as_ptr().add((i + k.min(i_n - 1)) * width + from)
            });
            let tile = unsafe { dots.tile4(field, ai, bj, width - from, folds) };
            for (k, t) in tile.iter().enumerate().take(i_n) {
                let o = &mut out[(i + k) * out_stride + j..];
                if jn == 4 {
                    // a copy of a known size, rather than a call of `memcpy`
                    *o.first_chunk_mut::<4>().expect("four columns") = *t;
                } else {
                    o[..jn].copy_from_slice(&t[..jn]);
                }
            }
            i += 4;
        }
        j += 4;
    }
}

/// The coefficient planes of the transpose of a `rows × cols` matrix `a` (row by row, ℓ
/// coefficients an element): plane t holds, row j, coefficient t of `a[i][j]` at column i, rows of
/// `width` bytes, zero past column `rows`.
fn transposed_planes<const L: usize>(
    a: &[u8],
    rows: usize,
    cols: usize,
    width: usize,
    out: &mut [u8],
) {
    let plane = cols * width;
    let (elems, _) = a.as_chunks::<L>();
    for i in 0..rows {
        for j in 0..cols {
            for (t, &c) in elems[i * cols + j].iter().enumerate() {
                out[t * plane + j * width + i] = c;
            }
        }
    }
}

/// `$f::<ℓ>($args)` for the ℓ of the instances.
macro_rules! with_ell {
    ($ell:expr, $f:ident($($arg:expr),*)) => {
        match $ell {
            3 => $f::<3>($($arg),*),
            10 => $f::<10>($($arg),*),
            _ => unreachable!("ℓ is 3 or 10"),
        }
    };
}

/// `out = a − b mod q` elementwise for 16 bytes below q: `a + q − b` (below 2q) less q where that
/// does not wrap. On secrets: NEON on AArch64 (`ADD`, `SUB` and `UMIN`, data-independent-time
/// instructions, DDI 0487 M.d C7.2.2, C7.2.392, C7.2.422), SSE2 on x86-64 (`PADDB`, `PSUBB`,
/// `PMINUB`), scalar code elsewhere, which ends with `below_q8`: no branch, and no horizontal
/// sum, so no `FMOV`.
#[inline(always)]
fn sub_mod16(q: u8, a: &[u8; 16], b: &[u8; 16], out: &mut [u8; 16]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    // SAFETY: NEON is in the target, and the loads and the store are of the 16 bytes of each array.
    unsafe {
        use core::arch::aarch64::{vaddq_u8, vdupq_n_u8, vld1q_u8, vminq_u8, vst1q_u8, vsubq_u8};
        let qv = vdupq_n_u8(q);
        let x = vaddq_u8(vld1q_u8(a.as_ptr()), vsubq_u8(qv, vld1q_u8(b.as_ptr())));
        vst1q_u8(out.as_mut_ptr(), vminq_u8(x, vsubq_u8(x, qv)));
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    // SAFETY: SSE2 is in the target, and the loads and the store are of the 16 bytes of each array.
    unsafe {
        use core::arch::x86_64::{
            _mm_add_epi8, _mm_loadu_si128, _mm_min_epu8, _mm_set1_epi8, _mm_storeu_si128,
            _mm_sub_epi8,
        };
        let qv = _mm_set1_epi8(q as i8);
        let x = _mm_add_epi8(
            _mm_loadu_si128(a.as_ptr().cast()),
            _mm_sub_epi8(qv, _mm_loadu_si128(b.as_ptr().cast())),
        );
        _mm_storeu_si128(
            out.as_mut_ptr().cast(),
            _mm_min_epu8(x, _mm_sub_epi8(x, qv)),
        );
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )))]
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        *o = below_q8(x + (q - y), q);
    }
}

/// `d mod q` for `d < 2q`, the last step of the portable code of [`sub_mod16`] and
/// [`add_mod16`]: `min(d, d − q)` on 32-bit x86, whose `CMOV` is on Intel's list, and on the other
/// targets d − q with q added back under a mask unknown to the compiler
/// ([`crate::barrier::opaque_u32_other`]), where Thumb-1 and RISC-V without Zicond made the `min`
/// a branch and Thumb-2 an `IT` block on the comparison of these sums of secrets (P2 − W′ and
/// Zᵀ + Z of key generation).
#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(target_arch = "x86_64", target_feature = "sse2")
)))]
#[inline(always)]
fn below_q8(d: u8, q: u8) -> u8 {
    #[cfg(target_arch = "x86")]
    {
        d.min(d.wrapping_sub(q))
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let e = u32::from(d).wrapping_sub(u32::from(q));
        // all ones where d < q (e wrapped), zero otherwise
        let keep = crate::barrier::opaque_u32_other(0u32.wrapping_sub(e >> 31));
        e.wrapping_add(u32::from(q) & keep) as u8
    }
}

/// `out = a + b mod q` elementwise for 16 bytes below q: the sum (below 2q − 1 < 256) less q where
/// that does not wrap, by the instructions of [`sub_mod16`].
#[inline(always)]
fn add_mod16(q: u8, a: &[u8; 16], b: &[u8; 16], out: &mut [u8; 16]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    // SAFETY: NEON is in the target, and the loads and the store are of the 16 bytes of each array.
    unsafe {
        use core::arch::aarch64::{vaddq_u8, vdupq_n_u8, vld1q_u8, vminq_u8, vst1q_u8, vsubq_u8};
        let qv = vdupq_n_u8(q);
        let x = vaddq_u8(vld1q_u8(a.as_ptr()), vld1q_u8(b.as_ptr()));
        vst1q_u8(out.as_mut_ptr(), vminq_u8(x, vsubq_u8(x, qv)));
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    // SAFETY: SSE2 is in the target, and the loads and the store are of the 16 bytes of each array.
    unsafe {
        use core::arch::x86_64::{
            _mm_add_epi8, _mm_loadu_si128, _mm_min_epu8, _mm_set1_epi8, _mm_storeu_si128,
            _mm_sub_epi8,
        };
        let qv = _mm_set1_epi8(q as i8);
        let x = _mm_add_epi8(
            _mm_loadu_si128(a.as_ptr().cast()),
            _mm_loadu_si128(b.as_ptr().cast()),
        );
        _mm_storeu_si128(
            out.as_mut_ptr().cast(),
            _mm_min_epu8(x, _mm_sub_epi8(x, qv)),
        );
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )))]
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        *o = below_q8(x + y, q);
    }
}

/// The diagonal of P1's upper triangle halved modulo q in each of its `ell` coefficient planes
/// (`stride` apart, the triangle row by row from the diagonal on, [`layout::row_start`]): of the
/// lower triangle of P1 with its diagonal halved, L', `P1 = L' + L'ᵀ`. Public values (P1): `x/2`
/// is `(x + q)/2` for odd x, q being odd.
fn halve_diagonals(q: u8, planes: &mut [u8], ell: usize, stride: usize, v: usize) {
    for t in 0..ell {
        for i in 0..v {
            let x = &mut planes[t * stride + layout::row_start(v, i)];
            *x = (*x + (*x & 1) * q) / 2;
        }
    }
}

/// The upper triangles of `P_i,3 = −S'ᵀ·P_i,1·S' + P_i,2ᵀ·S' + S'ᵀ·P_i,2` for every equation, as
/// the coefficients that the public key packs (m·ℓ·M(M + 1)/2), by the transform. P1 being
/// symmetric, `P1 = L' + L'ᵀ` for L' its lower triangle with its diagonal halved (q is odd), so
/// `S'ᵀ·P1·S' = Y + Yᵀ` with `Y = S'ᵀ·L'ᵀ·S'`, and `P3 = Z + Zᵀ` with `Z = S'ᵀ·(P2 − W')` and
/// `W' = L'ᵀ·S'`, entry by entry in the ring (commutative, its blocks symmetric). Per equation:
///
/// * L' in each plane: on AVX2 laid out for the products by a lower triangular matrix, its
///   diagonal halved by the layout (`vnni::lower_vnni3` from the coefficients for ℓ = 3, then
///   evaluated, else `vnni::lower_vnni` from each evaluated plane of the triangle), elsewhere the
///   rows of L'ᵀ ([`layout::upper_rows`]), the diagonal halved before the evaluation.
/// * `W'ᵀ = S'ᵀ·L'` in each plane, column j from row j on (half the multiply-adds of `S'ᵀ·P1`,
///   but for the tiles across the diagonal), reduced modulo f and evaluated again.
/// * `Gᵀ = P2ᵀ − W'ᵀ` and `Zᵀ = Gᵀ·S'` in each plane: on AVX2 by `vnni::gemm` against S' laid
///   out once for all the equations (`vnni::columns_vnni`), as the package's products by S'
///   (`sdvnni`), elsewhere by the dot products of the rows of Gᵀ and of S'ᵀ.
/// * the upper triangle of `Zᵀ + Z` in each plane (Z by 16 × 16 transposes), interpolated.
pub(crate) fn public_p3(params: &Params, seed_pk: &[u8; SEED_PK_BYTES], s: &[u8]) -> Vec<u8> {
    public_p3_with(params, seed_pk, s, Simd::detect())
}

/// [`public_p3`] with the backend `simd` for the products, for the tests of each backend. Never
/// inlined, as [`expanded_matrices`]: the instruction audit (`tools/doit`) requires both among the
/// functions it reads, in every build.
#[inline(never)]
fn public_p3_with(params: &Params, seed_pk: &[u8; SEED_PK_BYTES], s: &[u8], simd: Simd) -> Vec<u8> {
    let field = Field::new(params);
    let emi = Emi::new(params);
    let (ell, v, m, ll) = (params.ell(), params.big_v(), params.big_m(), emi.planes());
    let q = field.q() as u8;
    let vp = padded(v);
    let pairs = m * (m + 1) / 2;
    let pp = padded(pairs);
    let tri = v * (v + 1) / 2;
    let tp = tri.div_ceil(32) * 32;
    let groups = emi.eval_groups();
    let mut out = Vec::with_capacity(params.m() * params.p3_eq_coeffs());
    // S'ᵀ: M rows of V elements, evaluated once (LL planes of M × vp)
    let mut coeffs = wipe::SecretVec::from_vec(vec![0u8; ell * m * vp]);
    with_ell!(ell, transposed_planes(s, v, m, vp, &mut coeffs));
    let mut sdt = wipe::SecretVec::from_vec(vec![0u8; ll * m * vp]);
    emi.evaluate(&groups, &coeffs, m * vp, &mut sdt, m * vp, m * vp);
    drop(coeffs);

    let mut expander = Expander::new(params, seed_pk, field.simd());
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let avx2 = if let Simd::Avx2(token) = simd {
        Some(token)
    } else {
        None
    };
    // AVX2: the rows of S'ᵀ and the layouts to V rounded up to 4 (k4/4 groups of four rows), the
    // columns of W'ᵀ to V rounded up to 8, those of Zᵀ to zc (below), and S' laid out once per
    // plane (k4/4 groups of zc columns, zero past M and in rows from V on, as S'ᵀ is past V)
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let (k4, n1) = (v.next_multiple_of(4), v.next_multiple_of(8));
    // Zᵀ's columns to M rounded up to 16 where the AVX-512 kernel takes VNNI (the default build on
    // a processor with it), whose tiles of 16 and 32 columns take `VPDPBUSD` where the AVX2 tile of
    // the last eight does not, else to 8
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let zc = if avx2
        .and_then(|t| t.avx512())
        .is_some_and(|t| t.vnni_on_secrets())
    {
        m.next_multiple_of(16)
    } else {
        m.next_multiple_of(8)
    };
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let sv = {
        let splane = if avx2.is_some() { k4 * zc } else { 0 };
        let mut sv = wipe::SecretVec::from_vec(vec![0u8; ll * splane]);
        if avx2.is_some() {
            for p in 0..ll {
                crate::vnni::columns_vnni(
                    &sdt[p * m * vp..][..m * vp],
                    vp,
                    m,
                    k4,
                    zc,
                    &mut sv[p * splane..][..splane],
                );
            }
        }
        sv
    };
    // AVX2 and ℓ = 3: L' laid out from the coefficients of P1 and the layout evaluated, as the
    // package lays out P1 (three layouts rather than five, the evaluation by byte additions). The
    // layout's columns go to V rounded up to 8, and the blocks above the diagonal and the columns
    // from V on stay zero (never written), as their evaluations do.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let lay3 = avx2.is_some() && ell == 3;
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let lay3 = false;
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let lplane = if lay3 { k4 * n1 } else { 0 };
    // P1's triangle as expanded, padded with zeros (the layout reads up to 16 bytes past it), its
    // three planes laid out, and evaluated
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let (mut p1a, mut p1v, mut p1ve) = (
        vec![0u8; if lay3 { 3 * tri + 32 } else { 0 }],
        vec![0u8; if lay3 { ell * lplane } else { 0 }],
        vec![0u8; if lay3 { ll * lplane } else { 0 }],
    );
    // Otherwise the coefficient planes of the triangle, its diagonal halved (on AVX2 by the
    // layout), evaluated, 16 bytes past the last plane (the layout of a plane reads four bytes past
    // its triangle), and per plane on AVX2 the layout of L' (k4 rows, vp columns), elsewhere the
    // rows of L'ᵀ
    let mut p1c = vec![0u8; if lay3 { 0 } else { ell * tp + 16 }];
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let halved_by_layout = avx2.is_some();
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let halved_by_layout = false;
    let mut p1e = vec![0u8; if lay3 { 0 } else { ll * tp + 16 }];
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let lowplane = if avx2.is_some() { k4 * vp } else { v * vp };
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let lowplane = v * vp;
    let mut p1low = vec![0u8; if lay3 { 0 } else { lowplane }];
    let mut p2c = vec![0u8; ell * m * vp];
    let mut p2e = vec![0u8; ll * m * vp];
    // W'ᵀ and its reevaluation, Gᵀ of a plane (zero past V), Zᵀ of a plane and its transpose Z
    // (rows of zs bytes, zero past M), their sum
    let mut w = wipe::SecretVec::from_vec(vec![0u8; ll * m * vp]);
    let mut wre = wipe::SecretVec::from_vec(vec![0u8; ll * m * vp]);
    let mut gt = wipe::SecretVec::from_vec(vec![0u8; m * vp]);
    let zs = padded(m);
    let mut zt = wipe::SecretVec::from_vec(vec![0u8; m * zs]);
    let mut z = wipe::SecretVec::from_vec(vec![0u8; m * zs]);
    let mut sum = wipe::SecretVec::from_vec(vec![0u8; m * zs]);
    let mut p3e = wipe::SecretVec::from_vec(vec![0u8; ll * pp]);
    let mut p3c = wipe::SecretVec::from_vec(vec![0u8; ell * pp]);
    for eq in 0..params.m() {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if lay3 && let Some(token) = avx2 {
            // the coefficients of P1 and the bytes after them in the buffer of the expansion: in
            // place where those cover the 19 bytes the layout reads past the triangle (bytes of no
            // meaning, in rows from V on), else from the padded copy
            let p1_buffer = expander.p1_buffer(eq);
            let source = if p1_buffer.len() >= 3 * tri + 19 {
                p1_buffer
            } else {
                p1a[..3 * tri].copy_from_slice(&p1_buffer[..3 * tri]);
                &p1a[..]
            };
            // SAFETY: the token proves AVX2
            unsafe {
                crate::vnni::lower_vnni3(token, source, v, k4, n1, &mut p1v, lplane, q);
            }
            emi.evaluate(&groups, &p1v, lplane, &mut p1ve, lplane, lplane);
        }
        if !lay3 {
            let p1 = expander.p1_coeffs(eq);
            layout::deinterleave(ell, p1, tri, &mut p1c, tp);
            // the diagonal halved here, or on AVX2 in the layout of each evaluated plane
            // (`lower_vnni`), the evaluation being linear
            if !halved_by_layout {
                halve_diagonals(q, &mut p1c, ell, tp, v);
            }
            emi.evaluate(&groups, &p1c, tp, &mut p1e, tp, tp);
        }
        let p2 = expander.p2_coeffs(eq);
        layout::transposed_planes(ell, p2, v, m, vp, &mut p2c);
        emi.evaluate(&groups, &p2c, m * vp, &mut p2e, m * vp, m * vp);
        // W'ᵀ = S'ᵀ·L' in each plane
        for p in 0..ll {
            let sp = &sdt[p * m * vp..][..m * vp];
            let wp = &mut w[p * m * vp..][..m * vp];
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if let Some(token) = avx2 {
                let folds = Folds::new(&field, k4);
                // the layout of plane p: evaluated already (ℓ = 3), or made here from the plane's
                // evaluated triangle, which has 16 bytes after it (`p1e`)
                let (layout, cols) = if lay3 {
                    (&p1ve[p * lplane..][..lplane], n1)
                } else {
                    // SAFETY: the token proves AVX2
                    unsafe {
                        crate::vnni::lower_vnni(token, &p1e[p * tp..], v, k4, vp, &mut p1low, q)
                    };
                    (&p1low[..], vp)
                };
                // SAFETY: the token proves AVX2 (and AVX-512 F, BW and VL where its own token is
                // given). The rows of S'ᵀ and of W'ᵀ are vp ≥ n1 ≥ k4 bytes, the layout k4/4
                // groups of `cols` ≥ n1 columns, zero above the diagonal. The columns of W'ᵀ from
                // V on are of no meaning: they meet the zeros of S' past V below.
                unsafe {
                    gemm_with(
                        token,
                        folds,
                        sp.as_ptr(),
                        vp,
                        m,
                        layout.as_ptr(),
                        k4 / 4,
                        cols,
                        n1,
                        wp.as_mut_ptr(),
                        vp,
                        true,
                    );
                }
                continue;
            }
            layout::upper_rows(&p1e[p * tp..][..tri], v, vp, &mut p1low);
            products(
                simd,
                &field,
                sp,
                m,
                &p1low,
                v,
                vp,
                wp,
                vp,
                Entries::FromDiagonal,
            );
        }
        emi.reevaluate(&w, m * vp, &mut wre, m * vp, m * vp);
        for p in 0..ll {
            let at = p * m * vp;
            // Gᵀ = P2ᵀ − W'ᵀ, V elements a row (zero past them, as S' is)
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if let Some(token) = avx2 {
                // SAFETY: the token proves AVX2
                unsafe {
                    avx2::difference_rows(
                        token,
                        q,
                        v,
                        m,
                        vp,
                        &p2e[at..][..m * vp],
                        &wre[at..][..m * vp],
                        &mut gt,
                    );
                }
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let rows_by_sse2 = avx2.is_none();
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let rows_by_sse2 = true;
            if rows_by_sse2 {
                for i in 0..m {
                    sub_mod_row(
                        q,
                        &p2e[at + i * vp..][..v],
                        &wre[at + i * vp..][..v],
                        &mut gt[i * vp..][..v],
                    );
                }
            }
            // Zᵀ = Gᵀ·S', row i of Zᵀ the products of row i of Gᵀ with the columns of S'
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if let Some(token) = avx2 {
                let splane = k4 * zc;
                // SAFETY: the token proves AVX2 (and AVX-512 where its own token is given). The rows
                // of Gᵀ are vp ≥ k4 bytes (zero from V on, as S' is), S' is laid out in k4/4
                // groups of zc ≥ M columns, and the rows of Zᵀ are zs ≥ zc bytes.
                unsafe {
                    gemm_with(
                        token,
                        Folds::new(&field, k4),
                        gt.as_ptr(),
                        vp,
                        m,
                        sv[p * splane..][..splane].as_ptr(),
                        k4 / 4,
                        zc,
                        zc,
                        zt.as_mut_ptr(),
                        zs,
                        false,
                    );
                }
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let by_dots = avx2.is_none();
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            let by_dots = true;
            if by_dots {
                products(
                    simd,
                    &field,
                    &gt,
                    m,
                    &sdt[at..][..m * vp],
                    m,
                    vp,
                    &mut zt,
                    zs,
                    Entries::All,
                );
            }
            // Z, and the upper triangle of Zᵀ + Z into the plane's evaluations of P3
            layout::transpose_square(&zt, m, zs, &mut z);
            for i in 0..m {
                for c in (0..zs).step_by(16) {
                    let x = zt[i * zs + c..][..16]
                        .first_chunk::<16>()
                        .expect("16 bytes");
                    let y = z[i * zs + c..][..16].first_chunk::<16>().expect("16 bytes");
                    let o = sum[i * zs + c..][..16]
                        .first_chunk_mut::<16>()
                        .expect("16 bytes");
                    add_mod16(q, x, y, o);
                }
            }
            let mut u = p * pp;
            for i in 0..m {
                p3e[u..u + m - i].copy_from_slice(&sum[i * zs + i..i * zs + m]);
                u += m - i;
            }
        }
        emi.interpolate(&p3e, pp, &mut p3c, pp, pp);
        let start = out.len();
        out.resize(start + params.p3_eq_coeffs(), 0);
        interleave_planes(ell, &p3c, pp, pairs, &mut out[start..]);
    }
    out
}

/// [`crate::vnni::gemm`] with the backend of `token`: its AVX-512 kernels where the token holds
/// the proof of AVX-512 F, BW and VL (with VNNI where it allows VNNI on secrets).
///
/// # Safety
/// Those of [`crate::vnni::gemm`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(clippy::too_many_arguments)]
unsafe fn gemm_with(
    token: crate::simd::Avx2Token,
    folds: Folds,
    a: *const u8,
    a_stride: usize,
    rows: usize,
    b: *const u8,
    groups: usize,
    cols: usize,
    n: usize,
    out: *mut u8,
    out_stride: usize,
    lower: bool,
) {
    // SAFETY: the caller's, and the tokens prove the features
    unsafe {
        if let Some(avx512) = token.avx512() {
            crate::vnni::avx512::gemm(
                avx512, folds, a, a_stride, rows, b, groups, cols, n, out, out_stride, lower,
            );
        } else {
            crate::vnni::gemm(
                folds, a, a_stride, rows, b, groups, cols, n, out, out_stride, lower,
            );
        }
    }
}

/// The matrices of the expanded secret key (Appendix C) besides S': P1 of every equation (the
/// coefficients of its upper triangle as the seed expands them, n1 each), and
/// `F2 = −P1·S' + P2` (V × M, n2 coefficients each, column by column: its transpose row by
/// row). P1 being symmetric, P1·S' is the transpose of `A = S'ᵀ·P1`, computed whole in each plane
/// (by `vnni::gemm` against P1's symmetric layout on AVX2, by the dot products of the
/// rows of S'ᵀ and of P1 elsewhere) and interpolated.
#[inline(never)]
pub(crate) fn expanded_matrices(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    s: &[u8],
) -> (Vec<u8>, wipe::SecretVec<u8>) {
    let field = Field::new(params);
    let emi = Emi::new(params);
    let (ell, v, m, ll) = (params.ell(), params.big_v(), params.big_m(), emi.planes());
    let vp = padded(v);
    let tri = v * (v + 1) / 2;
    let tp = tri.div_ceil(32) * 32;
    let groups = emi.eval_groups();
    let n2 = params.n2();
    let mut p1_out = Vec::with_capacity(params.m() * params.n1());
    let mut f2 = wipe::SecretVec::from_vec(vec![0u8; params.m() * n2]);
    // S'ᵀ: M rows of V elements, evaluated once (LL planes of M × vp)
    let mut coeffs = wipe::SecretVec::from_vec(vec![0u8; ell * m * vp]);
    with_ell!(ell, transposed_planes(s, v, m, vp, &mut coeffs));
    let mut sdt = wipe::SecretVec::from_vec(vec![0u8; ll * m * vp]);
    emi.evaluate(&groups, &coeffs, m * vp, &mut sdt, m * vp, m * vp);
    drop(coeffs);

    let mut expander = Expander::new(params, seed_pk, field.simd());
    let k4 = v.next_multiple_of(4);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let avx2 = matches!(field.simd(), Simd::Avx2(_));
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let avx2 = false;
    // AVX2 and ℓ = 3: the ℓ coefficient planes of P1 laid out first and the layout evaluated, as
    // the package does, three layouts rather than five and the evaluation by byte additions
    // ([`avx2::evaluate3`]). The layout's columns go to V rounded up to 8, those the products read,
    // and from V on they stay zero (never written), so their evaluations are zero too.
    let lay3 = avx2 && ell == 3;
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let (cols1, lplane) = (v.next_multiple_of(8), k4 * v.next_multiple_of(8));
    // P1's triangle as expanded, padded with zeros ([`crate::vnni::symmetric_vnni3`] reads up to
    // 16 bytes past it), its three planes laid out, and evaluated
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let (mut p1a, mut p1v, mut p1ve) = (
        vec![0u8; if lay3 { 3 * tri + 32 } else { 0 }],
        vec![0u8; if lay3 { ell * lplane } else { 0 }],
        vec![0u8; if lay3 { ll * lplane } else { 0 }],
    );
    // 16 bytes past the last plane: the VNNI layout of a plane reads four bytes past its triangle
    let mut p1c = vec![0u8; if lay3 { 0 } else { ell * tp + 16 }];
    let mut p1e = vec![0u8; if lay3 { 0 } else { ll * tp + 16 }];
    // Otherwise on AVX2 a plane of P1 in the VNNI layout (rows to V rounded up to 4, columns to
    // vp), which the products take straight from its evaluated triangle. Elsewhere: the plane's
    // symmetric matrix
    let mut p1sym = vec![
        0u8;
        match (avx2, lay3) {
            (_, true) => 0,
            (true, false) => k4 * vp,
            (false, false) => v * vp,
        }
    ];
    let mut a = wipe::SecretVec::from_vec(vec![0u8; ll * m * vp]);
    // the coefficient planes of A
    let mut ac = wipe::SecretVec::from_vec(vec![0u8; ell * m * vp]);
    for eq in 0..params.m() {
        // the coefficients of P1 and the bytes after them in the buffer of the expansion
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let p1_buffer = expander.p1_buffer(eq);
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let p1_buffer = expander.p1_coeffs(eq);
        let p1 = &p1_buffer[..params.n1()];
        p1_out.extend_from_slice(p1);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if lay3 && let Simd::Avx2(token) = field.simd() {
            // in place where the bytes after the triangle cover the 19 its layout reads past it
            // (bytes of no meaning, in rows or columns from V on), else from the padded copy
            let source = if p1_buffer.len() >= 3 * tri + 19 {
                p1_buffer
            } else {
                p1a[..3 * tri].copy_from_slice(p1);
                &p1a[..]
            };
            // SAFETY: the token proves AVX2
            unsafe {
                crate::vnni::symmetric_vnni3(token, source, v, k4, cols1, &mut p1v, lplane);
            }
            emi.evaluate(&groups, &p1v, lplane, &mut p1ve, lplane, lplane);
        }
        if !lay3 {
            layout::deinterleave(ell, p1, tri, &mut p1c, tp);
            emi.evaluate(&groups, &p1c, tp, &mut p1e, tp, tp);
        }
        for p in 0..ll {
            let sp = &sdt[p * m * vp..][..m * vp];
            let ap = &mut a[p * m * vp..][..m * vp];
            match field.simd() {
                // A = S'ᵀ·P1 by rows of S'ᵀ against P1 in the VNNI layout, its rows and columns
                // from V on of no meaning, met by the zeros of S'ᵀ there (and the columns of A
                // from V on are not read)
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Simd::Avx2(token) => {
                    let folds = Folds::new(&field, k4);
                    // the layout of plane p: evaluated already (ℓ = 3), or made here from the
                    // plane's evaluated triangle, which has 16 bytes after it (`p1e`)
                    let (layout, cols) = if lay3 {
                        (&p1ve[p * lplane..][..lplane], cols1)
                    } else {
                        // SAFETY: the token proves AVX2
                        unsafe {
                            crate::vnni::symmetric_vnni(
                                token,
                                &p1e[p * tp..],
                                v,
                                k4,
                                vp,
                                &mut p1sym,
                            );
                        }
                        (&p1sym[..], vp)
                    };
                    // SAFETY: the token proves AVX2 (and AVX-512 F, BW and VL where its own token
                    // is given). The rows of S'ᵀ and of A are vp ≥ k4 bytes, and the layout k4/4
                    // groups of `cols` columns, at least V rounded up to 8.
                    unsafe {
                        gemm_with(
                            token,
                            folds,
                            sp.as_ptr(),
                            vp,
                            m,
                            layout.as_ptr(),
                            k4 / 4,
                            cols,
                            v.next_multiple_of(8),
                            ap.as_mut_ptr(),
                            vp,
                            false,
                        );
                    }
                }
                // P1 is symmetric: its rows are its columns
                _ => {
                    layout::symmetrize(&p1e[p * tp..][..tri], v, vp, &mut p1sym);
                    products(
                        field.simd(),
                        &field,
                        sp,
                        m,
                        &p1sym,
                        v,
                        vp,
                        ap,
                        vp,
                        Entries::All,
                    );
                }
            }
        }
        // F2[e][k] = P2[e][k] − A[k][e], coefficient by coefficient, stored column by column (the
        // rows of F2ᵀ, which signing multiplies)
        emi.interpolate(&a, m * vp, &mut ac, m * vp, m * vp);
        let p2 = expander.p2_coeffs(eq);
        let f2t = &mut f2[eq * n2..][..n2];
        for k in 0..m {
            for e in 0..v {
                for t in 0..ell {
                    let p2_ek = u32::from(p2[(e * m + k) * ell + t]);
                    let a_ke = u32::from(ac[(t * m + k) * vp + e]);
                    f2t[(k * v + e) * ell + t] = field.reduce16_opaque(p2_ek + field.q() - a_ke);
                }
            }
        }
    }
    (p1_out, f2)
}

/// `out = a − b mod q` ([`sub_mod16`]) for rows of at least 16 elements: 16 at a time, the last 16
/// ending at the end, computed twice where they overlap (from the same inputs).
fn sub_mod_row(q: u8, a: &[u8], b: &[u8], out: &mut [u8]) {
    let n = out.len();
    assert!(n >= 16 && a.len() == n && b.len() == n);
    let mut k = 0;
    loop {
        let at = k.min(n - 16);
        let x = a[at..at + 16].first_chunk::<16>().expect("16 bytes");
        let y = b[at..at + 16].first_chunk::<16>().expect("16 bytes");
        let o = out[at..at + 16].first_chunk_mut::<16>().expect("16 bytes");
        sub_mod16(q, x, y, o);
        if at + 16 >= n {
            break;
        }
        k += 16;
    }
}

/// `out[u·ℓ + t] = planes[t·stride + u]` for the `count` elements u of the ℓ planes: the
/// coefficients of P3 (public) in the order of the public key, for ℓ = 3 from the three planes
/// side by side, with no index to check. A function of its own (never inlined), public values only,
/// so that the instruction audit (`tools/doit`) can tell it from the code on secrets around it.
#[inline(never)]
fn interleave_planes(ell: usize, planes: &[u8], stride: usize, count: usize, out: &mut [u8]) {
    assert!(out.len() == count * ell && planes.len() >= (ell - 1) * stride + count);
    if ell == 3 {
        let c0 = &planes[..count];
        let c1 = &planes[stride..][..count];
        let c2 = &planes[2 * stride..][..count];
        let (triples, _) = out.as_chunks_mut::<3>();
        for (((o, &x), &y), &z) in triples.iter_mut().zip(c0).zip(c1).zip(c2) {
            *o = [x, y, z];
        }
        return;
    }
    for (u, o) in out.chunks_exact_mut(ell).enumerate() {
        for (t, x) in o.iter_mut().enumerate() {
            *x = planes[t * stride + u];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Params;

    /// A generator for the tests.
    fn stream(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed | 1;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    /// One instance of each (q, ℓ).
    fn families() -> [Params; 5] {
        [
            Params::QRUOV1_Q127_L3_AES,
            Params::QRUOV1_Q31_L3_AES,
            Params::QRUOV1_Q127_L10_AES,
            Params::QRUOV1_Q31_L10_AES,
            Params::QRUOV1_Q7_L10_AES,
        ]
    }

    /// The rows of the evaluation group into the pairs ±x of q = 31 and 127 (eight for ℓ = 10, one
    /// for ℓ = 3) and singles, in the order of the planes, and none pair for q = 7.
    #[test]
    fn evaluation_rows_pair_up() {
        for params in families() {
            let emi = Emi::new(&params);
            let groups = emi.eval_groups();
            let pairs = groups
                .iter()
                .filter(|g| matches!(g, EvalGroup::Pair(_)))
                .count();
            let expected = match (params.q(), params.ell()) {
                (7, _) => 0,
                (_, 3) => 1,
                _ => 8,
            };
            assert_eq!(pairs, expected, "{}", params.name());
            let mut next = 0;
            for g in groups {
                match g {
                    EvalGroup::Single(p) => {
                        assert_eq!(p, next);
                        next += 1;
                    }
                    EvalGroup::Pair(p) => {
                        assert_eq!(p, next);
                        next += 2;
                    }
                }
            }
            assert_eq!(next, emi.planes(), "{}", params.name());
        }
    }

    /// A pair of planes evaluated at once equals the two rows of `combine`, reduced, for random and
    /// for the largest elements.
    #[test]
    fn pairs_agree_with_their_rows() {
        let mut next = stream(0x7061_6972);
        for params in families() {
            let emi = Emi::new(&params);
            let (q, ell) = (params.q(), params.ell());
            let n = 96;
            for group in emi.eval_groups() {
                let EvalGroup::Pair(p) = group else { continue };
                for extreme in [false, true] {
                    let input: Vec<u8> = (0..ell * n)
                        .map(|_| {
                            if extreme {
                                (q - 1) as u8
                            } else {
                                (next() % u64::from(q)) as u8
                            }
                        })
                        .collect();
                    let rows = &emi.eval[p * ell..(p + 2) * ell];
                    let mut expected = vec![0u8; 2 * n];
                    emi.combine(rows, 2, ell, &input, n, &mut expected, n, n, true);
                    let (mut plus, mut minus) = (vec![0u8; n], vec![0u8; n]);
                    emi.combine_pair(&rows[..ell], &input, n, &mut plus, &mut minus);
                    assert_eq!(plus, expected[..n], "{} plane {p}", params.name());
                    assert_eq!(minus, expected[n..], "{} plane {}", params.name(), p + 1);
                }
            }
        }
    }

    /// The tables multiply: for sums of products of random elements, the interpolation of the
    /// sums of the products of their planes is the product in the ring, through `combine` as key
    /// generation uses it, and `reeval` is `eval` after `interp`.
    #[test]
    fn tables_multiply_in_the_ring() {
        let mut next = stream(0x656d_6931);
        for params in families() {
            let field = Field::new(&params);
            let emi = Emi::new(&params);
            let (q, ell, ll) = (params.q(), params.ell(), emi.planes());
            for terms in [1usize, 2, 7] {
                // 16 sums of `terms` products each, one sum per element of the planes
                let n = 16;
                let rand = |next: &mut dyn FnMut() -> u64| (next() % u64::from(q)) as u8;
                let a: Vec<u8> = (0..terms * n * ell).map(|_| rand(&mut next)).collect();
                let b: Vec<u8> = (0..terms * n * ell).map(|_| rand(&mut next)).collect();
                let mut sums = vec![0u32; ll * n];
                for k in 0..terms {
                    // planes of the coefficients of term k, then evaluated
                    let mut ca = vec![0u8; ell * n];
                    let mut cb = vec![0u8; ell * n];
                    for e in 0..n {
                        for t in 0..ell {
                            ca[t * n + e] = a[(k * n + e) * ell + t];
                            cb[t * n + e] = b[(k * n + e) * ell + t];
                        }
                    }
                    let mut ea = vec![0u8; ll * n];
                    let mut eb = vec![0u8; ll * n];
                    emi.combine(emi.eval, ll, ell, &ca, n, &mut ea, n, n, true);
                    emi.combine(emi.eval, ll, ell, &cb, n, &mut eb, n, n, false);
                    for (s, (&x, &y)) in sums.iter_mut().zip(ea.iter().zip(&eb)) {
                        *s += u32::from(x) * u32::from(y);
                    }
                }
                let planes: Vec<u8> = sums.iter().map(|&s| field.reduce(s)).collect();
                let mut got = vec![0u8; ell * n];
                emi.combine(emi.interp, ell, ll, &planes, n, &mut got, n, n, true);
                let mut again = vec![0u8; ll * n];
                emi.combine(emi.reeval, ll, ll, &planes, n, &mut again, n, n, true);
                let mut evaluated = vec![0u8; ll * n];
                emi.combine(emi.eval, ll, ell, &got, n, &mut evaluated, n, n, true);
                assert_eq!(again, evaluated, "{}", params.name());
                for e in 0..n {
                    let mut want = vec![0u8; ell];
                    for k in 0..terms {
                        let mut prod = vec![0u8; ell];
                        let x = &a[(k * n + e) * ell..][..ell];
                        let y = &b[(k * n + e) * ell..][..ell];
                        field.mul_poly(x, y, &mut prod);
                        for (w, p) in want.iter_mut().zip(&prod) {
                            *w = field.reduce16(u32::from(*w) + u32::from(*p));
                        }
                    }
                    let mine: Vec<u8> = (0..ell).map(|t| got[t * n + e]).collect();
                    assert_eq!(mine, want, "{} terms {terms} element {e}", params.name());
                }
            }
        }
    }

    /// [`below_q8`], the last step of the portable code of [`sub_mod16`] and [`add_mod16`], is the
    /// remainder of every sum below 2q.
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )))]
    #[test]
    fn below_q8_is_the_remainder() {
        for q in [7u8, 31, 127] {
            for d in 0..2 * q {
                assert_eq!(below_q8(d, q), d % q, "{d} mod {q}");
            }
        }
    }

    /// The SIMD kernels of `combine` and `combine_pair` check the bounds of their planes
    /// themselves, not only through their callers' assertions: an input one byte short, a length
    /// that is not a multiple of 16, a second output of another length or an output one byte
    /// short of its last row panics, and the planes that just fit run.
    #[cfg(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(
            target_arch = "x86",
            target_feature = "sse2",
            not(quadric_qruov_backend = "portable")
        )
    ))]
    #[test]
    fn simd_kernels_check_their_bounds() {
        use std::boxed::Box;
        use std::panic::{AssertUnwindSafe, catch_unwind};
        type Row<'a> = Box<dyn Fn(&[u8], &mut [u8]) + 'a>;
        type Pair<'a> = Box<dyn Fn(&[u8], &mut [u8], &mut [u8]) + 'a>;
        let params = Params::QRUOV1_Q127_L3_AES;
        let emi = Emi::new(&params);
        let (ell, stride, n) = (params.ell(), 48, 32);
        let w = &emi.eval[..ell];
        let fits = (ell - 1) * stride + n;
        let input = vec![1u8; fits];
        let mut rows: Vec<(&str, Row)> = Vec::new();
        let mut pairs: Vec<(&str, Pair)> = Vec::new();
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            rows.push((
                "neon",
                Box::new(|i: &[u8], o: &mut [u8]| {
                    let n = o.len();
                    neon::combine(&emi, w, ell, 4, i, stride, o, 0, n, true);
                }),
            ));
            pairs.push((
                "neon",
                Box::new(|i: &[u8], p: &mut [u8], m: &mut [u8]| {
                    neon::combine_pair(&emi, w, 4, i, stride, p, m);
                }),
            ));
            // two rows into planes `stride` apart: the second must fit in `out` too
            let w2 = &emi.eval[..2 * ell];
            let mut out = vec![0u8; stride + n];
            neon::combine(&emi, w2, ell, 4, &input, stride, &mut out, stride, n, true);
            let short = catch_unwind(AssertUnwindSafe(|| {
                let o = &mut out[..stride + n - 1];
                neon::combine(&emi, w2, ell, 4, &input, stride, o, stride, n, true);
            }));
            assert!(
                short.is_err(),
                "neon: an output one byte short of its last row"
            );
        }
        #[cfg(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2",
            not(quadric_qruov_backend = "portable")
        ))]
        {
            rows.push((
                "sse2",
                Box::new(|i: &[u8], o: &mut [u8]| sse2::combine(&emi, w, 4, i, stride, o, true)),
            ));
            pairs.push((
                "sse2",
                Box::new(|i: &[u8], p: &mut [u8], m: &mut [u8]| {
                    sse2::combine_pair(&emi, w, 4, i, stride, p, m);
                }),
            ));
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = Simd::detect() {
            rows.push((
                "avx2",
                Box::new(move |i: &[u8], o: &mut [u8]| {
                    // SAFETY: the token proves AVX2.
                    unsafe { avx2::combine(token, &emi, w, 4, i, stride, o, true) }
                }),
            ));
            pairs.push((
                "avx2",
                Box::new(move |i: &[u8], p: &mut [u8], m: &mut [u8]| {
                    // SAFETY: the token proves AVX2.
                    unsafe { avx2::combine_pair(token, &emi, w, 4, i, stride, p, m) }
                }),
            ));
        }
        for (name, f) in &rows {
            let mut out = vec![0u8; n];
            f(&input, &mut out);
            let short = catch_unwind(AssertUnwindSafe(|| f(&input[..fits - 1], &mut out)));
            assert!(short.is_err(), "{name}: an input one byte short");
            let mut out24 = vec![0u8; 24];
            let odd = catch_unwind(AssertUnwindSafe(|| f(&input, &mut out24)));
            assert!(odd.is_err(), "{name}: 24 elements");
        }
        for (name, f) in &pairs {
            let (mut plus, mut minus) = (vec![0u8; n], vec![0u8; n]);
            f(&input, &mut plus, &mut minus);
            let short = catch_unwind(AssertUnwindSafe(|| {
                f(&input[..fits - 1], &mut plus, &mut minus)
            }));
            assert!(short.is_err(), "{name}: an input one byte short");
            let mut half = vec![0u8; n - 16];
            let other = catch_unwind(AssertUnwindSafe(|| f(&input, &mut plus, &mut half)));
            assert!(other.is_err(), "{name}: a second output of another length");
            let (mut p24, mut m24) = (vec![0u8; 24], vec![0u8; 24]);
            let odd = catch_unwind(AssertUnwindSafe(|| f(&input, &mut p24, &mut m24)));
            assert!(odd.is_err(), "{name}: 24 elements");
        }
    }

    /// `combine` against the sums computed directly, for matrices of every size key generation
    /// uses and the largest inputs, full results below q and lazy ones below 256 and congruent.
    #[test]
    fn combine_reduces_the_sums() {
        let mut next = stream(0x636f_6d62);
        for params in families() {
            let emi = Emi::new(&params);
            let (q, ell, ll) = (params.q(), params.ell(), emi.planes());
            let n = 64;
            for (w, rows, cols) in [
                (emi.eval, ll, ell),
                (emi.interp, ell, ll),
                (emi.reeval, ll, ll),
            ] {
                for extreme in [false, true] {
                    let input: Vec<u8> = (0..cols * n)
                        .map(|_| {
                            if extreme {
                                (q - 1) as u8
                            } else {
                                (next() % u64::from(q)) as u8
                            }
                        })
                        .collect();
                    let mut full = vec![0u8; rows * n];
                    let mut lazy = vec![0u8; rows * n];
                    emi.combine(w, rows, cols, &input, n, &mut full, n, n, true);
                    emi.combine(w, rows, cols, &input, n, &mut lazy, n, n, false);
                    for r in 0..rows {
                        for e in 0..n {
                            let sum: u32 = (0..cols)
                                .map(|c| u32::from(w[r * cols + c]) * u32::from(input[c * n + e]))
                                .sum();
                            assert_eq!(u32::from(full[r * n + e]), sum % q, "{}", params.name());
                            assert_eq!(
                                u32::from(lazy[r * n + e]) % q,
                                sum % q,
                                "{}",
                                params.name()
                            );
                        }
                    }
                }
            }
        }
    }

    /// The evaluation of every (q, ℓ) against its matrix applied directly, for lengths of one
    /// step of 32, between steps, and those of the layouts of key generation, with random and with
    /// extreme coefficients: on AVX2 it checks the byte additions of ℓ = 3 ([`avx2::evaluate3`]),
    /// which assume the points 0, 1, −1, 2 and ∞ that the last assertions pin.
    #[test]
    fn evaluation_matches_the_matrix() {
        let mut next = stream(0x6576_616c);
        for params in families() {
            let emi = Emi::new(&params);
            let groups = emi.eval_groups();
            let (q, ell, ll) = (params.q(), params.ell(), emi.planes());
            // multiples of 16, as the portable and NEON paths take them
            for n in [32, 48, 80, 96, 1408, 2912] {
                for fill in 0..3 {
                    let input: Vec<u8> = (0..ell * n)
                        .map(|_| match fill {
                            0 => (next() % u64::from(q)) as u8,
                            1 => (q - 1) as u8,
                            _ => (next() % 2) as u8 * (q - 1) as u8,
                        })
                        .collect();
                    let mut out = vec![0u8; ll * n];
                    emi.evaluate(&groups, &input, n, &mut out, n, n);
                    for r in 0..ll {
                        for e in 0..n {
                            let sum: u32 = (0..ell)
                                .map(|c| {
                                    u32::from(emi.eval[r * ell + c]) * u32::from(input[c * n + e])
                                })
                                .sum();
                            assert_eq!(
                                u32::from(out[r * n + e]),
                                sum % q,
                                "{} n {n} row {r} element {e}",
                                params.name()
                            );
                        }
                    }
                }
            }
        }
        assert_eq!(
            Q127_L3.eval,
            [[1, 0, 0], [1, 1, 1], [1, 126, 1], [1, 2, 4], [0, 0, 1]]
        );
        assert_eq!(
            Q31_L3.eval,
            [[1, 0, 0], [1, 1, 1], [1, 30, 1], [1, 2, 4], [0, 0, 1]]
        );
    }

    /// The interpolation and the reevaluation of every (q, ℓ) against their matrices applied
    /// directly, for the lengths of key generation and around a step of 32, with random and with
    /// extreme values: on AVX2 they check [`avx2::interpolate3`], which takes rows 1 and 2 of the
    /// interpolation of ℓ = 3 as (y1 − y2)/2 + y4 and (y1 + y2)/2 − y0, as the last assertions pin.
    #[test]
    fn interpolation_matches_the_matrix() {
        let mut next = stream(0x696e_7470);
        for params in families() {
            let emi = Emi::new(&params);
            let (q, ell, ll) = (params.q(), params.ell(), emi.planes());
            for n in [32, 48, 80, 96, 176, 1152, 1408] {
                for fill in 0..3 {
                    let input: Vec<u8> = (0..ll * n)
                        .map(|_| match fill {
                            0 => (next() % u64::from(q)) as u8,
                            1 => (q - 1) as u8,
                            _ => (next() % 2) as u8 * (q - 1) as u8,
                        })
                        .collect();
                    let mut interpolated = vec![0u8; ell * n];
                    emi.interpolate(&input, n, &mut interpolated, n, n);
                    let mut reevaluated = vec![0u8; ll * n];
                    emi.reevaluate(&input, n, &mut reevaluated, n, n);
                    for (w, rows, got) in [
                        (emi.interp, ell, &interpolated),
                        (emi.reeval, ll, &reevaluated),
                    ] {
                        for r in 0..rows {
                            for e in 0..n {
                                let sum: u32 = (0..ll)
                                    .map(|c| u32::from(w[r * ll + c]) * u32::from(input[c * n + e]))
                                    .sum();
                                assert_eq!(
                                    u32::from(got[r * n + e]),
                                    sum % q,
                                    "{} n {n} rows {rows} row {r} element {e}",
                                    params.name()
                                );
                            }
                        }
                    }
                }
            }
        }
        for (t, q) in [(&Q127_L3, 127u8), (&Q31_L3, 31)] {
            let h = q.div_ceil(2);
            assert_eq!(t.interp[1], [0, h, q - h, 0, 1]);
            assert_eq!(t.interp[2], [q - 1, h, h, 0, 0]);
        }
    }

    /// Every backend of this build on this processor: the detected one, on x86-64 with AVX2 its
    /// variants without VNNI and without AVX-512 and the portable code, on AArch64 NEON without
    /// `UDOT`.
    fn backends() -> Vec<Simd> {
        let found = Simd::detect();
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = found {
            return vec![
                found,
                Simd::Avx2(token.without_vnni()),
                Simd::Avx2(token.without_avx512()),
                Simd::Portable,
            ];
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if let Simd::NeonDot(_) = found {
            return vec![found, Simd::Neon];
        }
        vec![found]
    }

    /// The backends that [`products`] takes on this processor: on x86-64 the portable code alone
    /// (the callers take `vnni::gemm` where the processor has AVX2), elsewhere every backend.
    fn product_backends() -> Vec<Simd> {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            vec![Simd::Portable]
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        {
            backends()
        }
    }

    /// One plane of a product against the dot products computed directly, with every backend
    /// of [`products`]: whole, and with b the rows of an upper triangular matrix (`FromDiagonal`,
    /// zero before the diagonal), for counts of rows around the groups of four and of the
    /// instances.
    #[test]
    fn products_of_planes() {
        let mut next = stream(0x7072_6f64);
        let params = Params::QRUOV1_Q127_L3_AES;
        let field = Field::new(&params);
        for simd in product_backends() {
            for (a_rows, b_rows, width) in [
                (1, 1, 16),
                (3, 5, 32),
                (4, 4, 64),
                (7, 9, 48),
                (6, 6, 112),
                (7, 7, 128),
                (18, 52, 64),
                (10, 74, 80),
                (35, 102, 112),
            ] {
                for entries in [Entries::All, Entries::FromDiagonal] {
                    let a: Vec<u8> = (0..a_rows * width).map(|_| (next() % 127) as u8).collect();
                    let b: Vec<u8> = (0..b_rows * width)
                        .map(|x| {
                            if entries == Entries::FromDiagonal && x % width < x / width {
                                0
                            } else {
                                (next() % 127) as u8
                            }
                        })
                        .collect();
                    let mut out = vec![0xaau8; a_rows * b_rows];
                    products(
                        simd, &field, &a, a_rows, &b, b_rows, width, &mut out, b_rows, entries,
                    );
                    for i in 0..a_rows {
                        for j in 0..b_rows {
                            let sum: u32 = (0..width)
                                .map(|e| u32::from(a[i * width + e]) * u32::from(b[j * width + e]))
                                .sum();
                            assert_eq!(
                                u32::from(out[i * b_rows + j]),
                                sum % 127,
                                "{simd:?} {a_rows} × {b_rows} × {width} {entries:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The transform gives the P3 of the dot products of the coefficients (0.1.0) for random
    /// secret matrices, one instance of each (q, ℓ) and the AES and SHAKE expansions.
    #[test]
    fn p3_agrees_with_the_dot_products() {
        let mut next = stream(0x7033_6f6b);
        for params in families().into_iter().chain([Params::QRUOV1_Q127_L3_SHAKE]) {
            let q = params.q();
            let s: Vec<u8> = (0..params.big_v() * params.big_m() * params.ell())
                .map(|_| (next() % u64::from(q)) as u8)
                .collect();
            let seed_pk = [7u8; SEED_PK_BYTES];
            let want = crate::qr::public_p3(&params, &seed_pk, &s);
            for simd in backends() {
                assert_eq!(
                    public_p3_with(&params, &seed_pk, &s, simd),
                    want,
                    "{} {simd:?}",
                    params.name()
                );
            }
        }
    }
}
