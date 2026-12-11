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
use crate::simd::{Dots, Folds, Simd, dispatched};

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
                #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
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
            #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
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

    /// The rows of the evaluation in the order of the planes: a single point (`Single(p)`), or
    /// the points +x and −x of planes p and p + 1 (`Pair(p)`), row p + 1 being `(−1)^t` times row
    /// p (the points ±1, …, ±8 for q = 31 and 127). The unit rows (the points 0 and ∞) are
    /// singles. On the public tables only, and out of line, so that its divisions stay apart from
    /// the code on secrets in an audit of the assembly.
    #[inline(never)]
    fn eval_groups(&self) -> Vec<EvalGroup> {
        let (ell, q) = (self.eval.len() / self.planes, self.q);
        let row = |p: usize| &self.eval[p * ell..][..ell];
        let unit = |r: &[u8]| r.iter().filter(|&&x| x != 0).count() == 1;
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
        // SAFETY: NEON is in the target (the cfg), and the caller checked that every load (plane
        // c below `cols`, element below `n`) and store (row below `rows`) is in bounds.
        unsafe {
            let q = vdupq_n_u16(emi.q);
            let right = vdupq_n_s16(-(emi.bits as i16));
            let fold = |x: uint16x8_t| vaddq_u16(vandq_u16(x, q), vshlq_u16(x, right));
            for (r, wr) in w.chunks_exact(cols).enumerate() {
                let o = out.as_mut_ptr().add(r * out_stride);
                let mut k = 0;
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
                    lo = fold(fold(lo));
                    hi = fold(fold(hi));
                    if full {
                        lo = fold(lo);
                        hi = fold(hi);
                        lo = vminq_u16(lo, vsubq_u16(lo, q));
                        hi = vminq_u16(hi, vsubq_u16(hi, q));
                    }
                    let bytes = vuzp1q_u8(vreinterpretq_u8_u16(lo), vreinterpretq_u8_u16(hi));
                    vst1q_u8(o.add(k), bytes);
                    k += 16;
                }
            }
        }
    }

    /// [`super::Emi::combine_pair`] on NEON: the even and the odd sums in their own 16-bit lanes
    /// (`UMLAL`), each folded and reduced below q, then `e + o` and `e + q − o` reduced by `SUB`
    /// and `UMIN`, narrowed by `UZP1`.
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
        // SAFETY: NEON is in the target (the cfg), and the caller checked that every load (plane
        // below `w.len()`, element below `n`) and store (element below `n`) is in bounds.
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
            let mut k = 0;
            while k < n {
                let e = part(k, 0);
                let o = part(k, 1);
                let sum = |h: usize| below_q(vaddq_u16(e[h], o[h]));
                let diff = |h: usize| below_q(vsubq_u16(vaddq_u16(e[h], q), o[h]));
                let narrow = |lo: uint16x8_t, hi: uint16x8_t| {
                    vuzp1q_u8(vreinterpretq_u8_u16(lo), vreinterpretq_u8_u16(hi))
                };
                vst1q_u8(plus.as_mut_ptr().add(k), narrow(sum(0), sum(1)));
                vst1q_u8(minus.as_mut_ptr().add(k), narrow(diff(0), diff(1)));
                k += 16;
            }
        }
    }
}

/// [`Emi::combine`] in portable code: the same sums and folds on 16 lanes, left to the compiler's
/// vectorizer.
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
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
                        // q where the difference is negative (its top bit), then added back
                        let d = a.wrapping_sub(q);
                        *a = d.wrapping_add(q & 0u16.wrapping_sub(d >> 15));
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
        // q where the difference is negative (its top bit), then added back
        let below_q = |a: u16| {
            let d = a.wrapping_sub(q);
            d.wrapping_add(q & 0u16.wrapping_sub(d >> 15))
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

/// [`Emi::combine`] and [`Emi::combine_pair`] on AVX2: 16 elements at a time in 16-bit lanes,
/// the bytes widened by `VPMOVZXBW`, multiplied by the entries of the matrix (public) with
/// `VPMULLW` and added, with the folds and bounds of the NEON code (a product of two elements is
/// at most 126² < 2^15, so a 16-bit lane holds it), narrowed by `VPACKUSWB`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2 {
    use alloc::vec::Vec;
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_cvtsi32_si128, _mm_loadl_epi64, _mm_loadu_si128, _mm_packus_epi16,
        _mm_setzero_si128, _mm_storeu_si128, _mm_unpackhi_epi16, _mm_unpacklo_epi8,
        _mm_unpacklo_epi16, _mm256_add_epi8, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256,
        _mm256_castsi256_si128, _mm256_cvtepu8_epi16, _mm256_extracti128_si256, _mm256_loadu_si256,
        _mm256_madd_epi16, _mm256_maddubs_epi16, _mm256_min_epu8, _mm256_min_epu16,
        _mm256_min_epu32, _mm256_mullo_epi16, _mm256_packus_epi16, _mm256_packus_epi32,
        _mm256_permutevar8x32_epi32, _mm256_set1_epi8, _mm256_set1_epi16, _mm256_set1_epi32,
        _mm256_setr_epi32, _mm256_setzero_si256, _mm256_srl_epi16, _mm256_srl_epi32,
        _mm256_storeu_si256, _mm256_sub_epi8, _mm256_sub_epi16, _mm256_sub_epi32,
        _mm256_unpackhi_epi8, _mm256_unpacklo_epi8,
    };

    use core::mem::MaybeUninit;

    use super::{Emi, EvalGroup};
    use crate::simd::{Avx2Token, Folds};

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

    /// One row `w` of [`Emi::combine`] into `out`.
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
        // SAFETY: AVX2 (this function's feature), and the caller checked that every load (plane
        // below `w.len()`, element below `n`) and store is in bounds.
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
        assert!(input.len() >= (cols - 1) * in_stride + n);
        assert!(out.len() >= (rows - 1) * out_stride + n);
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
    /// sum and their difference.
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
        // SAFETY: AVX2 (this function's feature), and the caller checked that every load (plane
        // below `w.len()`, element below `n`) and store is in bounds.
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

    /// The products `out[i][j] = Σ_e a_i[e]·s[e][j] mod q` of the `m` rows of `a` (`width` bytes,
    /// a multiple of 16, the elements past `v` zero) with the `v` rows of `s` (the same width),
    /// for every column j below `width`: a plane of `S'ᵀ·P1`, the symmetric P1 read by rows rather
    /// than by columns. The rows of `s` (public) are laid out by groups of four once: for each
    /// column, its entries in the four rows, as `VPMADDUBSW` with `VPMADDWD` by ones multiplies
    /// four bytes by four and sums them into a 32-bit lane. Each row of `a` is then broadcast four
    /// bytes at a time against the layout, eight columns a register, so that the sums of a row
    /// land in the lanes of its columns, with no horizontal sum. `layout` is scratch space.
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn products_rows(
        _token: Avx2Token,
        folds: Folds,
        a: &[u8],
        m: usize,
        s: &[u8],
        v: usize,
        width: usize,
        out: &mut [u8],
        layout: &mut Vec<u8>,
    ) {
        assert_eq!(width % 16, 0);
        assert!(v <= width && a.len() >= m * width && s.len() >= v * width);
        assert!(out.len() >= m * width);
        let groups = v.div_ceil(4);
        let blocks = width / 8;
        // every byte is written below: cleared only when the size changes
        if layout.len() != groups * blocks * 32 {
            layout.clear();
            layout.resize(groups * blocks * 32, 0);
        }
        // SAFETY: AVX2 (this function's feature), every load of 8 bytes is within a row of `s`
        // (`8·b + 8 ≤ width`), every load of 32 bytes and every store within `layout` (sized
        // above) or a row of `out`, and every broadcast of 4 bytes within a row of `a`
        // (`4·g + 4 ≤ 4·groups ≤ width`, `width` being a multiple of 16 at least v).
        unsafe {
            for g in 0..groups {
                let rows: [Option<&[u8]>; 4] = core::array::from_fn(|k| {
                    let r = 4 * g + k;
                    (r < v).then(|| &s[r * width..(r + 1) * width])
                });
                for b in 0..blocks {
                    let load = |r: Option<&[u8]>| match r {
                        Some(row) => _mm_loadl_epi64(row.as_ptr().add(8 * b).cast()),
                        None => _mm_setzero_si128(),
                    };
                    let x01 = _mm_unpacklo_epi8(load(rows[0]), load(rows[1]));
                    let x23 = _mm_unpacklo_epi8(load(rows[2]), load(rows[3]));
                    let dst = layout.as_mut_ptr().add((g * blocks + b) * 32);
                    _mm_storeu_si128(dst.cast(), _mm_unpacklo_epi16(x01, x23));
                    _mm_storeu_si128(dst.add(16).cast(), _mm_unpackhi_epi16(x01, x23));
                }
            }
            let ones = _mm256_set1_epi16(1);
            let q = _mm256_set1_epi32(folds.q as i32);
            let shift = _mm_cvtsi32_si128(folds.bits as i32);
            // the columns in order after `VPACKUSDW` and `VPACKUSWB` of four registers
            let order = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
            for i in 0..m {
                let row = a.as_ptr().add(i * width);
                let mut b0 = 0;
                // eight registers of eight columns at a time, 64 columns
                while b0 < blocks {
                    let nb = (blocks - b0).min(8);
                    let mut acc = [_mm256_setzero_si256(); 8];
                    // the products of a group summed in 16-bit lanes for `burst` groups, then
                    // widened by `VPMADDWD` by ones: a lane of `VPMADDUBSW` is at most 2(q − 1)²,
                    // so 16 groups stay below 2^15 for q = 31 (28,800) and 64 for q = 7 (4,608).
                    // For q = 127 each group is widened at once
                    let burst = match folds.q {
                        7 => 64,
                        31 => 16,
                        _ => 1,
                    };
                    let mut g0 = 0;
                    while g0 < groups {
                        let end = (g0 + burst).min(groups);
                        if burst == 1 {
                            let w =
                                _mm256_set1_epi32(row.add(4 * g0).cast::<i32>().read_unaligned());
                            let base = layout.as_ptr().add((g0 * blocks + b0) * 32);
                            for (k, s) in acc.iter_mut().enumerate().take(nb) {
                                let x = _mm256_loadu_si256(base.add(32 * k).cast());
                                let p = _mm256_madd_epi16(_mm256_maddubs_epi16(x, w), ones);
                                *s = _mm256_add_epi32(*s, p);
                            }
                        } else {
                            let mut part = [_mm256_setzero_si256(); 8];
                            for g in g0..end {
                                let w = _mm256_set1_epi32(
                                    row.add(4 * g).cast::<i32>().read_unaligned(),
                                );
                                let base = layout.as_ptr().add((g * blocks + b0) * 32);
                                for (k, s) in part.iter_mut().enumerate().take(nb) {
                                    let x = _mm256_loadu_si256(base.add(32 * k).cast());
                                    *s = _mm256_add_epi16(*s, _mm256_maddubs_epi16(x, w));
                                }
                            }
                            for (s, p) in acc.iter_mut().zip(&part).take(nb) {
                                *s = _mm256_add_epi32(*s, _mm256_madd_epi16(*p, ones));
                            }
                        }
                        g0 = end;
                    }
                    for s in acc.iter_mut().take(nb) {
                        for _ in 0..folds.count {
                            *s = _mm256_add_epi32(
                                _mm256_and_si256(*s, q),
                                _mm256_srl_epi32(*s, shift),
                            );
                        }
                        *s = _mm256_min_epu32(*s, _mm256_sub_epi32(*s, q));
                    }
                    // four registers, 32 columns, a store
                    let mut k = 0;
                    while k < nb {
                        let left = (nb - k).min(4);
                        let reg = |j: usize| {
                            if j < left {
                                acc[k + j]
                            } else {
                                _mm256_setzero_si256()
                            }
                        };
                        let lo = _mm256_packus_epi32(reg(0), reg(1));
                        let hi = _mm256_packus_epi32(reg(2), reg(3));
                        let bytes = _mm256_permutevar8x32_epi32(_mm256_packus_epi16(lo, hi), order);
                        let dst = out.as_mut_ptr().add(i * width + 8 * (b0 + k));
                        if left == 4 {
                            _mm256_storeu_si256(dst.cast(), bytes);
                        } else {
                            // two registers, 16 columns (`width` is a multiple of 16)
                            _mm_storeu_si128(dst.cast(), _mm256_castsi256_si128(bytes));
                        }
                        k += 4;
                    }
                    b0 += 8;
                }
            }
        }
    }
}

/// Rounds a row of `n` elements up to a multiple of 16 bytes, so that the products of the planes
/// run without a scalar tail.
pub(crate) const fn padded(n: usize) -> usize {
    n.div_ceil(16) * 16
}

/// `out[i·out_stride + j] = Σ_e a_i[e]·b_j[e] mod q` for the rows a_i (i < `a_rows`) and b_j
/// (`j < b_rows`, and `j ≥ i` with `upper`) of `width` bytes, a multiple of 16, elements of F_q
/// (below q): one plane of a product of matrices, by tiles of four rows of each
/// ([`Dots::tile4`]). With `upper`, some entries below the diagonal are written too.
#[allow(clippy::too_many_arguments)]
fn products(
    field: &Field,
    a: &[u8],
    a_rows: usize,
    b: &[u8],
    b_rows: usize,
    width: usize,
    out: &mut [u8],
    out_stride: usize,
    upper: bool,
) {
    products_of(
        field.simd(),
        field,
        a,
        a_rows,
        b,
        b_rows,
        width,
        out,
        out_stride,
        upper,
    );
}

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
        upper: bool,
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
    upper: bool,
) {
    assert_eq!(width % 16, 0);
    assert!(a.len() >= a_rows * width && b.len() >= b_rows * width);
    assert!(a_rows == 0 || b_rows == 0 || out.len() >= (a_rows - 1) * out_stride + b_rows);
    let folds = Folds::new(field, width);
    // tiles of four rows of a by four of b, the last ones of each padded by repeating a row, the
    // products of the repeated rows computed and not stored. With `upper`, the tiles that reach
    // the diagonal also fill some entries below it, which the caller does not read.
    let mut j = 0;
    while j < b_rows {
        let jn = (b_rows - j).min(4);
        // SAFETY (of the pointers and the tile): every row index is below `b_rows` (`a_rows`), so
        // the row lies within the slice, as checked above
        let bj: [*const u8; 4] =
            core::array::from_fn(|k| unsafe { b.as_ptr().add((j + k.min(jn - 1)) * width) });
        let end = if upper { a_rows.min(j + jn) } else { a_rows };
        let mut i = 0;
        while i < end {
            let i_n = (end - i).min(4);
            let ai: [*const u8; 4] =
                core::array::from_fn(|k| unsafe { a.as_ptr().add((i + k.min(i_n - 1)) * width) });
            let tile = unsafe { dots.tile4(field, ai, bj, width, folds) };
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

/// `out = a − b mod q` elementwise, for bytes below q and a length that is a multiple of 16:
/// `a + q − b` (below 2q) less q where that does not wrap. On secrets: NEON on AArch64 (`ADD`,
/// `SUB` and `UMIN`, data-independent-time instructions, DDI 0487 M.d C7.2.2, C7.2.392, C7.2.422),
/// left to the vectorizer elsewhere (no horizontal sum, so no `FMOV`).
fn sub_mod(q: u8, a: &[u8], b: &[u8], out: &mut [u8]) {
    assert!(a.len() == out.len() && b.len() == out.len() && out.len().is_multiple_of(16));
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    // SAFETY: NEON is in the target, and every load and store is of 16 bytes below the common
    // length, a multiple of 16.
    unsafe {
        use core::arch::aarch64::{vaddq_u8, vdupq_n_u8, vld1q_u8, vminq_u8, vst1q_u8, vsubq_u8};
        let qv = vdupq_n_u8(q);
        for k in (0..out.len()).step_by(16) {
            let x = vaddq_u8(
                vld1q_u8(a.as_ptr().add(k)),
                vsubq_u8(qv, vld1q_u8(b.as_ptr().add(k))),
            );
            vst1q_u8(out.as_mut_ptr().add(k), vminq_u8(x, vsubq_u8(x, qv)));
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        let d = x + (q - y);
        *o = d.min(d.wrapping_sub(q));
    }
}

/// The upper triangles of `P_i,3 = −S'ᵀ·P_i,1·S' + P_i,2ᵀ·S' + S'ᵀ·P_i,2` for every equation, as
/// the coefficients that the public key packs (m·ℓ·M(M + 1)/2), by the transform. Per equation:
///
/// * the upper triangle of P1 in ℓ planes ([`layout::deinterleave`]), evaluated (LL planes of
///   V(V + 1)/2 elements, half those of the whole matrix), each unfolded into the rows of the
///   symmetric matrix ([`layout::symmetrize`]), and in each plane `A = S'ᵀ·P1`.
/// * the planes of P2ᵀ ([`layout::transposed_planes`]), evaluated.
/// * A reduced modulo f and evaluated again (R), and in each plane the upper triangle of
///   `−A·S' + S'ᵀ·P2 + P2ᵀ·S'` as one product: its entry (i, j) is
///   `Σ_e S'ᵀ_ie·P2ᵀ_je + Σ_e (P2ᵀ_ie − A_ie)·S'ᵀ_je`, the dot product of row i of
///   `[S'ᵀ | P2ᵀ − A]` with row j of `[P2ᵀ | S'ᵀ]`.
/// * interpolated.
pub(crate) fn public_p3(params: &Params, seed_pk: &[u8; SEED_PK_BYTES], s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(params.m() * params.p3_eq_coeffs());
    products_of_keygen(params, seed_pk, s, Some(&mut out), None);
    out
}

/// The matrices of the expanded secret key (Appendix C) besides S': P1 of every equation (the
/// coefficients of its upper triangle as the seed expands them, n1 each), and
/// `F2 = −P1·S' + P2` (V × M, n2 coefficients each, column by column: its transpose row by
/// row). P1 being symmetric, P1·S' is the transpose of `A = S'ᵀ·P1` of key generation,
/// interpolated rather than evaluated again.
pub(crate) fn expanded_matrices(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    s: &[u8],
) -> (Vec<u8>, wipe::Secret<Vec<u8>>) {
    let mut p1 = Vec::with_capacity(params.m() * params.n1());
    let mut f2 = wipe::Secret::new(vec![0u8; params.m() * params.n2()]);
    products_of_keygen(params, seed_pk, s, None, Some((&mut p1, &mut f2)));
    (p1, f2)
}

/// The products of key generation ([`public_p3`]): the upper triangles of the P3 into `p3_out`,
/// and P1 and F2 into `expanded` ([`expanded_matrices`]), each if asked for.
fn products_of_keygen(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    s: &[u8],
    mut p3_out: Option<&mut Vec<u8>>,
    mut expanded: Option<(&mut Vec<u8>, &mut [u8])>,
) {
    let field = Field::new(params);
    let emi = Emi::new(params);
    let (ell, v, m, ll) = (params.ell(), params.big_v(), params.big_m(), emi.planes());
    let vp = padded(v);
    let pairs = m * (m + 1) / 2;
    let pp = padded(pairs);
    let tri = v * (v + 1) / 2;
    let tp = tri.div_ceil(32) * 32;
    let groups = emi.eval_groups();
    // S'ᵀ: M rows of V elements, evaluated once (LL planes of M × vp)
    let mut coeffs = wipe::Secret::new(vec![0u8; ell * m * vp]);
    with_ell!(ell, transposed_planes(s, v, m, vp, &mut coeffs));
    let mut sdt = wipe::Secret::new(vec![0u8; ll * m * vp]);
    emi.evaluate(&groups, &coeffs, m * vp, &mut sdt, m * vp, m * vp);
    drop(coeffs);

    let mut expander = Expander::new(params, seed_pk);
    let mut p1c = vec![0u8; ell * tp];
    let mut p1e = vec![0u8; ll * tp];
    let mut p1sym = vec![0u8; v * vp];
    let mut p2c = vec![0u8; ell * m * vp];
    let mut p2e = vec![0u8; ll * m * vp];
    // the scratch space of the products by rows on AVX2
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let mut layout_rows = Vec::new();
    let mut a = wipe::Secret::new(vec![0u8; ll * m * vp]);
    let mut are = wipe::Secret::new(vec![0u8; ll * m * vp]);
    let mut left = wipe::Secret::new(vec![0u8; m * 2 * vp]);
    let mut right = wipe::Secret::new(vec![0u8; m * 2 * vp]);
    let mut b = wipe::Secret::new(vec![0u8; m * m]);
    let mut p3e = wipe::Secret::new(vec![0u8; ll * pp]);
    let mut p3c = wipe::Secret::new(vec![0u8; ell * pp]);
    // the coefficient planes of A (for F2)
    let mut ac = wipe::Secret::new(vec![0u8; if expanded.is_some() { ell * m * vp } else { 0 }]);
    let n2 = params.n2();
    for eq in 0..params.m() {
        let p1 = expander.p1_coeffs(eq);
        if let Some((p1_out, _)) = expanded.as_mut() {
            p1_out.extend_from_slice(p1);
        }
        layout::deinterleave(ell, p1, tri, &mut p1c, tp);
        emi.evaluate(&groups, &p1c, tp, &mut p1e, tp, tp);
        let p2 = expander.p2_coeffs(eq);
        layout::transposed_planes(ell, p2, v, m, vp, &mut p2c);
        emi.evaluate(&groups, &p2c, m * vp, &mut p2e, m * vp, m * vp);
        for p in 0..ll {
            layout::symmetrize(&p1e[p * tp..][..tri], v, vp, &mut p1sym);
            let sp = &sdt[p * m * vp..][..m * vp];
            let ap = &mut a[p * m * vp..][..m * vp];
            match field.simd() {
                // P1 is symmetric: its rows are its columns
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Simd::Avx2(token) => {
                    let folds = Folds::new(&field, vp);
                    // SAFETY: the token proves AVX2
                    unsafe {
                        avx2::products_rows(
                            token,
                            folds,
                            sp,
                            m,
                            &p1sym,
                            v,
                            vp,
                            ap,
                            &mut layout_rows,
                        )
                    };
                }
                _ => products(&field, sp, m, &p1sym, v, vp, ap, vp, false),
            }
        }
        if let Some((_, f2_out)) = expanded.as_mut() {
            // F2[e][k] = P2[e][k] − A[k][e], coefficient by coefficient, stored column by
            // column (the rows of F2ᵀ, which signing multiplies)
            emi.combine(
                emi.interp,
                ell,
                ll,
                &a,
                m * vp,
                &mut ac,
                m * vp,
                m * vp,
                true,
            );
            let f2t = &mut f2_out[eq * n2..][..n2];
            for k in 0..m {
                for e in 0..v {
                    for t in 0..ell {
                        let p2_ek = u32::from(p2[(e * m + k) * ell + t]);
                        let a_ke = u32::from(ac[(t * m + k) * vp + e]);
                        f2t[(k * v + e) * ell + t] =
                            field.reduce16_opaque(p2_ek + field.q() - a_ke);
                    }
                }
            }
        }
        let Some(out) = p3_out.as_mut() else {
            continue;
        };
        emi.combine(
            emi.reeval,
            ll,
            ll,
            &a,
            m * vp,
            &mut are,
            m * vp,
            m * vp,
            true,
        );
        let q = field.q() as u8;
        for p in 0..ll {
            fn plane(x: &[u8], p: usize, m: usize, vp: usize, i: usize) -> &[u8] {
                &x[(p * m + i) * vp..][..vp]
            }
            let plane = |x, i| plane(x, p, m, vp, i);
            for i in 0..m {
                let (l1, l2) = left[i * 2 * vp..][..2 * vp].split_at_mut(vp);
                l1.copy_from_slice(plane(&sdt, i));
                sub_mod(q, plane(&p2e, i), plane(&are, i), l2);
                let (r1, r2) = right[i * 2 * vp..][..2 * vp].split_at_mut(vp);
                r1.copy_from_slice(plane(&p2e, i));
                r2.copy_from_slice(plane(&sdt, i));
            }
            products(&field, &left, m, &right, m, 2 * vp, &mut b, m, true);
            let mut u = p * pp;
            for i in 0..m {
                p3e[u..u + m - i].copy_from_slice(&b[i * m + i..(i + 1) * m]);
                u += m - i;
            }
        }
        emi.combine(emi.interp, ell, ll, &p3e, pp, &mut p3c, pp, pp, true);
        let start = out.len();
        out.resize(start + params.p3_eq_coeffs(), 0);
        for u in 0..pairs {
            for t in 0..ell {
                out[start + u * ell + t] = p3c[t * pp + u];
            }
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

    /// The products by rows of AVX2 against the sums, for shapes of the instances and edges (v not
    /// a multiple of 4, widths not a multiple of 32), random and largest elements. Only where the
    /// processor has AVX2.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn products_by_rows_agree() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let mut next = stream(0x726f_7773);
        for params in families() {
            let field = Field::new(&params);
            let q = params.q();
            for (m, v, width) in [
                (1, 1, 16),
                (4, 5, 16),
                (18, 52, 64),
                (6, 54, 64),
                (19, 149, 160),
            ] {
                for extreme in [false, true] {
                    let mut elem = |e: usize| -> u8 {
                        if e >= v {
                            0
                        } else if extreme {
                            (q - 1) as u8
                        } else {
                            (next() % u64::from(q)) as u8
                        }
                    };
                    let a: Vec<u8> = (0..m * width).map(|k| elem(k % width)).collect();
                    let s: Vec<u8> = (0..v * width).map(|k| elem(k % width)).collect();
                    let mut out = vec![0xaau8; m * width];
                    let mut layout = Vec::new();
                    let folds = Folds::new(&field, width);
                    // SAFETY: the token proves AVX2
                    unsafe {
                        avx2::products_rows(
                            token,
                            folds,
                            &a,
                            m,
                            &s,
                            v,
                            width,
                            &mut out,
                            &mut layout,
                        )
                    };
                    for i in 0..m {
                        for j in 0..width {
                            let sum: u32 = (0..v)
                                .map(|e| u32::from(a[i * width + e]) * u32::from(s[e * width + j]))
                                .sum();
                            assert_eq!(
                                u32::from(out[i * width + j]),
                                sum % q,
                                "{} {m} {v} {width}",
                                params.name()
                            );
                        }
                    }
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

    /// One plane of a product against the dot products computed directly, whole and on and above
    /// the diagonal, for counts of rows around the groups of four.
    #[test]
    fn products_of_planes() {
        let mut next = stream(0x7072_6f64);
        let params = Params::QRUOV1_Q127_L3_AES;
        let field = Field::new(&params);
        for (a_rows, b_rows, width) in
            [(1, 1, 16), (3, 5, 32), (4, 4, 64), (7, 9, 48), (18, 52, 64)]
        {
            let a: Vec<u8> = (0..a_rows * width).map(|_| (next() % 127) as u8).collect();
            let b: Vec<u8> = (0..b_rows * width).map(|_| (next() % 127) as u8).collect();
            for upper in [false, true] {
                let mut out = vec![0xaau8; a_rows * b_rows];
                products(
                    &field, &a, a_rows, &b, b_rows, width, &mut out, b_rows, upper,
                );
                for i in 0..a_rows {
                    for j in 0..b_rows {
                        if upper && j < i {
                            // below the diagonal: not read, and possibly written by a tile
                            continue;
                        }
                        let sum: u32 = (0..width)
                            .map(|e| u32::from(a[i * width + e]) * u32::from(b[j * width + e]))
                            .sum();
                        assert_eq!(u32::from(out[i * b_rows + j]), sum % 127);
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
            assert_eq!(
                public_p3(&params, &seed_pk, &s),
                crate::qr::public_p3(&params, &seed_pk, &s),
                "{}",
                params.name()
            );
        }
    }
}
