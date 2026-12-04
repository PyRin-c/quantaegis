//! `Keccak-f[1600]` (`Keccak-p[1600, 24]`) permutation as specified in NIST FIPS 202, Section 3.3.
//!
//! State layout: 25 lanes of 64 bits (`[u64; 25]`), indexed as `state[x + 5 * y]` for
//! `0 <= x < 5`, `0 <= y < 5`, matching FIPS 202 Section 3.1.2 (little-endian lane encoding).

/// Number of rounds for `Keccak-f[1600]` (`12 + 2 * l` where `l = 6`).
const ROUNDS: usize = 24;

/// Round constants `RC[0..24]` derived from `rc(t)` (FIPS 202, Algorithm 5 & Section 3.2.5).
const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Executes one full `Keccak-f[1600]` round (`theta`, fused `rho`/`pi`, `chi`, `iota`) from
/// 25 scalar lane variables into 25 destination lane variables without runtime index tables
/// or temporary state array copies.
macro_rules! keccak_round {
    (
        $rc:expr;
        $a0:ident,  $a1:ident,  $a2:ident,  $a3:ident,  $a4:ident,
        $a5:ident,  $a6:ident,  $a7:ident,  $a8:ident,  $a9:ident,
        $a10:ident, $a11:ident, $a12:ident, $a13:ident, $a14:ident,
        $a15:ident, $a16:ident, $a17:ident, $a18:ident, $a19:ident,
        $a20:ident, $a21:ident, $a22:ident, $a23:ident, $a24:ident
        =>
        $e0:ident,  $e1:ident,  $e2:ident,  $e3:ident,  $e4:ident,
        $e5:ident,  $e6:ident,  $e7:ident,  $e8:ident,  $e9:ident,
        $e10:ident, $e11:ident, $e12:ident, $e13:ident, $e14:ident,
        $e15:ident, $e16:ident, $e17:ident, $e18:ident, $e19:ident,
        $e20:ident, $e21:ident, $e22:ident, $e23:ident, $e24:ident
    ) => {{
        // Step 1: theta (FIPS 202, Algorithm 1)
        let c0 = $a0 ^ $a5 ^ $a10 ^ $a15 ^ $a20;
        let c1 = $a1 ^ $a6 ^ $a11 ^ $a16 ^ $a21;
        let c2 = $a2 ^ $a7 ^ $a12 ^ $a17 ^ $a22;
        let c3 = $a3 ^ $a8 ^ $a13 ^ $a18 ^ $a23;
        let c4 = $a4 ^ $a9 ^ $a14 ^ $a19 ^ $a24;

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        // Steps 2–5: fused rho + pi + chi + iota per output row (FIPS 202, Algorithms 2–4, 6)
        // Row y = 0
        let b0 = $a0 ^ d0;
        let b1 = ($a6 ^ d1).rotate_left(44);
        let b2 = ($a12 ^ d2).rotate_left(43);
        let b3 = ($a18 ^ d3).rotate_left(21);
        let b4 = ($a24 ^ d4).rotate_left(14);
        $e0 = b0 ^ ((!b1) & b2) ^ $rc;
        $e1 = b1 ^ ((!b2) & b3);
        $e2 = b2 ^ ((!b3) & b4);
        $e3 = b3 ^ ((!b4) & b0);
        $e4 = b4 ^ ((!b0) & b1);

        // Row y = 1
        let b5 = ($a3 ^ d3).rotate_left(28);
        let b6 = ($a9 ^ d4).rotate_left(20);
        let b7 = ($a10 ^ d0).rotate_left(3);
        let b8 = ($a16 ^ d1).rotate_left(45);
        let b9 = ($a22 ^ d2).rotate_left(61);
        $e5 = b5 ^ ((!b6) & b7);
        $e6 = b6 ^ ((!b7) & b8);
        $e7 = b7 ^ ((!b8) & b9);
        $e8 = b8 ^ ((!b9) & b5);
        $e9 = b9 ^ ((!b5) & b6);

        // Row y = 2
        let b10 = ($a1 ^ d1).rotate_left(1);
        let b11 = ($a7 ^ d2).rotate_left(6);
        let b12 = ($a13 ^ d3).rotate_left(25);
        let b13 = ($a19 ^ d4).rotate_left(8);
        let b14 = ($a20 ^ d0).rotate_left(18);
        $e10 = b10 ^ ((!b11) & b12);
        $e11 = b11 ^ ((!b12) & b13);
        $e12 = b12 ^ ((!b13) & b14);
        $e13 = b13 ^ ((!b14) & b10);
        $e14 = b14 ^ ((!b10) & b11);

        // Row y = 3
        let b15 = ($a4 ^ d4).rotate_left(27);
        let b16 = ($a5 ^ d0).rotate_left(36);
        let b17 = ($a11 ^ d1).rotate_left(10);
        let b18 = ($a17 ^ d2).rotate_left(15);
        let b19 = ($a23 ^ d3).rotate_left(56);
        $e15 = b15 ^ ((!b16) & b17);
        $e16 = b16 ^ ((!b17) & b18);
        $e17 = b17 ^ ((!b18) & b19);
        $e18 = b18 ^ ((!b19) & b15);
        $e19 = b19 ^ ((!b15) & b16);

        // Row y = 4
        let b20 = ($a2 ^ d2).rotate_left(62);
        let b21 = ($a8 ^ d3).rotate_left(55);
        let b22 = ($a14 ^ d4).rotate_left(39);
        let b23 = ($a15 ^ d0).rotate_left(41);
        let b24 = ($a21 ^ d1).rotate_left(2);
        $e20 = b20 ^ ((!b21) & b22);
        $e21 = b21 ^ ((!b22) & b23);
        $e22 = b22 ^ ((!b23) & b24);
        $e23 = b23 ^ ((!b24) & b20);
        $e24 = b24 ^ ((!b20) & b21);
    }};
}

/// Applies the 24-round `Keccak-f[1600]` permutation in place (FIPS 202, Algorithm 7).
///
/// All operations are pure bitwise shifts, rotations, XORs, and AND-NOTs with compile-time
/// fixed indices and zero runtime table lookups, executing in constant time with respect to
/// state contents.
#[allow(clippy::too_many_lines)]
pub(crate) fn keccak_f1600(a: &mut [u64; 25]) {
    let mut a0 = a[0];
    let mut a1 = a[1];
    let mut a2 = a[2];
    let mut a3 = a[3];
    let mut a4 = a[4];
    let mut a5 = a[5];
    let mut a6 = a[6];
    let mut a7 = a[7];
    let mut a8 = a[8];
    let mut a9 = a[9];
    let mut a10 = a[10];
    let mut a11 = a[11];
    let mut a12 = a[12];
    let mut a13 = a[13];
    let mut a14 = a[14];
    let mut a15 = a[15];
    let mut a16 = a[16];
    let mut a17 = a[17];
    let mut a18 = a[18];
    let mut a19 = a[19];
    let mut a20 = a[20];
    let mut a21 = a[21];
    let mut a22 = a[22];
    let mut a23 = a[23];
    let mut a24 = a[24];

    let (
        mut e0,
        mut e1,
        mut e2,
        mut e3,
        mut e4,
        mut e5,
        mut e6,
        mut e7,
        mut e8,
        mut e9,
        mut e10,
        mut e11,
        mut e12,
        mut e13,
        mut e14,
        mut e15,
        mut e16,
        mut e17,
        mut e18,
        mut e19,
        mut e20,
        mut e21,
        mut e22,
        mut e23,
        mut e24,
    );

    // Process 2 rounds per iteration (`a -> e -> a`) to eliminate state copies between rounds.
    let (rc_pairs, _) = RC.as_chunks::<2>();
    for &[rc0, rc1] in rc_pairs {
        keccak_round!(
            rc0;
            a0, a1, a2, a3, a4,
            a5, a6, a7, a8, a9,
            a10, a11, a12, a13, a14,
            a15, a16, a17, a18, a19,
            a20, a21, a22, a23, a24
            =>
            e0, e1, e2, e3, e4,
            e5, e6, e7, e8, e9,
            e10, e11, e12, e13, e14,
            e15, e16, e17, e18, e19,
            e20, e21, e22, e23, e24
        );
        keccak_round!(
            rc1;
            e0, e1, e2, e3, e4,
            e5, e6, e7, e8, e9,
            e10, e11, e12, e13, e14,
            e15, e16, e17, e18, e19,
            e20, e21, e22, e23, e24
            =>
            a0, a1, a2, a3, a4,
            a5, a6, a7, a8, a9,
            a10, a11, a12, a13, a14,
            a15, a16, a17, a18, a19,
            a20, a21, a22, a23, a24
        );
    }

    a[0] = a0;
    a[1] = a1;
    a[2] = a2;
    a[3] = a3;
    a[4] = a4;
    a[5] = a5;
    a[6] = a6;
    a[7] = a7;
    a[8] = a8;
    a[9] = a9;
    a[10] = a10;
    a[11] = a11;
    a[12] = a12;
    a[13] = a13;
    a[14] = a14;
    a[15] = a15;
    a[16] = a16;
    a[17] = a17;
    a[18] = a18;
    a[19] = a19;
    a[20] = a20;
    a[21] = a21;
    a[22] = a22;
    a[23] = a23;
    a[24] = a24;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rotation offsets for step `rho` indexed by `x + 5 * y` (FIPS 202, Table 2).
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, // y = 0
        36, 44, 6, 55, 20, // y = 1
        3, 10, 43, 25, 39, // y = 2
        41, 45, 15, 21, 8, // y = 3
        18, 2, 61, 56, 14, // y = 4
    ];

    /// Destination lane index for step `pi`: `(x, y) -> (y, (2*x + 3*y) mod 5)` (FIPS 202, Algorithm 3).
    const PI: [usize; 25] = [
        0, 10, 20, 5, 15, // y = 0
        16, 1, 11, 21, 6, // y = 1
        7, 17, 2, 12, 22, // y = 2
        23, 8, 18, 3, 13, // y = 3
        14, 24, 9, 19, 4, // y = 4
    ];

    /// Literal textbook FIPS 202 Algorithm 7 reference implementation for differential testing.
    fn keccak_f1600_reference(a: &mut [u64; 25]) {
        let mut c = [0u64; 5];
        let mut d = [0u64; 5];
        let mut b = [0u64; 25];

        for &rc in &RC {
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            }
            for y in 0..5 {
                let row = 5 * y;
                for x in 0..5 {
                    a[row + x] ^= d[x];
                }
            }
            for i in 0..25 {
                b[PI[i]] = a[i].rotate_left(RHO[i]);
            }
            for y in 0..5 {
                let row = 5 * y;
                for x in 0..5 {
                    a[row + x] = b[row + x] ^ ((!b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)]);
                }
            }
            a[0] ^= rc;
        }
    }

    #[test]
    fn pi_table_matches_formula() {
        for y in 0..5 {
            for x in 0..5 {
                let src = x + 5 * y;
                let x_new = y;
                let y_new = (2 * x + 3 * y) % 5;
                let dst = x_new + 5 * y_new;
                assert_eq!(PI[src], dst, "mismatch at (x={x}, y={y})");
            }
        }
    }

    #[test]
    fn rho_table_matches_fips_202_algorithm_2() {
        let mut expected = [0u32; 25];
        let (mut x, mut y) = (1usize, 0usize);
        for t in 0..24u32 {
            expected[x + 5 * y] = (((t + 1) * (t + 2)) / 2) % 64;
            let next_x = y;
            let next_y = (2 * x + 3 * y) % 5;
            x = next_x;
            y = next_y;
        }
        assert_eq!(RHO, expected);
    }

    #[test]
    fn round_constants_match_lfsr_algorithm_5() {
        let mut r: u8 = 1;
        let mut expected = [0u64; ROUNDS];
        for rc_slot in &mut expected {
            let mut rc = 0u64;
            for j in 0..7u32 {
                let bit_pos = (1usize << j) - 1;
                if (r & 1) != 0 {
                    rc |= 1u64 << bit_pos;
                }
                let hi = r & 0x80;
                r <<= 1;
                if hi != 0 {
                    r ^= 0x71;
                }
            }
            *rc_slot = rc;
        }
        assert_eq!(RC, expected);
    }

    #[test]
    fn unrolled_keccak_matches_textbook_reference() {
        let mut seed = 0x0123_4567_89AB_CDEFu64;
        for _ in 0..32 {
            let mut fast = [0u64; 25];
            for lane in &mut fast {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *lane = seed;
            }
            let mut reference = fast;
            keccak_f1600(&mut fast);
            keccak_f1600_reference(&mut reference);
            assert_eq!(fast, reference);
        }
    }
}
