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

/// Applies the 24-round `Keccak-f[1600]` permutation in place (FIPS 202, Algorithm 7).
///
/// All operations are pure bitwise and fixed-count loops, executing in constant time with respect
/// to state contents.
pub(crate) fn keccak_f1600(a: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    let mut d = [0u64; 5];
    let mut b = [0u64; 25];

    for &rc in &RC {
        // Step 1: theta (FIPS 202, Algorithm 1)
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

        // Step 2 & 3: rho and pi (FIPS 202, Algorithms 2 & 3)
        for i in 0..25 {
            b[PI[i]] = a[i].rotate_left(RHO[i]);
        }

        // Step 4: chi (FIPS 202, Algorithm 4)
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                a[row + x] = b[row + x] ^ ((!b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)]);
            }
        }

        // Step 5: iota (FIPS 202, Algorithm 6)
        a[0] ^= rc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
