//! Keccak-256 as used by Ethereum address checksums.
//!
//! This is the original Keccak padding (0x01), not the NIST SHA3-256
//! variant (0x06). The sponge rate is 1088 bits, so blocks are 136 bytes.

const RATE: usize = 136;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn permute(state: &mut [u64; 25]) {
    for round in ROUND_CONSTANTS {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let delta = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }

        let mut lanes = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let lane = state[x + 5 * y].rotate_left(ROTATION[x + 5 * y]);
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = lane;
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                let current = lanes[x + 5 * y];
                let next = lanes[(x + 1) % 5 + 5 * y];
                let after = lanes[(x + 2) % 5 + 5 * y];
                state[x + 5 * y] = current ^ (!next & after);
            }
        }

        state[0] ^= round;
    }
}

pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut message = input.to_vec();
    message.push(0x01);
    while message.len() % RATE != 0 {
        message.push(0x00);
    }
    let last = message.len() - 1;
    message[last] |= 0x80;

    for block in message.chunks(RATE) {
        for lane in 0..RATE / 8 {
            let mut word = [0u8; 8];
            word.copy_from_slice(&block[lane * 8..lane * 8 + 8]);
            state[lane] ^= u64::from_le_bytes(word);
        }
        permute(&mut state);
    }

    let mut digest = [0u8; 32];
    for lane in 0..4 {
        digest[lane * 8..lane * 8 + 8].copy_from_slice(&state[lane].to_le_bytes());
    }
    digest
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_the_empty_input() {
        assert_eq!(
            to_hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn hashes_a_short_message() {
        assert_eq!(
            to_hex(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }
}
