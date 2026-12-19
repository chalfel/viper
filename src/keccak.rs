//! Keccak-256, the hash of Ethereum: the original padding, not SHA-3's.

const ROUNDS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const ROTATIONS: [u32; 24] =
    [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const LANES: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

/// How many bytes each permutation takes in, for a 256-bit digest.
const RATE: usize = 136;

fn permute(state: &mut [u64; 25]) {
    let mut round = 0;
    while round < 24 {
        let mut columns = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            x += 1;
        }
        let mut x = 0;
        while x < 5 {
            let mix = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            let mut y = 0;
            while y < 25 {
                state[y + x] ^= mix;
                y += 5;
            }
            x += 1;
        }
        let mut carried = state[1];
        let mut i = 0;
        while i < 24 {
            let lane = LANES[i];
            let next = state[lane];
            state[lane] = carried.rotate_left(ROTATIONS[i]);
            carried = next;
            i += 1;
        }
        let mut y = 0;
        while y < 25 {
            let row = [state[y], state[y + 1], state[y + 2], state[y + 3], state[y + 4]];
            let mut x = 0;
            while x < 5 {
                state[y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                x += 1;
            }
            y += 5;
        }
        state[0] ^= ROUNDS[round];
        round += 1;
    }
}

/// A hash in progress, for input that comes in pieces.
pub struct Keccak {
    state: [u64; 25],
    block: [u8; RATE],
    used: usize,
}

impl Keccak {
    pub fn new() -> Keccak {
        Keccak { state: [0; 25], block: [0; RATE], used: 0 }
    }

    fn absorb(&mut self) {
        let mut lane = 0;
        while lane < RATE / 8 {
            let at = lane * 8;
            self.state[lane] ^= u64::from_le_bytes([
                self.block[at],
                self.block[at + 1],
                self.block[at + 2],
                self.block[at + 3],
                self.block[at + 4],
                self.block[at + 5],
                self.block[at + 6],
                self.block[at + 7],
            ]);
            lane += 1;
        }
        permute(&mut self.state);
        self.used = 0;
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.block[self.used] = *byte;
            self.used += 1;
            if self.used == RATE {
                self.absorb();
            }
        }
    }

    pub fn finish(mut self) -> [u8; 32] {
        let mut i = self.used;
        while i < RATE {
            self.block[i] = 0;
            i += 1;
        }
        self.block[self.used] ^= 0x01;
        self.block[RATE - 1] ^= 0x80;
        self.absorb();
        let mut out = [0u8; 32];
        let mut lane = 0;
        while lane < 4 {
            let bytes = self.state[lane].to_le_bytes();
            let mut i = 0;
            while i < 8 {
                out[lane * 8 + i] = bytes[i];
                i += 1;
            }
            lane += 1;
        }
        out
    }
}

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Keccak::new();
    hash.update(bytes);
    hash.finish()
}
