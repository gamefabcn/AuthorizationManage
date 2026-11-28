//! Pure `#![no_std]` RFC 8439 ChaCha20 stream cipher (in-place encrypt/decrypt).

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline(always)]
fn read_le_u32(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        read_le_u32(&key[0..4]),
        read_le_u32(&key[4..8]),
        read_le_u32(&key[8..12]),
        read_le_u32(&key[12..16]),
        read_le_u32(&key[16..20]),
        read_le_u32(&key[20..24]),
        read_le_u32(&key[24..28]),
        read_le_u32(&key[28..32]),
        counter,
        read_le_u32(&nonce[0..4]),
        read_le_u32(&nonce[4..8]),
        read_le_u32(&nonce[8..12]),
    ];

    let initial = state;
    let mut round = 0;
    while round < 10 {
        // Column rounds
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
        round += 1;
    }

    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 16 {
        let word = state[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4] = word[0];
        out[i * 4 + 1] = word[1];
        out[i * 4 + 2] = word[2];
        out[i * 4 + 3] = word[3];
        i += 1;
    }
    out
}

/// Applies ChaCha20 keystream in-place (symmetric for encryption and decryption).
pub fn chacha20_apply(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, data: &mut [u8]) {
    let mut counter = initial_counter;
    let mut offset = 0;
    while offset < data.len() {
        let block = chacha20_block(key, counter, nonce);
        let remaining = data.len() - offset;
        let chunk = if remaining < 64 { remaining } else { 64 };
        let mut i = 0;
        while i < chunk {
            data[offset + i] ^= block[i];
            i += 1;
        }
        offset += chunk;
        counter = counter.wrapping_add(1);
    }
}
