//! Zero-allocation `#![no_std]` LZSS decompressor and host-side LZSS compressor.
//!
//! Stream format:
//! - Repeated chunks starting with 1 flag byte (8 bits, LSB first):
//!   - bit == 0: 1 literal byte follows
//!   - bit == 1: 2-byte match token `(u16 LE)`:
//!       - low 12 bits: `distance - 1` (distance in 1..=4096)
//!       - high 4 bits: `length - 3` (length in 3..=18)

const MAX_DISTANCE: usize = 4096;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 18;

/// Decompresses LZSS `input` into `output`. Returns the number of bytes written,
/// or `None` if the stream is malformed or overflows `output`.
pub fn lzss_decompress(input: &[u8], output: &mut [u8]) -> Option<usize> {
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    while in_pos < input.len() {
        let flags = input[in_pos];
        in_pos += 1;

        let mut bit = 0u8;
        while bit < 8 && in_pos < input.len() {
            if (flags & (1 << bit)) == 0 {
                if out_pos >= output.len() {
                    return None;
                }
                output[out_pos] = input[in_pos];
                in_pos += 1;
                out_pos += 1;
            } else {
                if in_pos + 1 >= input.len() {
                    return None;
                }
                let token = u16::from_le_bytes([input[in_pos], input[in_pos + 1]]);
                in_pos += 2;

                let distance = ((token & 0x0FFF) as usize) + 1;
                let length = ((token >> 12) as usize) + MIN_MATCH;

                if distance > out_pos || out_pos + length > output.len() {
                    return None;
                }
                let mut i = 0;
                while i < length {
                    output[out_pos] = output[out_pos - distance];
                    out_pos += 1;
                    i += 1;
                }
            }
            bit += 1;
        }
    }

    Some(out_pos)
}

#[cfg(feature = "alloc")]
pub fn lzss_compress(input: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;

    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    let mut pos = 0usize;

    // Simple hash table for fast 3-byte prefix lookup (4096 buckets)
    let mut head = alloc::vec![usize::MAX; 4096];

    while pos < input.len() {
        let flag_idx = out.len();
        out.push(0u8);
        let mut flags = 0u8;

        for bit in 0..8 {
            if pos >= input.len() {
                break;
            }

            let mut best_len = 0usize;
            let mut best_dist = 0usize;

            if pos + MIN_MATCH <= input.len() {
                let h = (((input[pos] as usize) << 4)
                    ^ ((input[pos + 1] as usize) << 2)
                    ^ (input[pos + 2] as usize))
                    & 0x0FFF;
                let cand = head[h];
                head[h] = pos;

                // Check hash hit and a bounded scan window for strong compression
                let window_start = pos.saturating_sub(MAX_DISTANCE);
                if cand != usize::MAX && cand >= window_start && cand < pos {
                    let max_l = (input.len() - pos).min(MAX_MATCH);
                    let mut l = 0;
                    while l < max_l && input[cand + l] == input[pos + l] {
                        l += 1;
                    }
                    if l >= MIN_MATCH {
                        best_len = l;
                        best_dist = pos - cand;
                    }
                }

                // Fallback short linear scan (up to 64 bytes back) if hash didn't find max match
                if best_len < MAX_MATCH {
                    let scan_start = pos.saturating_sub(64).max(window_start);
                    let mut c = pos;
                    while c > scan_start {
                        c -= 1;
                        if input[c] == input[pos] && input[c + 1] == input[pos + 1] {
                            let max_l = (input.len() - pos).min(MAX_MATCH);
                            let mut l = 2;
                            while l < max_l && input[c + l] == input[pos + l] {
                                l += 1;
                            }
                            if l >= MIN_MATCH && l > best_len {
                                best_len = l;
                                best_dist = pos - c;
                                if best_len == MAX_MATCH {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if best_len >= MIN_MATCH {
                flags |= 1 << bit;
                let token = (((best_len - MIN_MATCH) as u16) << 12) | ((best_dist - 1) as u16);
                out.extend_from_slice(&token.to_le_bytes());
                // Update hash entries for skipped positions
                for k in 1..best_len {
                    let p = pos + k;
                    if p + MIN_MATCH <= input.len() {
                        let h = (((input[p] as usize) << 4)
                            ^ ((input[p + 1] as usize) << 2)
                            ^ (input[p + 2] as usize))
                            & 0x0FFF;
                        head[h] = p;
                    }
                }
                pos += best_len;
            } else {
                out.push(input[pos]);
                pos += 1;
            }
        }
        out[flag_idx] = flags;
    }

    out
}
