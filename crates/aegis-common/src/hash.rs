//! Hashing (FNV-1a for PEB API resolution) and CRC32 (integrity checking).

const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;
const FNV_PRIME: u32 = 0x0100_0193;

/// Case-sensitive FNV-1a 32-bit hash for ASCII API export names.
pub const fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash = FNV_OFFSET_BASIS;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
        i += 1;
    }
    hash
}

/// Case-insensitive FNV-1a 32-bit hash for ASCII DLL names.
pub const fn fnv1a_32_ci(bytes: &[u8]) -> u32 {
    let mut hash = FNV_OFFSET_BASIS;
    let mut i = 0;
    while i < bytes.len() {
        let mut b = bytes[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        hash ^= b as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
        i += 1;
    }
    hash
}

/// Case-insensitive FNV-1a 32-bit hash for UTF-16LE DLL names (from PEB LDR_DATA_TABLE_ENTRY).
pub fn fnv1a_32_utf16_ci(units: &[u16]) -> u32 {
    let mut hash = FNV_OFFSET_BASIS;
    for &u in units {
        let mut b = (u & 0xFF) as u8;
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        hash ^= b as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Standard IEEE 802.3 CRC32 without lookup table (tiny footprint for PIC stub).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
    }
    !crc
}
