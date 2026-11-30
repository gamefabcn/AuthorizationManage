//! Canonical binary encoding/decoding and armored text format for Aegis Licenses.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub const LICENSE_MAGIC: [u8; 4] = *b"AEG1";
pub const LICENSE_VERSION: u16 = 1;
pub const SIGNING_DOMAIN: &[u8] = b"AEGIS-LICENSE-V1";

const ARMOR_BEGIN: &str = "-----BEGIN AEGIS LICENSE-----";
const ARMOR_END: &str = "-----END AEGIS LICENSE-----";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LicensePayload {
    pub version: u16,
    pub license_id: u64,
    pub product_id: String,
    pub licensee: String,
    pub issued_at: u64,
    pub not_before: u64,
    /// `0` means perpetual (never expires).
    pub expires_at: u64,
    pub max_seats: u32,
    /// 64-bit application-defined feature bitmask.
    pub features: u64,
    /// Optional SHA-256 hardware fingerprint binding.
    pub hwid: Option<[u8; 32]>,
    /// Optional custom key-value metadata pairs.
    pub metadata: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLicense {
    pub payload: LicensePayload,
    pub payload_bytes: Vec<u8>,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    InvalidBase64,
    InvalidMagic,
    UnsupportedVersion(u16),
    Truncated,
    InvalidUtf8,
    TrailingBytes,
    FieldTooLong(&'static str),
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CodecError::InvalidBase64 => write!(f, "invalid base64 license data"),
            CodecError::InvalidMagic => write!(f, "invalid license magic (expected AEG1)"),
            CodecError::UnsupportedVersion(v) => write!(f, "unsupported license version {}", v),
            CodecError::Truncated => write!(f, "truncated license binary structure"),
            CodecError::InvalidUtf8 => write!(f, "invalid UTF-8 string in license payload"),
            CodecError::TrailingBytes => write!(f, "unexpected trailing bytes in license"),
            CodecError::FieldTooLong(name) => write!(f, "field '{}' exceeds length limit", name),
        }
    }
}

impl std::error::Error for CodecError {}

impl LicensePayload {
    /// Deterministically encodes the payload into canonical little-endian binary bytes.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.license_id.to_le_bytes());
        write_str(&mut out, &self.product_id, "product_id")?;
        write_str(&mut out, &self.licensee, "licensee")?;
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.not_before.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.extend_from_slice(&self.max_seats.to_le_bytes());
        out.extend_from_slice(&self.features.to_le_bytes());

        match &self.hwid {
            Some(hw) => {
                out.push(1);
                out.extend_from_slice(hw);
            }
            None => out.push(0),
        }

        if self.metadata.len() > u16::MAX as usize {
            return Err(CodecError::FieldTooLong("metadata"));
        }
        out.extend_from_slice(&(self.metadata.len() as u16).to_le_bytes());
        for (k, v) in &self.metadata {
            write_str(&mut out, k, "metadata.key")?;
            write_str(&mut out, v, "metadata.value")?;
        }

        Ok(out)
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut cur = 0usize;
        let version = read_u16(bytes, &mut cur)?;
        if version != LICENSE_VERSION {
            return Err(CodecError::UnsupportedVersion(version));
        }
        let license_id = read_u64(bytes, &mut cur)?;
        let product_id = read_str(bytes, &mut cur)?;
        let licensee = read_str(bytes, &mut cur)?;
        let issued_at = read_u64(bytes, &mut cur)?;
        let not_before = read_u64(bytes, &mut cur)?;
        let expires_at = read_u64(bytes, &mut cur)?;
        let max_seats = read_u32(bytes, &mut cur)?;
        let features = read_u64(bytes, &mut cur)?;

        let has_hwid = read_u8(bytes, &mut cur)?;
        let hwid = match has_hwid {
            0 => None,
            1 => {
                let slice = read_bytes(bytes, &mut cur, 32)?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(slice);
                Some(arr)
            }
            _ => return Err(CodecError::InvalidMagic),
        };

        let meta_count = read_u16(bytes, &mut cur)? as usize;
        let mut metadata = Vec::with_capacity(meta_count);
        for _ in 0..meta_count {
            let k = read_str(bytes, &mut cur)?;
            let v = read_str(bytes, &mut cur)?;
            metadata.push((k, v));
        }

        if cur != bytes.len() {
            return Err(CodecError::TrailingBytes);
        }

        Ok(LicensePayload {
            version,
            license_id,
            product_id,
            licensee,
            issued_at,
            not_before,
            expires_at,
            max_seats,
            features,
            hwid,
            metadata,
        })
    }

    /// Returns true if `expires_at == 0`.
    pub fn is_perpetual(&self) -> bool {
        self.expires_at == 0
    }

    /// Returns true if all bits in `feature_mask` are enabled.
    pub fn has_features(&self, feature_mask: u64) -> bool {
        (self.features & feature_mask) == feature_mask
    }

    /// Returns remaining valid seconds relative to `now_unix`, or `None` if perpetual.
    pub fn remaining_seconds(&self, now_unix: u64) -> Option<u64> {
        if self.expires_at == 0 {
            None
        } else {
            Some(self.expires_at.saturating_sub(now_unix))
        }
    }
}

impl SignedLicense {
    /// Serializes to binary wire format: `MAGIC (4) | payload_len (u32 LE) | payload | sig (64)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 4 + self.payload_bytes.len() + 64);
        out.extend_from_slice(&LICENSE_MAGIC);
        out.extend_from_slice(&(self.payload_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload_bytes);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses binary wire format (does NOT verify cryptographic signature).
    pub fn from_bytes(raw: &[u8]) -> Result<Self, CodecError> {
        let mut cur = 0usize;
        let magic = read_bytes(raw, &mut cur, 4)?;
        if magic != LICENSE_MAGIC {
            return Err(CodecError::InvalidMagic);
        }
        let payload_len = read_u32(raw, &mut cur)? as usize;
        let payload_slice = read_bytes(raw, &mut cur, payload_len)?;
        let sig_slice = read_bytes(raw, &mut cur, 64)?;
        if cur != raw.len() {
            return Err(CodecError::TrailingBytes);
        }

        let payload = LicensePayload::decode_canonical(payload_slice)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig_slice);

        Ok(SignedLicense {
            payload,
            payload_bytes: payload_slice.to_vec(),
            signature,
        })
    }

    /// Encodes as human-readable PEM-style armored license text.
    pub fn to_armored(&self) -> String {
        let b64 = STANDARD.encode(self.to_bytes());
        let mut out = String::with_capacity(b64.len() + 80);
        out.push_str(ARMOR_BEGIN);
        out.push('\n');
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(ARMOR_END);
        out.push('\n');
        out
    }

    /// Decodes from either PEM-style armored text or raw Base64 string.
    pub fn from_armored(text: &str) -> Result<Self, CodecError> {
        let mut b64 = String::with_capacity(text.len());
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == ARMOR_BEGIN || trimmed == ARMOR_END {
                continue;
            }
            b64.push_str(trimmed);
        }
        let raw = STANDARD.decode(b64.as_bytes()).map_err(|_| CodecError::InvalidBase64)?;
        Self::from_bytes(&raw)
    }
}

/// Builds the domain-separated signing message for Ed25519 sign/verify.
pub fn build_signing_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
}

fn write_str(out: &mut Vec<u8>, s: &str, name: &'static str) -> Result<(), CodecError> {
    if s.len() > u16::MAX as usize {
        return Err(CodecError::FieldTooLong(name));
    }
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_bytes<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], CodecError> {
    if buf.len().saturating_sub(*cur) < n {
        return Err(CodecError::Truncated);
    }
    let slice = &buf[*cur..*cur + n];
    *cur += n;
    Ok(slice)
}

fn read_u8(buf: &[u8], cur: &mut usize) -> Result<u8, CodecError> {
    Ok(read_bytes(buf, cur, 1)?[0])
}

fn read_u16(buf: &[u8], cur: &mut usize) -> Result<u16, CodecError> {
    let b = read_bytes(buf, cur, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32, CodecError> {
    let b = read_bytes(buf, cur, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(buf: &[u8], cur: &mut usize) -> Result<u64, CodecError> {
    let b = read_bytes(buf, cur, 8)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_str(buf: &[u8], cur: &mut usize) -> Result<String, CodecError> {
    let len = read_u16(buf, cur)? as usize;
    let slice = read_bytes(buf, cur, len)?;
    std::str::from_utf8(slice)
        .map(|s| s.to_owned())
        .map_err(|_| CodecError::InvalidUtf8)
}
