//! Ed25519-signed Certificate/License Revocation List (Signed CRL) for offline & online clients.
//!
//! Binary wire format (`ACR1`):
//! `MAGIC(4) | payload_len(u32 LE) | payload | signature(64)`
//! where `payload = version(u16=1) | sequence(u64) | issued_at(u64) | next_update(u64) | count(u32) | ids(count * u64)`

use crate::verifier::{LicenseError, VendorKeyPair};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};

pub const CRL_MAGIC: [u8; 4] = *b"ACR1";
pub const CRL_VERSION: u16 = 1;
pub const CRL_SIGNING_DOMAIN: &[u8] = b"AEGIS-CRL-V1";

const CRL_ARMOR_BEGIN: &str = "-----BEGIN AEGIS CRL-----";
const CRL_ARMOR_END: &str = "-----END AEGIS CRL-----";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlPayload {
    pub version: u16,
    /// Monotonically increasing sequence number (prevents CRL rollback/downgrade).
    pub sequence: u64,
    pub issued_at: u64,
    pub next_update: u64,
    pub revoked_ids: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCrl {
    pub payload: CrlPayload,
    pub payload_bytes: Vec<u8>,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlError {
    InvalidBase64,
    InvalidMagic,
    UnsupportedVersion(u16),
    Truncated,
    TrailingBytes,
    InvalidPublicKey,
    InvalidSignature,
    SequenceRollback { min_sequence: u64, actual: u64 },
}

impl std::fmt::Display for CrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CrlError::InvalidBase64 => write!(f, "invalid base64 CRL data"),
            CrlError::InvalidMagic => write!(f, "invalid CRL magic (expected ACR1)"),
            CrlError::UnsupportedVersion(v) => write!(f, "unsupported CRL version {}", v),
            CrlError::Truncated => write!(f, "truncated CRL binary structure"),
            CrlError::TrailingBytes => write!(f, "unexpected trailing bytes in CRL"),
            CrlError::InvalidPublicKey => write!(f, "invalid Ed25519 public key"),
            CrlError::InvalidSignature => write!(f, "invalid CRL Ed25519 signature"),
            CrlError::SequenceRollback {
                min_sequence,
                actual,
            } => write!(
                f,
                "CRL sequence rollback detected (min_sequence={}, actual={})",
                min_sequence, actual
            ),
        }
    }
}

impl std::error::Error for CrlError {}

impl CrlPayload {
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut ids = self.revoked_ids.clone();
        ids.sort_unstable();
        ids.dedup();

        let mut out = Vec::with_capacity(2 + 8 + 8 + 8 + 4 + ids.len() * 8);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.next_update.to_le_bytes());
        out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for id in ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, CrlError> {
        if bytes.len() < 30 {
            return Err(CrlError::Truncated);
        }
        let version = u16::from_le_bytes([bytes[0], bytes[1]]);
        if version != CRL_VERSION {
            return Err(CrlError::UnsupportedVersion(version));
        }
        let sequence = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
        let issued_at = u64::from_le_bytes(bytes[10..18].try_into().unwrap());
        let next_update = u64::from_le_bytes(bytes[18..26].try_into().unwrap());
        let count = u32::from_le_bytes(bytes[26..30].try_into().unwrap()) as usize;

        let expected_len = 30usize
            .checked_add(count.checked_mul(8).ok_or(CrlError::Truncated)?)
            .ok_or(CrlError::Truncated)?;
        if bytes.len() < expected_len {
            return Err(CrlError::Truncated);
        }
        if bytes.len() > expected_len {
            return Err(CrlError::TrailingBytes);
        }

        let mut revoked_ids = Vec::with_capacity(count);
        for i in 0..count {
            let off = 30 + i * 8;
            revoked_ids.push(u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()));
        }

        Ok(CrlPayload {
            version,
            sequence,
            issued_at,
            next_update,
            revoked_ids,
        })
    }

    pub fn contains(&self, license_id: u64) -> bool {
        self.revoked_ids.contains(&license_id)
    }
}

impl SignedCrl {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 4 + self.payload_bytes.len() + 64);
        out.extend_from_slice(&CRL_MAGIC);
        out.extend_from_slice(&(self.payload_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload_bytes);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, CrlError> {
        if raw.len() < 4 + 4 + 64 {
            return Err(CrlError::Truncated);
        }
        if raw[0..4] != CRL_MAGIC {
            return Err(CrlError::InvalidMagic);
        }
        let payload_len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let total = 8usize
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(64))
            .ok_or(CrlError::Truncated)?;
        if raw.len() < total {
            return Err(CrlError::Truncated);
        }
        if raw.len() > total {
            return Err(CrlError::TrailingBytes);
        }

        let payload_slice = &raw[8..8 + payload_len];
        let payload = CrlPayload::decode_canonical(payload_slice)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&raw[8 + payload_len..total]);

        Ok(SignedCrl {
            payload,
            payload_bytes: payload_slice.to_vec(),
            signature,
        })
    }

    pub fn to_armored(&self) -> String {
        let b64 = STANDARD.encode(self.to_bytes());
        let mut out = String::with_capacity(b64.len() + 64);
        out.push_str(CRL_ARMOR_BEGIN);
        out.push('\n');
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(CRL_ARMOR_END);
        out.push('\n');
        out
    }

    pub fn from_armored(text: &str) -> Result<Self, CrlError> {
        let mut b64 = String::with_capacity(text.len());
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t == CRL_ARMOR_BEGIN || t == CRL_ARMOR_END {
                continue;
            }
            b64.push_str(t);
        }
        let raw = STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| CrlError::InvalidBase64)?;
        Self::from_bytes(&raw)
    }

    /// Verifies Ed25519 signature and optional minimum monotonic sequence number.
    pub fn verify(
        &self,
        public_key: &[u8; 32],
        min_sequence: Option<u64>,
    ) -> Result<&CrlPayload, CrlError> {
        let vk = VerifyingKey::from_bytes(public_key).map_err(|_| CrlError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let msg = build_crl_signing_message(&self.payload_bytes);
        vk.verify(&msg, &sig)
            .map_err(|_| CrlError::InvalidSignature)?;

        if let Some(min_seq) = min_sequence {
            if self.payload.sequence < min_seq {
                return Err(CrlError::SequenceRollback {
                    min_sequence: min_seq,
                    actual: self.payload.sequence,
                });
            }
        }
        Ok(&self.payload)
    }
}

impl VendorKeyPair {
    /// Signs a monotonic revocation list (`SignedCrl`) using the vendor Ed25519 private key.
    pub fn issue_crl(
        &self,
        sequence: u64,
        issued_at: u64,
        next_update: u64,
        mut revoked_ids: Vec<u64>,
    ) -> SignedCrl {
        revoked_ids.sort_unstable();
        revoked_ids.dedup();
        let payload = CrlPayload {
            version: CRL_VERSION,
            sequence,
            issued_at,
            next_update,
            revoked_ids,
        };
        let payload_bytes = payload.encode_canonical();
        let msg = build_crl_signing_message(&payload_bytes);
        let sig: Signature = self.signing_key.sign(&msg);
        SignedCrl {
            payload,
            payload_bytes,
            signature: sig.to_bytes(),
        }
    }
}

fn build_crl_signing_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CRL_SIGNING_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(CRL_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
}

impl From<CrlError> for LicenseError {
    fn from(_: CrlError) -> Self {
        LicenseError::InvalidSignature
    }
}
