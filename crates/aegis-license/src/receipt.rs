//! Challenge-Response Ed25519 Signed Online Receipt (`ARC1`) with optional session-bound VM key delivery.
//!
//! Prevents fake local mock servers, replay attacks, and static client `if`-patch bypasses:
//! - Client sends a fresh 16-byte random `client_nonce` to `/api/v1/client/activate` or `/heartbeat`.
//! - Server signs `(version, license_id, product_id, hwid, features, server_time, lease_expires_at,
//!   client_nonce, optional masked_vm_key)` with the vendor Ed25519 private key.
//! - If a product `.avm` key is configured on the server, it is masked with
//!   `SHA-256("AEGIS-VMKEY-MASK-V1" || hwid || client_nonce || license_id_le || product_id)`
//!   so the client recovers the VM decryption key only in RAM after verifying the receipt signature.

use crate::verifier::{current_unix_timestamp, VendorKeyPair};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub const RECEIPT_MAGIC: [u8; 4] = *b"ARC1";
pub const RECEIPT_VERSION: u16 = 1;
pub const RECEIPT_SIGNING_DOMAIN: &[u8] = b"AEGIS-RECEIPT-V1";
const VMKEY_MASK_DOMAIN: &[u8] = b"AEGIS-VMKEY-MASK-V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptPayload {
    pub version: u16,
    pub license_id: u64,
    pub product_id: String,
    pub hwid: [u8; 32],
    pub features: u64,
    pub server_time: u64,
    pub lease_expires_at: u64,
    pub client_nonce: [u8; 16],
    /// Optional 32-byte VM key masked with per-session keystream (only unmasked after Ed25519 verify).
    pub masked_vm_key: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedReceipt {
    pub payload: ReceiptPayload,
    pub payload_bytes: Vec<u8>,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    InvalidBase64,
    InvalidMagic,
    UnsupportedVersion(u16),
    Truncated,
    InvalidUtf8,
    TrailingBytes,
    InvalidPublicKey,
    InvalidSignature,
    ProductMismatch,
    HwidMismatch,
    NonceMismatch,
    LeaseExpired { lease_expires_at: u64, now: u64 },
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiptError::InvalidBase64 => write!(f, "invalid base64 receipt"),
            ReceiptError::InvalidMagic => write!(f, "invalid receipt magic (expected ARC1)"),
            ReceiptError::UnsupportedVersion(v) => write!(f, "unsupported receipt version {}", v),
            ReceiptError::Truncated => write!(f, "truncated receipt"),
            ReceiptError::InvalidUtf8 => write!(f, "invalid UTF-8 in receipt"),
            ReceiptError::TrailingBytes => write!(f, "unexpected trailing bytes in receipt"),
            ReceiptError::InvalidPublicKey => write!(f, "invalid Ed25519 public key"),
            ReceiptError::InvalidSignature => write!(f, "invalid Ed25519 receipt signature"),
            ReceiptError::ProductMismatch => write!(f, "receipt product_id mismatch"),
            ReceiptError::HwidMismatch => write!(f, "receipt HWID mismatch"),
            ReceiptError::NonceMismatch => write!(f, "receipt client_nonce mismatch (possible replay)"),
            ReceiptError::LeaseExpired {
                lease_expires_at,
                now,
            } => write!(
                f,
                "online receipt lease expired (lease_expires_at={}, now={})",
                lease_expires_at, now
            ),
        }
    }
}

impl std::error::Error for ReceiptError {}

/// Derives a 32-byte per-session mask bound to `(hwid, client_nonce, license_id, product_id)`.
pub fn derive_vm_key_mask(
    hwid: &[u8; 32],
    client_nonce: &[u8; 16],
    license_id: u64,
    product_id: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(VMKEY_MASK_DOMAIN);
    h.update(hwid);
    h.update(client_nonce);
    h.update(license_id.to_le_bytes());
    h.update(product_id.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn xor_key_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

impl ReceiptPayload {
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.product_id.len());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.license_id.to_le_bytes());
        out.extend_from_slice(&(self.product_id.len() as u16).to_le_bytes());
        out.extend_from_slice(self.product_id.as_bytes());
        out.extend_from_slice(&self.hwid);
        out.extend_from_slice(&self.features.to_le_bytes());
        out.extend_from_slice(&self.server_time.to_le_bytes());
        out.extend_from_slice(&self.lease_expires_at.to_le_bytes());
        out.extend_from_slice(&self.client_nonce);
        match &self.masked_vm_key {
            Some(k) => {
                out.push(1);
                out.extend_from_slice(k);
            }
            None => out.push(0),
        }
        out
    }

    pub fn decode_canonical(buf: &[u8]) -> Result<Self, ReceiptError> {
        let mut cur = 0usize;
        let read = |n: usize, c: &mut usize| -> Result<&[u8], ReceiptError> {
            if buf.len().saturating_sub(*c) < n {
                return Err(ReceiptError::Truncated);
            }
            let s = &buf[*c..*c + n];
            *c += n;
            Ok(s)
        };

        let version = u16::from_le_bytes(read(2, &mut cur)?.try_into().unwrap());
        if version != RECEIPT_VERSION {
            return Err(ReceiptError::UnsupportedVersion(version));
        }
        let license_id = u64::from_le_bytes(read(8, &mut cur)?.try_into().unwrap());
        let prod_len = u16::from_le_bytes(read(2, &mut cur)?.try_into().unwrap()) as usize;
        let product_id = std::str::from_utf8(read(prod_len, &mut cur)?)
            .map_err(|_| ReceiptError::InvalidUtf8)?
            .to_owned();
        let mut hwid = [0u8; 32];
        hwid.copy_from_slice(read(32, &mut cur)?);
        let features = u64::from_le_bytes(read(8, &mut cur)?.try_into().unwrap());
        let server_time = u64::from_le_bytes(read(8, &mut cur)?.try_into().unwrap());
        let lease_expires_at = u64::from_le_bytes(read(8, &mut cur)?.try_into().unwrap());
        let mut client_nonce = [0u8; 16];
        client_nonce.copy_from_slice(read(16, &mut cur)?);
        let has_key = read(1, &mut cur)?[0];
        let masked_vm_key = match has_key {
            0 => None,
            1 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(read(32, &mut cur)?);
                Some(k)
            }
            _ => return Err(ReceiptError::InvalidMagic),
        };

        if cur != buf.len() {
            return Err(ReceiptError::TrailingBytes);
        }

        Ok(ReceiptPayload {
            version,
            license_id,
            product_id,
            hwid,
            features,
            server_time,
            lease_expires_at,
            client_nonce,
            masked_vm_key,
        })
    }

    /// Unmasks the delivered `.avm` decryption key (if present) using this session's binding parameters.
    pub fn unmask_vm_key(&self) -> Option<[u8; 32]> {
        let masked = self.masked_vm_key?;
        let mask = derive_vm_key_mask(
            &self.hwid,
            &self.client_nonce,
            self.license_id,
            &self.product_id,
        );
        Some(xor_key_32(&masked, &mask))
    }
}

impl SignedReceipt {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 4 + self.payload_bytes.len() + 64);
        out.extend_from_slice(&RECEIPT_MAGIC);
        out.extend_from_slice(&(self.payload_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload_bytes);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ReceiptError> {
        if raw.len() < 4 + 4 + 64 {
            return Err(ReceiptError::Truncated);
        }
        if raw[0..4] != RECEIPT_MAGIC {
            return Err(ReceiptError::InvalidMagic);
        }
        let len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let total = 8usize
            .checked_add(len)
            .and_then(|v| v.checked_add(64))
            .ok_or(ReceiptError::Truncated)?;
        if raw.len() < total {
            return Err(ReceiptError::Truncated);
        }
        if raw.len() > total {
            return Err(ReceiptError::TrailingBytes);
        }
        let payload_slice = &raw[8..8 + len];
        let payload = ReceiptPayload::decode_canonical(payload_slice)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&raw[8 + len..total]);
        Ok(SignedReceipt {
            payload,
            payload_bytes: payload_slice.to_vec(),
            signature,
        })
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.to_bytes())
    }

    pub fn from_base64(s: &str) -> Result<Self, ReceiptError> {
        let raw = STANDARD
            .decode(s.trim().as_bytes())
            .map_err(|_| ReceiptError::InvalidBase64)?;
        Self::from_bytes(&raw)
    }

    /// Cryptographically verifies the receipt and checks `product_id`, `hwid`, `client_nonce`, and lease time.
    pub fn verify(
        &self,
        public_key: &[u8; 32],
        expected_product: &str,
        expected_hwid: &[u8; 32],
        expected_nonce: &[u8; 16],
        now_unix: Option<u64>,
    ) -> Result<&ReceiptPayload, ReceiptError> {
        let vk = VerifyingKey::from_bytes(public_key).map_err(|_| ReceiptError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let msg = build_receipt_signing_message(&self.payload_bytes);
        vk.verify(&msg, &sig)
            .map_err(|_| ReceiptError::InvalidSignature)?;

        let p = &self.payload;
        if p.product_id != expected_product {
            return Err(ReceiptError::ProductMismatch);
        }
        if &p.hwid != expected_hwid {
            return Err(ReceiptError::HwidMismatch);
        }
        if &p.client_nonce != expected_nonce {
            return Err(ReceiptError::NonceMismatch);
        }
        let now = now_unix.unwrap_or_else(current_unix_timestamp);
        if p.lease_expires_at != 0 && now > p.lease_expires_at {
            return Err(ReceiptError::LeaseExpired {
                lease_expires_at: p.lease_expires_at,
                now,
            });
        }

        Ok(p)
    }
}

impl VendorKeyPair {
    /// Issues a signed Challenge-Response receipt, optionally carrying a session-masked `.avm` key.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_receipt(
        &self,
        license_id: u64,
        product_id: String,
        hwid: [u8; 32],
        features: u64,
        server_time: u64,
        lease_expires_at: u64,
        client_nonce: [u8; 16],
        plain_vm_key: Option<[u8; 32]>,
    ) -> SignedReceipt {
        let masked_vm_key = plain_vm_key.map(|k| {
            let mask = derive_vm_key_mask(&hwid, &client_nonce, license_id, &product_id);
            xor_key_32(&k, &mask)
        });
        let payload = ReceiptPayload {
            version: RECEIPT_VERSION,
            license_id,
            product_id,
            hwid,
            features,
            server_time,
            lease_expires_at,
            client_nonce,
            masked_vm_key,
        };
        let payload_bytes = payload.encode_canonical();
        let msg = build_receipt_signing_message(&payload_bytes);
        let sig: Signature = self.signing_key.sign(&msg);
        SignedReceipt {
            payload,
            payload_bytes,
            signature: sig.to_bytes(),
        }
    }
}

/// Parses a 32-char hex string into a 16-byte client nonce.
pub fn parse_nonce_16(hex_str: &str) -> Result<[u8; 16], String> {
    let clean: String = hex_str
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if clean.len() != 32 {
        return Err(format!(
            "expected 32 hex characters for client_nonce, got {}",
            clean.len()
        ));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex byte in client_nonce at {}", i * 2))?;
    }
    Ok(out)
}

fn build_receipt_signing_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(RECEIPT_SIGNING_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
}
