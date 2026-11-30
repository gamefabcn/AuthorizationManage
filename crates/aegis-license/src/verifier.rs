//! Ed25519 key generation, license issuer (vendor-side), and license verifier (client-side).

use crate::format::{build_signing_message, CodecError, LicensePayload, SignedLicense};
use crate::hwid::Hwid;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct VendorKeyPair {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl VendorKeyPair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn from_private_bytes(bytes: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(bytes);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn private_key_base64(&self) -> String {
        STANDARD.encode(self.signing_key.to_bytes())
    }

    pub fn public_key_base64(&self) -> String {
        STANDARD.encode(self.verifying_key.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// Signs a `LicensePayload` with domain-separated Ed25519.
    pub fn issue(&self, payload: LicensePayload) -> Result<SignedLicense, CodecError> {
        let payload_bytes = payload.encode_canonical()?;
        let msg = build_signing_message(&payload_bytes);
        let sig: Signature = self.signing_key.sign(&msg);
        Ok(SignedLicense {
            payload,
            payload_bytes,
            signature: sig.to_bytes(),
        })
    }
}

pub fn decode_key_32(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    // Accept either 64-char hex or standard base64
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("invalid hex key: {}", e))?;
        }
        return Ok(out);
    }
    let decoded = STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|e| format!("invalid base64 key: {}", e))?;
    if decoded.len() != 32 {
        return Err(format!(
            "expected 32-byte Ed25519 key, got {} bytes",
            decoded.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    Codec(CodecError),
    InvalidPublicKey,
    InvalidSignature,
    ProductMismatch { expected: String, actual: String },
    NotYetValid { not_before: u64, now: u64 },
    Expired { expires_at: u64, now: u64 },
    ClockRollback { last_seen: u64, now: u64 },
    HwidMismatch,
    Revoked { license_id: u64 },
    MissingFeatures { required: u64, actual: u64 },
}

impl std::fmt::Display for LicenseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LicenseError::Codec(e) => write!(f, "license format error: {}", e),
            LicenseError::InvalidPublicKey => write!(f, "invalid Ed25519 public key"),
            LicenseError::InvalidSignature => {
                write!(f, "invalid cryptographic signature (license tampered or wrong key)")
            }
            LicenseError::ProductMismatch { expected, actual } => write!(
                f,
                "product mismatch: expected '{}', license is for '{}'",
                expected, actual
            ),
            LicenseError::NotYetValid { not_before, now } => write!(
                f,
                "license not valid yet (not_before={}, now={})",
                not_before, now
            ),
            LicenseError::Expired { expires_at, now } => {
                write!(f, "license expired (expires_at={}, now={})", expires_at, now)
            }
            LicenseError::ClockRollback { last_seen, now } => write!(
                f,
                "system clock rollback detected (last_seen={}, now={})",
                last_seen, now
            ),
            LicenseError::HwidMismatch => {
                write!(f, "hardware fingerprint (HWID) does not match this machine")
            }
            LicenseError::Revoked { license_id } => {
                write!(f, "license #{} has been revoked", license_id)
            }
            LicenseError::MissingFeatures { required, actual } => write!(
                f,
                "missing required feature flags (required={:#x}, actual={:#x})",
                required, actual
            ),
        }
    }
}

impl std::error::Error for LicenseError {}

impl From<CodecError> for LicenseError {
    fn from(e: CodecError) -> Self {
        LicenseError::Codec(e)
    }
}

/// Client-side license verification policy builder.
pub struct LicenseVerifier {
    public_key: [u8; 32],
    expected_product: String,
    expected_hwid: Option<Hwid>,
    /// Minimum matching hardware components out of 4 (`4` = strict exact match, `3` = 3-of-4 tolerant).
    hwid_min_matches: u8,
    current_time: Option<u64>,
    last_seen_time: Option<u64>,
    required_features: u64,
    revoked_ids: HashSet<u64>,
}

impl LicenseVerifier {
    pub fn new(public_key: [u8; 32], expected_product: impl Into<String>) -> Self {
        Self {
            public_key,
            expected_product: expected_product.into(),
            expected_hwid: None,
            hwid_min_matches: crate::hwid::HWID_COMPONENT_COUNT,
            current_time: None,
            last_seen_time: None,
            required_features: 0,
            revoked_ids: HashSet::new(),
        }
    }

    pub fn with_expected_hwid(mut self, hwid: Hwid) -> Self {
        self.expected_hwid = Some(hwid);
        self
    }

    /// Configures multi-component HWID match tolerance (`4` = exact, `3` = tolerate 1 replaced hardware part).
    pub fn with_hwid_min_matches(mut self, min_matches: u8) -> Self {
        self.hwid_min_matches = min_matches.clamp(1, crate::hwid::HWID_COMPONENT_COUNT);
        self
    }

    pub fn with_current_time(mut self, now_unix: u64) -> Self {
        self.current_time = Some(now_unix);
        self
    }

    /// Enables anti-clock-rollback checking against a persisted high-water timestamp.
    pub fn with_last_seen_time(mut self, last_seen_unix: u64) -> Self {
        self.last_seen_time = Some(last_seen_unix);
        self
    }

    pub fn require_features(mut self, feature_mask: u64) -> Self {
        self.required_features = feature_mask;
        self
    }

    pub fn with_revoked_ids<I: IntoIterator<Item = u64>>(mut self, ids: I) -> Self {
        self.revoked_ids.extend(ids);
        self
    }

    /// Verifies a `SignedCrl` against this verifier's Ed25519 public key (and optional
    /// monotonic `min_sequence`) and merges all revoked license IDs into the verifier.
    pub fn with_signed_crl(
        mut self,
        crl: &crate::crl::SignedCrl,
        min_sequence: Option<u64>,
    ) -> Result<Self, crate::crl::CrlError> {
        let verified = crl.verify(&self.public_key, min_sequence)?;
        self.revoked_ids.extend(verified.revoked_ids.iter().copied());
        Ok(self)
    }

    pub fn verify_armored(&self, armored: &str) -> Result<LicensePayload, LicenseError> {
        let signed = SignedLicense::from_armored(armored)?;
        self.verify_signed(&signed)
    }

    pub fn verify_bytes(&self, raw: &[u8]) -> Result<LicensePayload, LicenseError> {
        let signed = SignedLicense::from_bytes(raw)?;
        self.verify_signed(&signed)
    }

    pub fn verify_signed(&self, signed: &SignedLicense) -> Result<LicensePayload, LicenseError> {
        // 1. Cryptographic signature verification first (constant-time Ed25519)
        let vk = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| LicenseError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&signed.signature);
        let msg = build_signing_message(&signed.payload_bytes);
        vk.verify(&msg, &sig)
            .map_err(|_| LicenseError::InvalidSignature)?;

        let p = &signed.payload;

        // 2. Revocation check
        if self.revoked_ids.contains(&p.license_id) {
            return Err(LicenseError::Revoked {
                license_id: p.license_id,
            });
        }

        // 3. Product binding
        if p.product_id != self.expected_product {
            return Err(LicenseError::ProductMismatch {
                expected: self.expected_product.clone(),
                actual: p.product_id.clone(),
            });
        }

        // 4. Time window & anti-clock-rollback
        let now = self.current_time.unwrap_or_else(current_unix_timestamp);
        if let Some(last_seen) = self.last_seen_time {
            if now < last_seen {
                return Err(LicenseError::ClockRollback { last_seen, now });
            }
        }
        if p.not_before != 0 && now < p.not_before {
            return Err(LicenseError::NotYetValid {
                not_before: p.not_before,
                now,
            });
        }
        if p.expires_at != 0 && now > p.expires_at {
            return Err(LicenseError::Expired {
                expires_at: p.expires_at,
                now,
            });
        }

        // 5. HWID binding (enforced whenever the license carries an HWID; supports 1..=4 component tolerance)
        if let Some(bound_hwid) = p.hwid {
            let local = self
                .expected_hwid
                .unwrap_or_else(crate::hwid::collect_local_hwid);
            if !Hwid(bound_hwid).matches_with_tolerance(&local, self.hwid_min_matches) {
                return Err(LicenseError::HwidMismatch);
            }
        }

        // 6. Required feature bitmask
        if !p.has_features(self.required_features) {
            return Err(LicenseError::MissingFeatures {
                required: self.required_features,
                actual: p.features,
            });
        }

        Ok(p.clone())
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
