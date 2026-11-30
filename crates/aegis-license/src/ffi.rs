//! C/C++ FFI entrypoints for linking `aegis-license` into Windows x64 C/C++ applications.

use crate::hwid::collect_local_hwid;
use crate::verifier::{LicenseError, LicenseVerifier};
use std::ffi::CStr;
use std::os::raw::c_char;

pub const AEGIS_LIC_OK: i32 = 0;
pub const AEGIS_LIC_ERR_NULL_ARG: i32 = -1;
pub const AEGIS_LIC_ERR_FORMAT: i32 = -2;
pub const AEGIS_LIC_ERR_SIGNATURE: i32 = -3;
pub const AEGIS_LIC_ERR_PRODUCT: i32 = -4;
pub const AEGIS_LIC_ERR_NOT_YET_VALID: i32 = -5;
pub const AEGIS_LIC_ERR_EXPIRED: i32 = -6;
pub const AEGIS_LIC_ERR_CLOCK_ROLLBACK: i32 = -7;
pub const AEGIS_LIC_ERR_HWID: i32 = -8;
pub const AEGIS_LIC_ERR_REVOKED: i32 = -9;
pub const AEGIS_LIC_ERR_FEATURES: i32 = -10;

#[repr(C)]
#[derive(Default)]
pub struct AegisLicenseInfoC {
    pub license_id: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_seats: u32,
    pub features: u64,
}

/// Writes the local machine's 32-byte SHA-256 HWID into `out_hwid_32`.
///
/// # Safety
/// `out_hwid_32` must point to at least 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn aegis_get_local_hwid(out_hwid_32: *mut u8) -> i32 {
    if out_hwid_32.is_null() {
        return AEGIS_LIC_ERR_NULL_ARG;
    }
    let hwid = collect_local_hwid();
    std::ptr::copy_nonoverlapping(hwid.0.as_ptr(), out_hwid_32, 32);
    AEGIS_LIC_OK
}

/// Verifies an armored UTF-8 license string against `pubkey_32` and `product_id` (strict 4/4 HWID).
///
/// # Safety
/// `pubkey_32` must point to 32 bytes; `product_id` and `armored_license` must be NUL-terminated UTF-8 strings.
/// `out_info` may be null if detailed metadata is not needed.
#[no_mangle]
pub unsafe extern "C" fn aegis_verify_license(
    pubkey_32: *const u8,
    product_id: *const c_char,
    armored_license: *const c_char,
    required_features: u64,
    last_seen_unix: u64,
    out_info: *mut AegisLicenseInfoC,
) -> i32 {
    aegis_verify_license_ex(
        pubkey_32,
        product_id,
        armored_license,
        required_features,
        last_seen_unix,
        crate::hwid::HWID_COMPONENT_COUNT,
        out_info,
    )
}

/// Extended license verification supporting component-level HWID tolerance (`hwid_min_matches`: 1..=4).
///
/// # Safety
/// Same pointer validity requirements as `aegis_verify_license`.
#[no_mangle]
pub unsafe extern "C" fn aegis_verify_license_ex(
    pubkey_32: *const u8,
    product_id: *const c_char,
    armored_license: *const c_char,
    required_features: u64,
    last_seen_unix: u64,
    hwid_min_matches: u8,
    out_info: *mut AegisLicenseInfoC,
) -> i32 {
    if pubkey_32.is_null() || product_id.is_null() || armored_license.is_null() {
        return AEGIS_LIC_ERR_NULL_ARG;
    }
    let mut pk = [0u8; 32];
    std::ptr::copy_nonoverlapping(pubkey_32, pk.as_mut_ptr(), 32);

    let Ok(prod) = CStr::from_ptr(product_id).to_str() else {
        return AEGIS_LIC_ERR_FORMAT;
    };
    let Ok(lic_text) = CStr::from_ptr(armored_license).to_str() else {
        return AEGIS_LIC_ERR_FORMAT;
    };

    let mut verifier = LicenseVerifier::new(pk, prod)
        .require_features(required_features)
        .with_hwid_min_matches(hwid_min_matches);
    if last_seen_unix > 0 {
        verifier = verifier.with_last_seen_time(last_seen_unix);
    }

    match verifier.verify_armored(lic_text) {
        Ok(payload) => {
            if !out_info.is_null() {
                *out_info = AegisLicenseInfoC {
                    license_id: payload.license_id,
                    issued_at: payload.issued_at,
                    expires_at: payload.expires_at,
                    max_seats: payload.max_seats,
                    features: payload.features,
                };
            }
            AEGIS_LIC_OK
        }
        Err(err) => match err {
            LicenseError::Codec(_) | LicenseError::InvalidPublicKey => AEGIS_LIC_ERR_FORMAT,
            LicenseError::InvalidSignature => AEGIS_LIC_ERR_SIGNATURE,
            LicenseError::ProductMismatch { .. } => AEGIS_LIC_ERR_PRODUCT,
            LicenseError::NotYetValid { .. } => AEGIS_LIC_ERR_NOT_YET_VALID,
            LicenseError::Expired { .. } => AEGIS_LIC_ERR_EXPIRED,
            LicenseError::ClockRollback { .. } => AEGIS_LIC_ERR_CLOCK_ROLLBACK,
            LicenseError::HwidMismatch => AEGIS_LIC_ERR_HWID,
            LicenseError::Revoked { .. } => AEGIS_LIC_ERR_REVOKED,
            LicenseError::MissingFeatures { .. } => AEGIS_LIC_ERR_FEATURES,
        },
    }
}

pub const AEGIS_LIC_ERR_NONCE: i32 = -11;
pub const AEGIS_LIC_ERR_LEASE_EXPIRED: i32 = -12;

/// Verifies an online Base64 Challenge-Response `SignedReceipt` (`ARC1`) against `pubkey_32`,
/// `product_id`, local machine HWID, and the client's 16-byte `expected_nonce_16`.
/// If the server embedded a session-masked VM key and `out_vm_key_32` is non-null, writes the
/// unmasked 32-byte `.avm` decryption key into `out_vm_key_32` and sets `*out_has_vm_key = 1`.
///
/// # Safety
/// Pointer arguments must be valid for their documented sizes (`out_vm_key_32`, `out_has_vm_key`,
/// `out_features`, and `out_lease_expires` may be null if unused).
#[no_mangle]
pub unsafe extern "C" fn aegis_verify_receipt(
    pubkey_32: *const u8,
    product_id: *const c_char,
    receipt_base64: *const c_char,
    expected_nonce_16: *const u8,
    out_features: *mut u64,
    out_lease_expires: *mut u64,
    out_vm_key_32: *mut u8,
    out_has_vm_key: *mut i32,
) -> i32 {
    if pubkey_32.is_null()
        || product_id.is_null()
        || receipt_base64.is_null()
        || expected_nonce_16.is_null()
    {
        return AEGIS_LIC_ERR_NULL_ARG;
    }

    let mut pk = [0u8; 32];
    std::ptr::copy_nonoverlapping(pubkey_32, pk.as_mut_ptr(), 32);
    let mut nonce = [0u8; 16];
    std::ptr::copy_nonoverlapping(expected_nonce_16, nonce.as_mut_ptr(), 16);

    let Ok(prod) = CStr::from_ptr(product_id).to_str() else {
        return AEGIS_LIC_ERR_FORMAT;
    };
    let Ok(b64) = CStr::from_ptr(receipt_base64).to_str() else {
        return AEGIS_LIC_ERR_FORMAT;
    };
    let Ok(receipt) = crate::receipt::SignedReceipt::from_base64(b64) else {
        return AEGIS_LIC_ERR_FORMAT;
    };

    let local_hwid = collect_local_hwid().0;
    match receipt.verify(&pk, prod, &local_hwid, &nonce, None) {
        Ok(payload) => {
            if !out_features.is_null() {
                *out_features = payload.features;
            }
            if !out_lease_expires.is_null() {
                *out_lease_expires = payload.lease_expires_at;
            }
            if let Some(vm_key) = payload.unmask_vm_key() {
                if !out_vm_key_32.is_null() {
                    std::ptr::copy_nonoverlapping(vm_key.as_ptr(), out_vm_key_32, 32);
                }
                if !out_has_vm_key.is_null() {
                    *out_has_vm_key = 1;
                }
            } else if !out_has_vm_key.is_null() {
                *out_has_vm_key = 0;
            }
            AEGIS_LIC_OK
        }
        Err(e) => match e {
            crate::receipt::ReceiptError::InvalidSignature => AEGIS_LIC_ERR_SIGNATURE,
            crate::receipt::ReceiptError::ProductMismatch => AEGIS_LIC_ERR_PRODUCT,
            crate::receipt::ReceiptError::HwidMismatch => AEGIS_LIC_ERR_HWID,
            crate::receipt::ReceiptError::NonceMismatch => AEGIS_LIC_ERR_NONCE,
            crate::receipt::ReceiptError::LeaseExpired { .. } => AEGIS_LIC_ERR_LEASE_EXPIRED,
            _ => AEGIS_LIC_ERR_FORMAT,
        },
    }
}
