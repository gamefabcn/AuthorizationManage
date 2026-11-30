pub mod crl;
pub mod ffi;
pub mod format;
pub mod hwid;
pub mod receipt;
pub mod verifier;

pub use crl::{CrlError, CrlPayload, SignedCrl, CRL_VERSION};
pub use format::{CodecError, LicensePayload, SignedLicense, LICENSE_VERSION};
pub use hwid::{collect_local_hwid, collect_local_signals, HardwareSignals, Hwid};
pub use receipt::{parse_nonce_16, ReceiptError, ReceiptPayload, SignedReceipt, RECEIPT_VERSION};
pub use verifier::{
    current_unix_timestamp, decode_key_32, LicenseError, LicenseVerifier, VendorKeyPair,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(hwid: Option<[u8; 32]>) -> LicensePayload {
        LicensePayload {
            version: LICENSE_VERSION,
            license_id: 10001,
            product_id: "com.acme.studio.x64".to_owned(),
            licensee: "Alice <alice@acme.com>".to_owned(),
            issued_at: 1_700_000_000,
            not_before: 1_700_000_000,
            expires_at: 1_731_536_000,
            max_seats: 5,
            features: 0b1011,
            hwid,
            metadata: vec![("tier".to_owned(), "enterprise".to_owned())],
        }
    }

    #[test]
    fn test_issue_armor_and_verify_ok() {
        let kp = VendorKeyPair::generate();
        let hw = Hwid::from_signals(&HardwareSignals {
            cpu_vendor: "GenuineIntel".into(),
            cpu_brand: "Xeon".into(),
            machine_id: "unit-test-guid-1".into(),
            hostname: "workstation-1".into(),
            ..Default::default()
        });

        let signed = kp.issue(sample_payload(Some(hw.0))).expect("issue failed");
        let armored = signed.to_armored();
        assert!(armored.contains("BEGIN AEGIS LICENSE"));

        let verified = LicenseVerifier::new(kp.public_key_bytes(), "com.acme.studio.x64")
            .with_expected_hwid(hw)
            .with_current_time(1_710_000_000)
            .with_last_seen_time(1_709_000_000)
            .require_features(0b0011)
            .verify_armored(&armored)
            .expect("verify failed");

        assert_eq!(verified.license_id, 10001);
        assert_eq!(verified.max_seats, 5);
        assert!(verified.has_features(0b1001));
        assert_eq!(verified.remaining_seconds(1_710_000_000), Some(21_536_000));
    }

    #[test]
    fn test_tampered_payload_rejected() {
        let kp = VendorKeyPair::generate();
        let signed = kp.issue(sample_payload(None)).unwrap();
        let mut raw = signed.to_bytes();
        // Flip 1 bit inside payload_bytes (after 8-byte header)
        raw[12] ^= 0x01;

        let err = LicenseVerifier::new(kp.public_key_bytes(), "com.acme.studio.x64")
            .with_current_time(1_710_000_000)
            .verify_bytes(&raw)
            .unwrap_err();
        assert_eq!(err, LicenseError::InvalidSignature);
    }

    #[test]
    fn test_expiration_rollback_hwid_revocation_and_features() {
        let kp = VendorKeyPair::generate();
        let hw_good = Hwid::from_signals(&HardwareSignals {
            cpu_vendor: "AuthenticAMD".into(),
            cpu_brand: "EPYC".into(),
            machine_id: "machine-A".into(),
            hostname: "host-A".into(),
            ..Default::default()
        });
        let hw_other = Hwid::from_signals(&HardwareSignals {
            cpu_vendor: "AuthenticAMD".into(),
            cpu_brand: "EPYC".into(),
            machine_id: "machine-B".into(),
            hostname: "host-B".into(),
            ..Default::default()
        });

        let signed = kp.issue(sample_payload(Some(hw_good.0))).unwrap();
        let pk = kp.public_key_bytes();

        // Expired
        assert!(matches!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_good)
                .with_current_time(1_800_000_000)
                .verify_signed(&signed),
            Err(LicenseError::Expired { .. })
        ));

        // Clock rollback
        assert!(matches!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_good)
                .with_current_time(1_710_000_000)
                .with_last_seen_time(1_710_000_500)
                .verify_signed(&signed),
            Err(LicenseError::ClockRollback { .. })
        ));

        // HWID mismatch
        assert_eq!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_other)
                .with_current_time(1_710_000_000)
                .verify_signed(&signed),
            Err(LicenseError::HwidMismatch)
        );

        // Revoked
        assert_eq!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_good)
                .with_current_time(1_710_000_000)
                .with_revoked_ids([10001])
                .verify_signed(&signed),
            Err(LicenseError::Revoked { license_id: 10001 })
        );

        // Missing feature bit
        assert!(matches!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_good)
                .with_current_time(1_710_000_000)
                .require_features(0b0100)
                .verify_signed(&signed),
            Err(LicenseError::MissingFeatures { .. })
        ));

        // Wrong product
        assert!(matches!(
            LicenseVerifier::new(pk, "com.other.app")
                .with_expected_hwid(hw_good)
                .with_current_time(1_710_000_000)
                .verify_signed(&signed),
            Err(LicenseError::ProductMismatch { .. })
        ));
    }

    #[test]
    fn test_hwid_hex_roundtrip_and_local_collection() {
        let local = collect_local_hwid();
        let text = local.to_display_string();
        let parsed = Hwid::parse_hex(&text).expect("parse_hex failed");
        assert_eq!(parsed, local);
    }

    #[test]
    fn test_signed_crl_and_verifier_integration() {
        let kp = VendorKeyPair::generate();
        let pk = kp.public_key_bytes();
        let signed_lic = kp.issue(sample_payload(None)).unwrap();

        let crl = kp.issue_crl(5, 1_710_000_000, 1_710_086_400, vec![10002, 10001, 10001]);
        let armored = crl.to_armored();
        let decoded = SignedCrl::from_armored(&armored).expect("CRL decode failed");
        assert_eq!(decoded.payload.revoked_ids, vec![10001, 10002]);

        // Sequence rollback rejected
        assert!(matches!(
            decoded.verify(&pk, Some(6)),
            Err(CrlError::SequenceRollback { .. })
        ));

        // Tampered CRL rejected
        let mut raw = crl.to_bytes();
        raw[10] ^= 0xFF;
        let bad_crl = SignedCrl::from_bytes(&raw).unwrap();
        assert_eq!(bad_crl.verify(&pk, None), Err(CrlError::InvalidSignature));

        // Valid CRL blocks revoked license #10001 in LicenseVerifier
        let verifier = LicenseVerifier::new(pk, "com.acme.studio.x64")
            .with_current_time(1_710_000_000)
            .with_signed_crl(&decoded, Some(5))
            .expect("valid CRL should load");
        assert_eq!(
            verifier.verify_signed(&signed_lic),
            Err(LicenseError::Revoked { license_id: 10001 })
        );
    }

    #[test]
    fn test_signed_receipt_challenge_response_and_vm_key_delivery() {
        let kp = VendorKeyPair::generate();
        let pk = kp.public_key_bytes();
        let hw = [0xABu8; 32];
        let nonce = [0x11u8; 16];
        let wrong_nonce = [0x22u8; 16];
        let vm_key = [0x77u8; 32];

        let receipt = kp.issue_receipt(
            10001,
            "com.acme.studio.x64".into(),
            hw,
            0x0F,
            1_710_000_000,
            1_710_003_600,
            nonce,
            Some(vm_key),
        );
        let b64 = receipt.to_base64();
        let decoded = SignedReceipt::from_base64(&b64).expect("decode receipt failed");

        // Masked bytes on wire must NOT equal plaintext vm_key
        assert_ne!(decoded.payload.masked_vm_key.unwrap(), vm_key);

        // Valid verification recovers exact plaintext vm_key
        let verified = decoded
            .verify(&pk, "com.acme.studio.x64", &hw, &nonce, Some(1_710_001_000))
            .expect("valid receipt must verify");
        assert_eq!(verified.unmask_vm_key(), Some(vm_key));

        // Replay with wrong nonce rejected
        assert_eq!(
            decoded.verify(&pk, "com.acme.studio.x64", &hw, &wrong_nonce, Some(1_710_001_000)),
            Err(ReceiptError::NonceMismatch)
        );

        // Expired lease rejected
        assert!(matches!(
            decoded.verify(&pk, "com.acme.studio.x64", &hw, &nonce, Some(1_710_005_000)),
            Err(ReceiptError::LeaseExpired { .. })
        ));
    }

    #[test]
    fn test_hwid_multi_component_tolerance() {
        let kp = VendorKeyPair::generate();
        let pk = kp.public_key_bytes();

        let original_machine = HardwareSignals {
            cpu_vendor: "GenuineIntel".into(),
            cpu_brand: "Intel Core i9".into(),
            machine_id: "os-guid-1111".into(),
            board_uuid: "board-uuid-AAAA".into(),
            disk_serial: "DISK-0001".into(),
            hostname: "workstation".into(),
        };
        // Same PC after swapping SSD (3 of 4 components match)
        let upgraded_disk_machine = HardwareSignals {
            disk_serial: "DISK-NEW-9999".into(),
            ..original_machine.clone()
        };
        // Different PC (only same CPU model -> 1 of 4 components match)
        let different_machine = HardwareSignals {
            cpu_vendor: "GenuineIntel".into(),
            cpu_brand: "Intel Core i9".into(),
            machine_id: "os-guid-2222".into(),
            board_uuid: "board-uuid-BBBB".into(),
            disk_serial: "DISK-OTHER".into(),
            hostname: "other-pc".into(),
        };

        let hw_orig = Hwid::from_signals(&original_machine);
        let hw_upgraded = Hwid::from_signals(&upgraded_disk_machine);
        let hw_diff = Hwid::from_signals(&different_machine);

        assert_eq!(hw_orig.matching_components(&hw_upgraded), 3);
        assert_eq!(hw_orig.matching_components(&hw_diff), 1);

        let signed = kp.issue(sample_payload(Some(hw_orig.0))).unwrap();

        // Strict (4/4) rejects disk swap
        assert_eq!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_upgraded)
                .with_current_time(1_710_000_000)
                .verify_signed(&signed),
            Err(LicenseError::HwidMismatch)
        );

        // Tolerant (3/4) accepts single hardware swap, still rejects cloned/different machine
        assert!(LicenseVerifier::new(pk, "com.acme.studio.x64")
            .with_expected_hwid(hw_upgraded)
            .with_hwid_min_matches(3)
            .with_current_time(1_710_000_000)
            .verify_signed(&signed)
            .is_ok());

        assert_eq!(
            LicenseVerifier::new(pk, "com.acme.studio.x64")
                .with_expected_hwid(hw_diff)
                .with_hwid_min_matches(3)
                .with_current_time(1_710_000_000)
                .verify_signed(&signed),
            Err(LicenseError::HwidMismatch)
        );
    }
}
