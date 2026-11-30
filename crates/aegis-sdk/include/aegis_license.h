#ifndef AEGIS_LICENSE_H
#define AEGIS_LICENSE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_LIC_OK                  0
#define AEGIS_LIC_ERR_NULL_ARG       -1
#define AEGIS_LIC_ERR_FORMAT         -2
#define AEGIS_LIC_ERR_SIGNATURE      -3
#define AEGIS_LIC_ERR_PRODUCT        -4
#define AEGIS_LIC_ERR_NOT_YET_VALID  -5
#define AEGIS_LIC_ERR_EXPIRED        -6
#define AEGIS_LIC_ERR_CLOCK_ROLLBACK -7
#define AEGIS_LIC_ERR_HWID           -8
#define AEGIS_LIC_ERR_REVOKED        -9
#define AEGIS_LIC_ERR_FEATURES       -10
#define AEGIS_LIC_ERR_NONCE          -11
#define AEGIS_LIC_ERR_LEASE_EXPIRED  -12

typedef struct AegisLicenseInfoC {
    uint64_t license_id;
    uint64_t issued_at;
    uint64_t expires_at;
    uint32_t max_seats;
    uint64_t features;
} AegisLicenseInfoC;

/**
 * Collects the local machine's 32-byte SHA-256 hardware fingerprint (HWID).
 * Returns AEGIS_LIC_OK on success.
 */
int32_t aegis_get_local_hwid(uint8_t out_hwid_32[32]);

/**
 * Verifies an armored UTF-8 Aegis License string against the embedded 32-byte Ed25519
 * public key and product identifier.
 */
int32_t aegis_verify_license(
    const uint8_t pubkey_32[32],
    const char *product_id,
    const char *armored_license,
    uint64_t required_features,
    uint64_t last_seen_unix,
    AegisLicenseInfoC *out_info
);

/**
 * Extended license verification with multi-dimensional HWID tolerance
 * (hwid_min_matches: 4 = exact match, 3 = tolerate 1 replaced hardware component).
 */
int32_t aegis_verify_license_ex(
    const uint8_t pubkey_32[32],
    const char *product_id,
    const char *armored_license,
    uint64_t required_features,
    uint64_t last_seen_unix,
    uint8_t hwid_min_matches,
    AegisLicenseInfoC *out_info
);

/**
 * Verifies a Base64 online Challenge-Response SignedReceipt (`ARC1`) returned by aegis-server.
 * Prevents local fake servers and replay attacks, and optionally unmasks the session-bound
 * 32-byte `.avm` decryption key into `out_vm_key_32` (`*out_has_vm_key = 1`).
 */
int32_t aegis_verify_receipt(
    const uint8_t pubkey_32[32],
    const char *product_id,
    const char *receipt_base64,
    const uint8_t expected_nonce_16[16],
    uint64_t *out_features,
    uint64_t *out_lease_expires,
    uint8_t out_vm_key_32[32],
    int32_t *out_has_vm_key
);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_LICENSE_H */
