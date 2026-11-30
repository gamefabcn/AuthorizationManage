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
 *
 * @param pubkey_32         32-byte Ed25519 public key.
 * @param product_id        NUL-terminated UTF-8 product ID.
 * @param armored_license   NUL-terminated armored or Base64 license text.
 * @param required_features Bitmask of feature flags that must be enabled (0 = none required).
 * @param last_seen_unix    High-water Unix timestamp for anti-clock-rollback (0 = disabled).
 * @param out_info          Optional output struct receiving verified license metadata.
 * @return AEGIS_LIC_OK (0) on success, or negative AEGIS_LIC_ERR_* code on failure.
 */
int32_t aegis_verify_license(
    const uint8_t pubkey_32[32],
    const char *product_id,
    const char *armored_license,
    uint64_t required_features,
    uint64_t last_seen_unix,
    AegisLicenseInfoC *out_info
);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_LICENSE_H */
