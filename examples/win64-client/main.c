/*
 * Aegis Windows x64 Client Integration Example
 *
 * Demonstrates combining:
 *   1) aegis_license.dll    — HWID collection + Ed25519 offline license verification
 *   2) aegis_vm_runtime.dll — Executing an obfuscated .avm bytecode algorithm
 *
 * Usage:
 *   win64_client.exe --hwid
 *   win64_client.exe <pubkey_hex_file> <product_id> <license.lic> <algo.avm> <vm_key_hex_file>
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "aegis_license.h"
#include "aegis_vm_runtime.h"

static uint8_t *read_entire_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);

    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    if (out_len) *out_len = n;
    return buf;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int read_hex_32(const char *path, uint8_t out[32]) {
    size_t len = 0;
    uint8_t *raw = read_entire_file(path, &len);
    if (!raw) return -1;

    size_t count = 0;
    int hi = -1;
    for (size_t i = 0; i < len && count < 32; ++i) {
        int nib = hex_nibble((char)raw[i]);
        if (nib < 0) continue;
        if (hi < 0) {
            hi = nib;
        } else {
            out[count++] = (uint8_t)((hi << 4) | nib);
            hi = -1;
        }
    }
    free(raw);
    return (count == 32) ? 0 : -1;
}

static void print_hwid(const uint8_t hwid[32]) {
    for (int i = 0; i < 32; ++i) {
        if (i > 0 && (i % 4) == 0) putchar('-');
        printf("%02x", hwid[i]);
    }
    putchar('\n');
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--hwid") == 0) {
        uint8_t hwid[32];
        if (aegis_get_local_hwid(hwid) != AEGIS_LIC_OK) {
            fprintf(stderr, "Failed to collect local HWID.\n");
            return 1;
        }
        printf("Local HWID: ");
        print_hwid(hwid);
        return 0;
    }

    if (argc < 6) {
        fprintf(stderr, "Usage:\n");
        fprintf(stderr, "  %s --hwid\n", argv[0]);
        fprintf(stderr, "  %s <pubkey_hex_file> <product_id> <license.lic> <algo.avm> <vm_key_hex_file>\n", argv[0]);
        return 2;
    }

    const char *pubkey_path = argv[1];
    const char *product_id  = argv[2];
    const char *lic_path    = argv[3];
    const char *avm_path    = argv[4];
    const char *vmkey_path  = argv[5];

    uint8_t pubkey[32];
    if (read_hex_32(pubkey_path, pubkey) != 0) {
        fprintf(stderr, "Failed to read 32-byte hex public key from %s\n", pubkey_path);
        return 1;
    }

    size_t lic_len = 0;
    uint8_t *lic_text = read_entire_file(lic_path, &lic_len);
    if (!lic_text) {
        fprintf(stderr, "Failed to read license file %s\n", lic_path);
        return 1;
    }

    /* Step 1: Verify Ed25519 signature, product ID, HWID, expiration, and feature bit 0x1 */
    AegisLicenseInfoC info;
    memset(&info, 0, sizeof(info));
    int32_t rc = aegis_verify_license(
        pubkey,
        product_id,
        (const char *)lic_text,
        0x1ULL, /* Require Core feature flag */
        0ULL,   /* Replace with persisted high-water timestamp in production */
        &info
    );
    free(lic_text);

    if (rc != AEGIS_LIC_OK) {
        fprintf(stderr, "[DENIED] License verification failed (code=%d)\n", rc);
        return 10;
    }

    printf("[OK] License #%llu verified (seats=%u, features=0x%llx)\n",
           (unsigned long long)info.license_id,
           info.max_seats,
           (unsigned long long)info.features);

    /* Step 2: Execute protected obfuscated .avm core algorithm via aegis_vm_runtime.dll */
    uint8_t vm_key[32];
    if (read_hex_32(vmkey_path, vm_key) != 0) {
        fprintf(stderr, "Failed to read 32-byte hex VM key from %s\n", vmkey_path);
        return 1;
    }

    size_t avm_len = 0;
    uint8_t *avm_bytes = read_entire_file(avm_path, &avm_len);
    if (!avm_bytes) {
        fprintf(stderr, "Failed to read AVM package %s\n", avm_path);
        return 1;
    }

    uint64_t rax = 0;
    int32_t vm_rc = aegis_vm_run_u64(
        avm_bytes,
        avm_len,
        vm_key,
        0x12345678ULL, /* arg0 (RCX) */
        16ULL,         /* arg1 (RDX) */
        0ULL,
        0ULL,
        &rax
    );
    free(avm_bytes);

    if (vm_rc != AEGIS_VM_OK) {
        fprintf(stderr, "[ERROR] VM execution failed (code=%d)\n", vm_rc);
        return 11;
    }

    printf("[OK] Protected VM result (RAX) = 0x%016llx (%llu)\n",
           (unsigned long long)rax,
           (unsigned long long)rax);
    return 0;
}
