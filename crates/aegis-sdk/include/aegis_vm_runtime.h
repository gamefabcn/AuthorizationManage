#ifndef AEGIS_VM_RUNTIME_H
#define AEGIS_VM_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_VM_OK               0
#define AEGIS_VM_ERR_NULL_ARG    -1
#define AEGIS_VM_ERR_BAD_PACKAGE -2
#define AEGIS_VM_ERR_EXEC_FAILED -3

/**
 * Executes a compiled `.avm` encrypted VM bytecode package using Windows x64 calling convention
 * arguments (RCX=arg0, RDX=arg1, R8=arg2, R9=arg3) and writes the resulting RAX to `*out_rax`.
 */
int32_t aegis_vm_run_u64(
    const uint8_t *pkg_bytes,
    size_t pkg_len,
    const uint8_t key_32[32],
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2,
    uint64_t arg3,
    uint64_t *out_rax
);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_VM_RUNTIME_H */
