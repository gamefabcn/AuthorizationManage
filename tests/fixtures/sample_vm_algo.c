#include <windows.h>
#include <stdint.h>
#include "aegis_sdk.h"

/*
 * Self-contained Windows x64 algorithm compiled into a DLL for testing
 * aegis-pack vm-compile --obfuscate + aegis-pack vm-run end-to-end equivalence.
 * Calling convention (Win64): RCX = input, RDX = rounds -> RAX = result.
 */
__declspec(dllexport)
uint32_t aegis_token_derive(uint32_t input, uint32_t rounds) {
    uint32_t acc;
    AEGIS_VM_START();
    __asm__ __volatile__("" : "+c"(input), "+d"(rounds) :: "memory");
    acc = input ^ 0xA5A55A5Au;
    for (uint32_t i = 0; i < rounds; ++i) {
        uint32_t rot = (acc << 7) | (acc >> 25);
        uint32_t alt = (acc >> 3) ^ 0x13579BDFu;
        acc = (i & 1u) ? (rot + alt) : (rot ^ alt);
        acc = ~acc + (i * 31u);
    }
    __asm__ __volatile__("" : "+a"(acc) :: "memory");
    AEGIS_VM_END();
    return acc;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
