#include <stdio.h>
#include <stdint.h>
#include "aegis_sdk.h"

__attribute__((noinline))
uint32_t protected_checksum(uint32_t seed, uint32_t rounds) {
    uint32_t acc = seed;
    uint32_t i = 0;
    AEGIS_VM_START();
    while (i < rounds) {
        acc = (acc ^ 0x5A3C19E7u) + (i * 17u);
        acc = (acc << 3) ^ (acc >> 5);
        i++;
    }
    AEGIS_VM_END();
    return acc;
}

int main(void) {
    uint32_t val = protected_checksum(0x12345678u, 10u);
    printf("sample_exe protected_checksum = 0x%08x\n", val);
    return 0;
}
