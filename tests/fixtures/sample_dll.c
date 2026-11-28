#include <windows.h>
#include <stdint.h>
#include "aegis_sdk.h"

__declspec(dllexport)
uint32_t aegis_mix_key(uint32_t a, uint32_t b) {
    uint32_t res = a;
    AEGIS_VM_START();
    res = (res + b) ^ 0xDEADBEEFu;
    res = (res << 5) + (res >> 3);
    AEGIS_VM_END();
    return res;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
