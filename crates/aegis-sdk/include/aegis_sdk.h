#ifndef AEGIS_SDK_H
#define AEGIS_SDK_H

/*
 * Aegis Protector SDK Markers (x86-64)
 *
 * When unprotected, `0xEB 0x0E` (`jmp short +14`) safely skips the 14-byte ASCII signature.
 * When protected with `aegis-pack --vm`, the region between AEGIS_VM_START() and
 * AEGIS_VM_END() is lifted into randomized VM bytecode and replaced with a VM trampoline.
 */

#if defined(__GNUC__) || defined(__clang__)
#define AEGIS_VM_START()                         \
    __asm__ __volatile__(                        \
        ".byte 0xEB, 0x0E\n\t"                   \
        ".ascii \"AEGIS_VM_START\"\n\t"          \
        ::: "memory")

#define AEGIS_VM_END()                           \
    __asm__ __volatile__(                        \
        ".byte 0xEB, 0x0E\n\t"                   \
        ".ascii \"AEGIS_VM_END__\"\n\t"          \
        ::: "memory")

/* Prevents the compiler from hoisting/sinking expressions across VM boundaries */
#define AEGIS_VM_BARRIER(var)                    \
    __asm__ __volatile__("" : "+r"(var) :: "memory")
#else
#error "AEGIS_SDK_H currently requires GCC or Clang inline assembly on x86-64"
#endif

#endif /* AEGIS_SDK_H */
