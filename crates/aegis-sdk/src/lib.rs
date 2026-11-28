#![no_std]

/// Marks the beginning of a code region to be virtualized by `aegis-pack --vm`.
#[macro_export]
macro_rules! aegis_vm_start {
    () => {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!(
                ".byte 0xEB, 0x0E",
                ".ascii \"AEGIS_VM_START\"",
                options(nostack)
            );
        }
    };
}

/// Marks the end of a code region to be virtualized by `aegis-pack --vm`.
#[macro_export]
macro_rules! aegis_vm_end {
    () => {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!(
                ".byte 0xEB, 0x0E",
                ".ascii \"AEGIS_VM_END__\"",
                options(nostack)
            );
        }
    };
}
