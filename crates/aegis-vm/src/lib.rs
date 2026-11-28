pub mod compiler;
pub mod lifter;
pub mod scanner;

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::abi::{VM_END_MARKER, VM_START_MARKER};
    use aegis_common::crypto::chacha20_apply;
    use aegis_common::vm_isa::{execute_vm, VmContext};

    #[test]
    fn test_scan_lift_compile_and_execute_loop() {
        // Hand-assembled x64 snippet:
        //   xor eax, eax         ; 31 c0
        //   mov ecx, 1           ; b9 01 00 00 00
        // loop:                  ; offset 7
        //   add eax, ecx         ; 01 c8
        //   add ecx, 1           ; 83 c1 01
        //   cmp ecx, 10          ; 83 f9 0a
        //   jle loop             ; 7e f6 (-10 -> back to offset 7)
        // Expected: eax = 1 + 2 + ... + 10 = 55
        let code: &[u8] = &[
            0x31, 0xC0, // xor eax, eax
            0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
            0x01, 0xC8, // add eax, ecx
            0x83, 0xC1, 0x01, // add ecx, 1
            0x83, 0xF9, 0x0A, // cmp ecx, 10
            0x7E, 0xF6, // jle -10
        ];

        let mut section = Vec::new();
        section.extend_from_slice(&[0x90, 0x90]);
        section.extend_from_slice(&VM_START_MARKER);
        section.extend_from_slice(code);
        section.extend_from_slice(&VM_END_MARKER);
        section.push(0xC3);

        let regions = scanner::scan_section_for_vm_regions(0, 0x1000, &section);
        assert_eq!(regions.len(), 1);
        let r = &regions[0];
        assert_eq!(r.code_len, code.len());

        let ir = lifter::lift_x64_region(&section[r.code_offset..r.end_offset], r.code_rva as u64)
            .expect("lift failed");

        let key = [0x42u8; 32];
        let compiled = compiler::compile_vm_ir(&ir, &key);

        // Decrypt as the stub would and run the `#![no_std]` interpreter
        let mut decrypted = compiled.encrypted_bytecode.clone();
        chacha20_apply(&key, &compiled.nonce, 1, &mut decrypted);
        assert_eq!(decrypted, compiled.plaintext_bytecode);

        let mut ctx = VmContext::default();
        let ok = unsafe { execute_vm(&mut ctx, &decrypted, &compiled.opcode_decode_map) };
        assert!(ok);
        assert_eq!(ctx.regs[0], 55, "RAX should equal sum(1..=10) = 55");
        assert_eq!(ctx.regs[1], 11, "RCX should equal 11 after loop");
    }
}
