pub mod compiler;
pub mod lifter;
pub mod obfuscate;
pub mod scanner;

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::abi::{VM_END_MARKER, VM_START_MARKER};
    use aegis_common::crypto::chacha20_apply;
    use aegis_common::vm_isa::{execute_vm_hardened, VmContext};

    #[test]
    fn test_scan_lift_compile_and_execute_loop_with_hardened_obfuscation() {
        // Hand-assembled x64 snippet: sum(1..=10) = 55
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

        let ir = lifter::lift_x64_region(&section[r.code_offset..r.end_offset], r.code_rva as u64)
            .expect("lift failed");
        let obf_ir = obfuscate::obfuscate_vm_ir(&ir);
        assert!(obf_ir.len() >= ir.len());

        let key = [0x42u8; 32];
        for candidate in [&ir, &obf_ir] {
            let compiled = compiler::compile_vm_ir(candidate, &key);
            assert_ne!(compiled.rolling_seed, 0);

            let mut decrypted = compiled.encrypted_bytecode.clone();
            chacha20_apply(&key, &compiled.nonce, 1, &mut decrypted);
            assert_eq!(decrypted, compiled.masked_bytecode);

            let mut ctx = VmContext::default();
            let ok = unsafe {
                execute_vm_hardened(
                    &mut ctx,
                    &decrypted,
                    &compiled.opcode_decode_map,
                    &compiled.reg_decode_map,
                    compiled.rolling_seed,
                )
            };
            assert!(ok);
            assert_eq!(ctx.regs[0], 55, "RAX should equal sum(1..=10) = 55");
            assert_eq!(ctx.regs[1], 11, "RCX should equal 11 after loop");

            // Wrong rolling seed must NOT produce the right answer
            let mut bad_ctx = VmContext::default();
            let bad_ok = unsafe {
                execute_vm_hardened(
                    &mut bad_ctx,
                    &decrypted,
                    &compiled.opcode_decode_map,
                    &compiled.reg_decode_map,
                    compiled.rolling_seed ^ 0x1234,
                )
            };
            assert!(!bad_ok || bad_ctx.regs[0] != 55);
        }
    }

    #[test]
    fn test_extended_x64_ops_cmov_rotate_neg_not_push_pop_mba() {
        let code: &[u8] = &[
            0xB8, 0x78, 0x56, 0x34, 0x12,
            0xC1, 0xC0, 0x04,
            0xC1, 0xC8, 0x04,
            0xBA, 0x42, 0x00, 0x00, 0x00,
            0x39, 0xD0,
            0x0F, 0x4F, 0xC2,
            0x50,
            0xF7, 0xD0,
            0x5B,
            0xF7, 0xDB,
        ];

        let ir = lifter::lift_x64_region(code, 0x1000).expect("lift extended ops failed");
        let obf = obfuscate::obfuscate_vm_ir(&ir);
        let key = [0x99u8; 32];
        let compiled = compiler::compile_vm_ir(&obf, &key);

        let mut stack = [0u64; 32];
        let stack_top = unsafe { stack.as_mut_ptr().add(stack.len()) as u64 };
        let mut ctx = VmContext::default();
        ctx.regs[4] = stack_top; // hardware RSP

        let ok = unsafe {
            execute_vm_hardened(
                &mut ctx,
                &compiled.masked_bytecode,
                &compiled.opcode_decode_map,
                &compiled.reg_decode_map,
                compiled.rolling_seed,
            )
        };
        assert!(ok);
        assert_eq!(ctx.regs[0], (!0x42u32) as u64);
        assert_eq!(ctx.regs[3], (0x42u32.wrapping_neg()) as u64);
        assert_eq!(ctx.regs[4], stack_top, "RSP must be balanced after push/pop");
    }
}
