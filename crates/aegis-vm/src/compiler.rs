//! Compiles `VmIr` into randomized-opcode encrypted bytecode and builds x64 VM entry trampolines.

use crate::lifter::VmIr;
use aegis_common::crypto::chacha20_apply;
use aegis_common::vm_isa::{VmOpcode, VM_OPCODE_COUNT};
use rand::seq::SliceRandom;
use rand::Rng;

pub struct CompiledVmBlock {
    /// Encrypted bytecode ready to embed in `.aegis`.
    pub encrypted_bytecode: Vec<u8>,
    /// Plaintext bytecode (useful for unit testing).
    pub plaintext_bytecode: Vec<u8>,
    /// Wire opcode -> canonical opcode map (stored in `VmBlockDesc`).
    pub opcode_decode_map: [u8; VM_OPCODE_COUNT],
    /// Per-block ChaCha20 nonce.
    pub nonce: [u8; 12],
}

/// Encodes `ir` with a freshly randomized opcode permutation and encrypts it using `master_key`.
pub fn compile_vm_ir(ir: &[VmIr], master_key: &[u8; 32]) -> CompiledVmBlock {
    let mut rng = rand::thread_rng();

    // Build random permutation: canonical -> wire and wire -> canonical
    let mut decode_map = [0u8; VM_OPCODE_COUNT];
    for (i, slot) in decode_map.iter_mut().enumerate() {
        *slot = i as u8;
    }
    decode_map.shuffle(&mut rng);

    let mut encode_map = [0u8; VM_OPCODE_COUNT];
    for (wire_op, &canonical_op) in decode_map.iter().enumerate() {
        encode_map[canonical_op as usize] = wire_op as u8;
    }

    let enc = |op: VmOpcode| -> u8 { encode_map[op as usize] };

    // Pass 1: emit bytecode with placeholder u16 branch targets, recording IR index -> byte offset
    let mut bytecode = Vec::new();
    let mut ir_offsets = Vec::with_capacity(ir.len());
    let mut patch_sites: Vec<(usize, usize)> = Vec::new(); // (byte_pos_of_u16, target_ir_idx)

    for instr in ir {
        ir_offsets.push(bytecode.len());
        match *instr {
            VmIr::Nop => bytecode.push(enc(VmOpcode::Nop)),
            VmIr::Exit => bytecode.push(enc(VmOpcode::Exit)),
            VmIr::MovRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::MovRegImm64));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::MovRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::MovRegImm32));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::MovRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::MovRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::MovRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::MovRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::AddRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::AddRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::AddRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::AddRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::AddRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::AddRegImm64));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::AddRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::AddRegImm32));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::SubRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::SubRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::SubRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::SubRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::SubRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::SubRegImm64));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::SubRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::SubRegImm32));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::ImulRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::ImulRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::ImulRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::ImulRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::ImulRegImm32(d, s, imm) => {
                bytecode.push(enc(VmOpcode::ImulRegImm32));
                bytecode.push(d);
                bytecode.push(s);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::XorRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::XorRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::XorRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::XorRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::XorRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::XorRegImm32));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::AndRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::AndRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::AndRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::AndRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::AndRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::AndRegImm32));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::OrRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::OrRegReg64));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::OrRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::OrRegReg32));
                bytecode.push(d);
                bytecode.push(s);
            }
            VmIr::ShlRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::ShlRegImm));
                bytecode.push(d);
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::ShrRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::ShrRegImm));
                bytecode.push(d);
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::CmpRegReg(l, r, is64) => {
                bytecode.push(enc(VmOpcode::CmpRegReg));
                bytecode.push(l);
                bytecode.push(r);
                bytecode.push(is64 as u8);
            }
            VmIr::TestRegReg(l, r, is64) => {
                bytecode.push(enc(VmOpcode::CmpRegReg));
                bytecode.push(l);
                bytecode.push(r);
                bytecode.push((is64 as u8) | 2);
            }
            VmIr::CmpRegImm(l, is64, imm) => {
                bytecode.push(enc(VmOpcode::CmpRegImm));
                bytecode.push(l);
                bytecode.push(is64 as u8);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::Jmp(target_ir) => {
                bytecode.push(enc(VmOpcode::Jmp));
                patch_sites.push((bytecode.len(), target_ir));
                bytecode.extend_from_slice(&0u16.to_le_bytes());
            }
            VmIr::Jcc(cond, target_ir) => {
                bytecode.push(enc(VmOpcode::Jcc));
                bytecode.push(cond);
                patch_sites.push((bytecode.len(), target_ir));
                bytecode.extend_from_slice(&0u16.to_le_bytes());
            }
            VmIr::MemOp {
                kind,
                reg,
                base,
                index,
                scale,
                disp,
                imm32,
            } => {
                bytecode.push(enc(VmOpcode::MemOp));
                bytecode.push(kind);
                bytecode.push(reg);
                bytecode.push(base);
                bytecode.push(index);
                bytecode.push(scale);
                bytecode.extend_from_slice(&disp.to_le_bytes());
                if let Some(imm) = imm32 {
                    bytecode.extend_from_slice(&imm.to_le_bytes());
                }
            }
        }
    }

    // Pass 2: patch u16 jump targets
    for (byte_pos, target_ir) in patch_sites {
        let target_offset = ir_offsets[target_ir] as u16;
        let bytes = target_offset.to_le_bytes();
        bytecode[byte_pos] = bytes[0];
        bytecode[byte_pos + 1] = bytes[1];
    }

    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce);

    let mut encrypted = bytecode.clone();
    chacha20_apply(master_key, &nonce, 1, &mut encrypted);

    CompiledVmBlock {
        encrypted_bytecode: encrypted,
        plaintext_bytecode: bytecode,
        opcode_decode_map: decode_map,
        nonce,
    }
}

/// Builds the 10-byte x64 trampoline (`push imm32 (block_id); jmp rel32 (stub_vm_entry_rva)`)
/// and fills the remaining bytes of the replaced region with `0xCC` (`int3`) / random junk.
pub fn build_vm_trampoline(
    region_start_rva: u32,
    total_region_len: usize,
    block_id: u32,
    stub_vm_entry_rva: u32,
) -> Vec<u8> {
    assert!(
        total_region_len >= 10,
        "VM region must be at least 10 bytes (markers alone are 32 bytes)"
    );
    let mut patch = vec![0xCCu8; total_region_len];

    // 5 bytes: push imm32 (68 <id:u32>) -> pushes zero-extended block_id onto stack
    patch[0] = 0x68;
    patch[1..5].copy_from_slice(&block_id.to_le_bytes());

    // 5 bytes: jmp rel32 (E9 <rel32>)
    // rel32 is relative to RIP after the jmp instruction (region_start_rva + 10)
    let next_rva = region_start_rva as i64 + 10;
    let rel32 = (stub_vm_entry_rva as i64 - next_rva) as i32;
    patch[5] = 0xE9;
    patch[6..10].copy_from_slice(&rel32.to_le_bytes());

    patch
}
