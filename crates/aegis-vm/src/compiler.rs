//! Compiles `VmIr` into randomized-opcode encrypted bytecode and `.avm` binary packages.

use crate::lifter::VmIr;
use aegis_common::crypto::chacha20_apply;
use aegis_common::vm_isa::{VmOpcode, VM_OPCODE_COUNT};
use rand::seq::SliceRandom;
use rand::Rng;

pub const AVM_MAGIC: [u8; 4] = *b"AVM1";

pub struct CompiledVmBlock {
    /// Encrypted bytecode ready to embed or distribute in an `.avm` package.
    pub encrypted_bytecode: Vec<u8>,
    /// Plaintext bytecode (useful for unit testing).
    pub plaintext_bytecode: Vec<u8>,
    /// Wire opcode (0..48) -> canonical opcode (0..48) map.
    pub opcode_decode_map: [u8; VM_OPCODE_COUNT],
    /// Per-block ChaCha20 nonce.
    pub nonce: [u8; 12],
}

impl CompiledVmBlock {
    /// Serializes into a portable `.avm` binary package:
    /// `AVM1 (4) | version (u16=1) | opcode_count (u16=48) | nonce (12) | decode_map (48) | len (u32) | ciphertext`
    pub fn to_avm_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 2 + 2 + 12 + VM_OPCODE_COUNT + 4 + self.encrypted_bytecode.len());
        out.extend_from_slice(&AVM_MAGIC);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(VM_OPCODE_COUNT as u16).to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.opcode_decode_map);
        out.extend_from_slice(&(self.encrypted_bytecode.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.encrypted_bytecode);
        out
    }
}

/// Encodes `ir` with a freshly randomized 48-opcode permutation and encrypts it using `master_key`.
pub fn compile_vm_ir(ir: &[VmIr], master_key: &[u8; 32]) -> CompiledVmBlock {
    let mut rng = rand::thread_rng();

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

    let mut bytecode = Vec::new();
    let mut ir_offsets = Vec::with_capacity(ir.len());
    let mut patch_sites: Vec<(usize, usize)> = Vec::new();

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
            VmIr::XorRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::XorRegImm64));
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
            VmIr::OrRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::OrRegImm32));
                bytecode.push(d);
                bytecode.extend_from_slice(&imm.to_le_bytes());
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
            VmIr::SarRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::SarRegImm));
                bytecode.push(d);
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::RolRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::RolRegImm));
                bytecode.push(d);
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::RorRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::RorRegImm));
                bytecode.push(d);
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::ShiftRegCl(sub, d, is64) => {
                bytecode.push(enc(VmOpcode::ShiftRegCl));
                bytecode.push(sub);
                bytecode.push(d);
                bytecode.push(is64 as u8);
            }
            VmIr::NegReg(d, is64) => {
                bytecode.push(enc(VmOpcode::NegReg));
                bytecode.push(d);
                bytecode.push(is64 as u8);
            }
            VmIr::NotReg(d, is64) => {
                bytecode.push(enc(VmOpcode::NotReg));
                bytecode.push(d);
                bytecode.push(is64 as u8);
            }
            VmIr::MovzxReg(d, s, bits) => {
                bytecode.push(enc(VmOpcode::MovzxReg));
                bytecode.push(d);
                bytecode.push(s);
                bytecode.push(bits);
            }
            VmIr::MovsxReg(d, s, bits, d64) => {
                bytecode.push(enc(VmOpcode::MovsxReg));
                bytecode.push(d);
                bytecode.push(s);
                bytecode.push(bits);
                bytecode.push(d64 as u8);
            }
            VmIr::Cmovcc(cond, d, s, is64) => {
                bytecode.push(enc(VmOpcode::Cmovcc));
                bytecode.push(cond);
                bytecode.push(d);
                bytecode.push(s);
                bytecode.push(is64 as u8);
            }
            VmIr::Setcc(cond, d) => {
                bytecode.push(enc(VmOpcode::Setcc));
                bytecode.push(cond);
                bytecode.push(d);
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
            VmIr::TestRegImm(l, mode, imm) => {
                bytecode.push(enc(VmOpcode::TestRegImm));
                bytecode.push(l);
                bytecode.push(mode);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::PushReg(r) => {
                bytecode.push(enc(VmOpcode::PushReg));
                bytecode.push(r);
            }
            VmIr::PopReg(r) => {
                bytecode.push(enc(VmOpcode::PopReg));
                bytecode.push(r);
            }
            VmIr::PushImm32(imm) => {
                bytecode.push(enc(VmOpcode::PushImm32));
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
