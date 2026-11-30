//! Compiles `VmIr` into hardened `.avm` v2 packages with:
//! - Randomized 48-opcode permutation (`opcode_decode_map`)
//! - Randomized 16-register bijection (`reg_decode_map`)
//! - Position-dependent dynamic rolling byte mask (`rolling_seed`)
//! - Outer RFC 8439 ChaCha20 encryption

use crate::lifter::VmIr;
use aegis_common::crypto::chacha20_apply;
use aegis_common::vm_isa::{apply_rolling_mask, VmOpcode, VM_OPCODE_COUNT};
use rand::seq::SliceRandom;
use rand::Rng;

pub const AVM_MAGIC: [u8; 4] = *b"AVM1";
pub const AVM_VERSION: u16 = 2;

pub struct CompiledVmBlock {
    /// Outer ChaCha20-encrypted (and inner rolling-masked) bytecode.
    pub encrypted_bytecode: Vec<u8>,
    /// Inner rolling-masked bytecode (what `execute_vm_hardened` receives after ChaCha20 decrypt).
    pub masked_bytecode: Vec<u8>,
    /// Wire opcode (0..48) -> canonical opcode (0..48) map.
    pub opcode_decode_map: [u8; VM_OPCODE_COUNT],
    /// Wire virtual register (0..16) -> hardware x64 register (0..16) map.
    pub reg_decode_map: [u8; 16],
    /// Non-zero seed for position-dependent rolling byte decryption.
    pub rolling_seed: u64,
    /// Per-block ChaCha20 nonce.
    pub nonce: [u8; 12],
}

impl CompiledVmBlock {
    /// Serializes into a portable `.avm` v2 binary package:
    /// `AVM1 (4) | version (u16=2) | opcode_count (u16=48) | nonce (12) | opcode_decode_map (48)
    ///  | reg_decode_map (16) | rolling_seed (8) | len (u32) | ciphertext`
    pub fn to_avm_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 2 + 2 + 12 + VM_OPCODE_COUNT + 16 + 8 + 4 + self.encrypted_bytecode.len(),
        );
        out.extend_from_slice(&AVM_MAGIC);
        out.extend_from_slice(&AVM_VERSION.to_le_bytes());
        out.extend_from_slice(&(VM_OPCODE_COUNT as u16).to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.opcode_decode_map);
        out.extend_from_slice(&self.reg_decode_map);
        out.extend_from_slice(&self.rolling_seed.to_le_bytes());
        out.extend_from_slice(&(self.encrypted_bytecode.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.encrypted_bytecode);
        out
    }
}

/// Encodes `ir` with freshly randomized 48-opcode & 16-register bijections, applies a dynamic
/// position-dependent rolling mask, and encrypts the result with ChaCha20 using `master_key`.
pub fn compile_vm_ir(ir: &[VmIr], master_key: &[u8; 32]) -> CompiledVmBlock {
    let mut rng = rand::thread_rng();

    // 1. Randomized 48-opcode permutation
    let mut opcode_decode_map = [0u8; VM_OPCODE_COUNT];
    for (i, slot) in opcode_decode_map.iter_mut().enumerate() {
        *slot = i as u8;
    }
    opcode_decode_map.shuffle(&mut rng);

    let mut opcode_encode_map = [0u8; VM_OPCODE_COUNT];
    for (wire_op, &canonical_op) in opcode_decode_map.iter().enumerate() {
        opcode_encode_map[canonical_op as usize] = wire_op as u8;
    }

    // 2. Randomized 16-register bijection (wire vreg -> hardware x64 reg)
    let mut reg_decode_map = [0u8; 16];
    for (i, slot) in reg_decode_map.iter_mut().enumerate() {
        *slot = i as u8;
    }
    reg_decode_map.shuffle(&mut rng);

    let mut reg_encode_map = [0u8; 16];
    for (wire_reg, &hw_reg) in reg_decode_map.iter().enumerate() {
        reg_encode_map[hw_reg as usize] = wire_reg as u8;
    }

    let enc = |op: VmOpcode| -> u8 { opcode_encode_map[op as usize] };
    let enc_reg = |hw_reg: u8| -> u8 { reg_encode_map[(hw_reg & 0x0F) as usize] };
    let enc_opt_reg = |hw_reg: u8| -> u8 {
        if hw_reg < 16 {
            reg_encode_map[hw_reg as usize]
        } else {
            0xFF
        }
    };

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
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::MovRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::MovRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::MovRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::MovRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::MovRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::MovRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::AddRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::AddRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::AddRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::AddRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::AddRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::AddRegImm64));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::AddRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::AddRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::SubRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::SubRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::SubRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::SubRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::SubRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::SubRegImm64));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::SubRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::SubRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::ImulRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::ImulRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::ImulRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::ImulRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::ImulRegImm32(d, s, imm) => {
                bytecode.push(enc(VmOpcode::ImulRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::XorRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::XorRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::XorRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::XorRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::XorRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::XorRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::XorRegImm64(d, imm) => {
                bytecode.push(enc(VmOpcode::XorRegImm64));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::AndRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::AndRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::AndRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::AndRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::AndRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::AndRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::OrRegReg64(d, s) => {
                bytecode.push(enc(VmOpcode::OrRegReg64));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::OrRegReg32(d, s) => {
                bytecode.push(enc(VmOpcode::OrRegReg32));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
            }
            VmIr::OrRegImm32(d, imm) => {
                bytecode.push(enc(VmOpcode::OrRegImm32));
                bytecode.push(enc_reg(d));
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::ShlRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::ShlRegImm));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::ShrRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::ShrRegImm));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::SarRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::SarRegImm));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::RolRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::RolRegImm));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::RorRegImm(d, is64, cnt) => {
                bytecode.push(enc(VmOpcode::RorRegImm));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
                bytecode.push(cnt);
            }
            VmIr::ShiftRegCl(sub, d, is64) => {
                bytecode.push(enc(VmOpcode::ShiftRegCl));
                bytecode.push(sub);
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
            }
            VmIr::NegReg(d, is64) => {
                bytecode.push(enc(VmOpcode::NegReg));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
            }
            VmIr::NotReg(d, is64) => {
                bytecode.push(enc(VmOpcode::NotReg));
                bytecode.push(enc_reg(d));
                bytecode.push(is64 as u8);
            }
            VmIr::MovzxReg(d, s, bits) => {
                bytecode.push(enc(VmOpcode::MovzxReg));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
                bytecode.push(bits);
            }
            VmIr::MovsxReg(d, s, bits, d64) => {
                bytecode.push(enc(VmOpcode::MovsxReg));
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
                bytecode.push(bits);
                bytecode.push(d64 as u8);
            }
            VmIr::Cmovcc(cond, d, s, is64) => {
                bytecode.push(enc(VmOpcode::Cmovcc));
                bytecode.push(cond);
                bytecode.push(enc_reg(d));
                bytecode.push(enc_reg(s));
                bytecode.push(is64 as u8);
            }
            VmIr::Setcc(cond, d) => {
                bytecode.push(enc(VmOpcode::Setcc));
                bytecode.push(cond);
                bytecode.push(enc_reg(d));
            }
            VmIr::CmpRegReg(l, r, is64) => {
                bytecode.push(enc(VmOpcode::CmpRegReg));
                bytecode.push(enc_reg(l));
                bytecode.push(enc_reg(r));
                bytecode.push(is64 as u8);
            }
            VmIr::TestRegReg(l, r, is64) => {
                bytecode.push(enc(VmOpcode::CmpRegReg));
                bytecode.push(enc_reg(l));
                bytecode.push(enc_reg(r));
                bytecode.push((is64 as u8) | 2);
            }
            VmIr::CmpRegImm(l, is64, imm) => {
                bytecode.push(enc(VmOpcode::CmpRegImm));
                bytecode.push(enc_reg(l));
                bytecode.push(is64 as u8);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::TestRegImm(l, mode, imm) => {
                bytecode.push(enc(VmOpcode::TestRegImm));
                bytecode.push(enc_reg(l));
                bytecode.push(mode);
                bytecode.extend_from_slice(&imm.to_le_bytes());
            }
            VmIr::PushReg(r) => {
                bytecode.push(enc(VmOpcode::PushReg));
                bytecode.push(enc_reg(r));
            }
            VmIr::PopReg(r) => {
                bytecode.push(enc(VmOpcode::PopReg));
                bytecode.push(enc_reg(r));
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
                bytecode.push(enc_reg(reg));
                bytecode.push(enc_opt_reg(base));
                bytecode.push(enc_opt_reg(index));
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

    // 3. Apply non-zero position-dependent dynamic rolling byte mask
    let mut rolling_seed: u64 = rng.gen();
    if rolling_seed == 0 {
        rolling_seed = 0x5A3C_9E37_79B9_7F4A;
    }
    apply_rolling_mask(rolling_seed, &mut bytecode);

    // 4. Outer ChaCha20 encryption
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce);

    let mut encrypted = bytecode.clone();
    chacha20_apply(master_key, &nonce, 1, &mut encrypted);

    CompiledVmBlock {
        encrypted_bytecode: encrypted,
        masked_bytecode: bytecode,
        opcode_decode_map,
        reg_decode_map,
        rolling_seed,
        nonce,
    }
}
